"""Exercise the packaged service on loopback using independent named accounts."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
from pathlib import Path
import tempfile
from threading import Event, Thread
import unittest
from unittest.mock import patch

import domain
import exchange
import server


PW = "Unit-fixture passphrase 01!"


class HTTPBoundary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / server.DB_NAME
        server.initialize(self.path)
        with closing(server.connect(self.path)) as db, server.transaction(db, write=True):
            self.admin = server.add_user(db, "alice", PW, "admin")
            self.viewer = server.add_user(db, "vivek", PW, "viewer")
            self.analyst = server.add_user(db, "caro", PW, "analyst")
            self.case = domain.create_case(db, self.admin, {"title": "Assigned case"})["id"]
            self.other = domain.create_case(db, self.admin, {"title": "Isolated case"})["id"]
            server.change_membership(db, self.case, self.viewer, True)
            server.change_membership(db, self.case, self.analyst, True)
            self.item = domain.save_record(db, self.admin, self.case, {"title": "Baseline", "kind": "task"})
        self.app = server.make_server(self.path)
        self.port = self.app.server_port
        thread = Thread(target=self.app.serve_forever, kwargs={"poll_interval": .02})
        thread.start()
        def stop():
            self.app.shutdown()
            thread.join()
            self.app.server_close()
        self.addCleanup(stop)
        self.base = f"http://127.0.0.1:{self.port}"
        self.case_path = "/api/cases/" + self.case

    def request(self, method, path, auth=None, payload=None, headers=None):
        data = json.dumps(payload).encode() if payload is not None and not isinstance(payload, bytes) else payload
        fields = {"Origin": self.base, "Content-Type": "application/json"}
        if auth:
            fields["Cookie"], fields["X-CSRF-Token"] = auth
        fields.update(headers or {})
        with closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)) as client:
            client.request(method, path, data, fields)
            response = client.getresponse()
            return response.status, dict(response.getheaders()), response.read()

    def auth(self, username):
        status, headers, data = self.request("POST", "/api/login", payload={"username": username, "password": PW})
        self.assertEqual(status, 200, data)
        cookie = headers["Set-Cookie"]
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("HttpOnly", cookie)
        return cookie.partition(";")[0], json.loads(data)["csrf"]

    def test_init_rejects_leftover_database_sidecars(self):
        other = self.path.parent / "unused.sqlite3"
        sidecar = Path(str(other) + "-wal")
        sidecar.write_bytes(b"synthetic leftover")
        with self.assertRaises(domain.DomainError) as raised:
            server.new_install(other, "operator", PW)
        self.assertEqual(raised.exception.status, 409)
        self.assertFalse(other.exists())
        self.assertEqual(sidecar.read_bytes(), b"synthetic leftover")

    def test_session_origin_host_and_logout(self):
        self.assertEqual(self.request("GET", "/api/session")[0], 401)
        self.assertEqual(self.request("GET", "/api/session", headers={"Host": "wrong.example"})[0], 403)
        self.assertEqual(self.request("POST", "/api/login", payload={}, headers={"Origin": "null"})[0], 403)
        auth = self.auth("caro")
        status, headers, body = self.request("GET", "/api/session", auth)
        self.assertEqual(status, 200)
        self.assertEqual([c["id"] for c in json.loads(body)["cases"]], [self.case])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(self.request("POST", "/api/logout", (auth[0], "invalid"), {})[0], 403)
        self.assertEqual(self.request("POST", "/api/logout", auth, {}, {"Origin": self.base + ".bad"})[0], 403)
        self.assertEqual(self.request("POST", "/api/logout", auth, {})[0], 200)
        self.assertEqual(self.request("GET", self.case_path, auth)[0], 401)

    def test_membership_and_viewer_policy(self):
        viewer = self.auth("vivek")
        for suffix in ("", "/records", "/audit", "/brief", "/evidence", "/exports/manifest"):
            self.assertEqual(self.request("GET", self.case_path + suffix)[0], 401)
            self.assertEqual(self.request("GET", "/api/cases/" + self.other + suffix, viewer)[0], 404)
        for suffix in ("/records", "/evidence", "/imports/preview"):
            self.assertEqual(self.request("POST", self.case_path + suffix, viewer, {})[0], 403)
        self.assertEqual(self.request("POST", "/api/cases", viewer, {"title":"denied"})[0], 403)
        self.assertEqual(self.request("GET", self.case_path + "/exports/manifest", viewer)[0], 200)

    def test_updates_enforce_revision_and_evidence_integrity(self):
        actor = self.auth("caro")
        path = self.case_path + "/records/" + self.item["id"]
        edit = {"revision": self.item["revision"], "title": "Revised"}
        self.assertEqual(self.request("PATCH", path, actor, edit)[0], 200)
        self.assertEqual(self.request("PATCH", path, actor, edit)[0], 409)
        evidence = b"synthetic shift handoff"
        status, _, body = self.request("POST", self.case_path + "/evidence", actor, {
            "name": "handoff.txt", "data": base64.b64encode(evidence).decode(), "record_id": self.item["id"]})
        self.assertEqual(status, 201, body)
        eid = json.loads(body)["id"]
        path = self.case_path + "/evidence/" + eid
        read = self.request("GET", path, actor)
        self.assertEqual((read[0], read[2]), (200, evidence))
        self.assertIn("attachment", read[1]["Content-Disposition"])
        self.assertEqual(self.request("GET", "/api/cases/" + self.other + "/evidence/" + eid,
                                      self.auth("alice"))[0], 404)
        with closing(server.connect(self.path)) as db:
            db.execute("UPDATE evidence SET content=? WHERE id=?", (b"damaged", eid))
        for url in [path, self.case_path + "/exports/manifest"]:
            status, headers, body = self.request("GET", url, actor)
            self.assertGreaterEqual(status, 400)
            self.assertNotIn("Content-Disposition", headers)
            self.assertNotIn(evidence, body)

    def _held_export(self, actor, on_snapshot):
        captured, proceed = Event(), Event()
        render = exchange.export_case
        def held(*args, **kwargs):
            result = render(*args, **kwargs)
            captured.set()
            if not proceed.wait(4):
                raise RuntimeError("Fixture timed out")
            return result
        with patch.object(exchange, "export_case", side_effect=held), ThreadPoolExecutor(1) as pool:
            run = pool.submit(self.request, "GET", self.case_path + "/exports/manifest", actor)
            try:
                self.assertTrue(captured.wait(4), "Manifest snapshot was not materialized")
                on_snapshot()
            finally:
                proceed.set()
            return run.result(timeout=4)

    def test_revocation_during_manifest_render_prevents_release(self):
        viewer = self.auth("vivek")
        def revoke():
            with closing(server.connect(self.path)) as db, server.transaction(db, write=True):
                server.change_membership(db, self.case, self.viewer, False)
        status, headers, body = self._held_export(viewer, revoke)
        self.assertEqual(status, 404, body)
        self.assertNotIn("Content-Disposition", headers)
        with closing(server.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE action='export.download'").fetchone()[0], 0)

    def test_session_expiry_during_manifest_prevents_release(self):
        viewer = self.auth("vivek")
        def expire():
            with closing(server.connect(self.path)) as db:
                db.execute("UPDATE sessions SET expires_at=0 WHERE user_id=?", (self.viewer["id"],))
        status, headers, _ = self._held_export(viewer, expire)
        self.assertEqual(status, 401)
        self.assertNotIn("Content-Disposition", headers)

    def test_concurrent_edit_completes_before_manifest_release(self):
        actor = self.auth("caro")
        def edit():
            path = self.case_path + "/records/" + self.item["id"]
            result = self.request("PATCH", path, actor, {"revision": 1, "title": "During snapshot"})
            self.assertEqual(result[0], 200, result[2])
        self.assertEqual(self._held_export(actor, edit)[0], 200)
        with closing(server.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT title FROM records WHERE id=?", (self.item["id"],)).fetchone()[0],
                             "During snapshot")

    def test_audit_failure_blocks_download_and_mutations(self):
        actor = self.auth("caro")
        with closing(server.connect(self.path)) as db:
            db.execute("CREATE TRIGGER fixture BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture failure'); END")
        with patch.object(domain, "log", wraps=domain.log) as append:
            status, headers, _ = self.request("GET", self.case_path + "/exports/manifest", actor)
            self.assertEqual(status, 500)
            self.assertEqual(append.call_args.args[3], "export.download")
        self.assertNotIn("Content-Disposition", headers)
        self.assertEqual(self.request("POST", self.case_path + "/records", actor,
                                      {"kind":"task","title":"must roll back"})[0], 500)
        with closing(server.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM records WHERE title='must roll back'").fetchone()[0], 0)

    def test_bad_json_request_limits_and_static_boundary(self):
        actor = self.auth("caro")
        for payload in (b'{"title":"one","title":"two"}', b'{"x":NaN}', b'["array"]', b'{"x":"\\ud800"}'):
            self.assertEqual(self.request("POST", "/api/cases", actor, payload)[0], 400)
        self.assertEqual(self.request("POST", "/api/cases", actor, {}, {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.request("POST", "/api/cases", actor, b"", {"Content-Length": "999999999"})[0], 413)
        for path in ("/server.py", "/%2e%2e/server.py", "/.git/config"):
            self.assertEqual(self.request("GET", path)[0], 404)
        page = self.request("GET", "/")
        self.assertEqual(page[0], 200)
        self.assertIn("frame-ancestors 'none'", page[1]["Content-Security-Policy"])

    def test_password_reset_revokes_all_sessions(self):
        first, second = self.auth("caro"), self.auth("caro")
        with closing(server.connect(self.path)) as db, server.transaction(db, write=True):
            server.reset_password(db, "caro", "New fixture phrase 08!")
        for auth in (first, second):
            self.assertEqual(self.request("GET", "/api/session", auth)[0], 401)
        self.assertEqual(self.request("POST", "/api/login", payload={"username":"caro","password":PW})[0], 401)
        self.assertEqual(self.request("POST", "/api/login", payload={
            "username":"caro","password":"New fixture phrase 08!"})[0], 200)

    def test_last_active_admin_protected_and_disabled_sessions_denied(self):
        actor = self.auth("alice")
        with closing(server.connect(self.path)) as db:
            with self.assertRaises(domain.DomainError), server.transaction(db, write=True):
                server.disable_user(db, "alice")
            with server.transaction(db, write=True):
                server.add_user(db, "alternate", PW, "admin")
                server.disable_user(db, "alice")
            with self.assertRaises(domain.DomainError), server.transaction(db, write=True):
                server.disable_user(db, "alternate")
        self.assertEqual(self.request("GET", "/api/session", actor)[0], 401)
        self.assertEqual(self.request("POST", "/api/login", payload={"username":"alice","password":PW})[0], 401)
        with closing(server.connect(self.path)) as db, server.transaction(db, write=True):
            server.reset_password(db, "alice", "Reactivated fixture 92!")
        self.assertEqual(self.request("POST", "/api/login", payload={
            "username":"alice","password":"Reactivated fixture 92!"})[0], 200)

    def test_in_flight_sign_in_cannot_survive_account_disablement(self):
        checking, resume = Event(), Event()
        real_hash = server.password_hash
        def delayed(*args):
            digest = real_hash(*args)
            checking.set()
            if not resume.wait(4):
                raise RuntimeError("Fixture timed out")
            return digest
        with patch.object(server, "password_hash", side_effect=delayed), ThreadPoolExecutor(1) as pool:
            future = pool.submit(self.request, "POST", "/api/login", None, {"username":"caro","password":PW})
            try:
                self.assertTrue(checking.wait(4))
                with closing(server.connect(self.path)) as db, server.transaction(db, write=True):
                    server.disable_user(db, "caro")
            finally:
                resume.set()
            self.assertEqual(future.result(timeout=4)[0], 401)
        with closing(server.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sessions").fetchone()[0], 0)

    def test_seed_demo_visible_to_explicitly_assigned_named_users(self):
        viewer = self.auth("vivek")
        analyst = self.auth("caro")
        with closing(server.connect(self.path)) as db, server.transaction(db, write=True):
            seeded = domain.seed_case(db, self.admin)
            for user in (self.viewer, self.analyst):
                server.change_membership(db, seeded["id"], user, True)
        for auth in (viewer, analyst):
            status, _, body = self.request("GET", "/api/cases/" + seeded["id"], auth)
            self.assertEqual(status, 200, body)
            self.assertGreater(json.loads(body)["counts"]["records"], 0)

    def test_rate_limit_is_persistent_across_connections(self):
        with closing(server.connect(self.path)) as db:
            for _ in range(10):
                server.reserve_login(db, "caro")
        self.assertEqual(self.request("POST", "/api/login", payload={"username":"caro","password":PW})[0], 429)
        with closing(server.connect(self.path)) as db:
            db.execute("UPDATE login_limits SET started_at=0")
        self.auth("caro")


if __name__ == "__main__":
    unittest.main()
