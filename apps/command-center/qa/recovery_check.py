"""Rehearse a case handoff, online backup and two fresh restores over loopback."""
import base64
from contextlib import closing, contextmanager
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import server


def cli(directory, *argv, password=None):
    result = subprocess.run([sys.executable, "-B", "-S", str(ROOT / "server.py"), "--data-dir",
                             str(directory), *argv], input=password, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"CLI {argv[0]} failed: {result.stderr}")
    return result.stdout.strip()


@contextmanager
def instance(directory):
    with server.make_server(directory / server.DB_NAME) as http:
        thread = Thread(target=http.serve_forever, kwargs={"poll_interval": .02})
        thread.start()
        try:
            yield http.server_port
        finally:
            http.shutdown()
            thread.join()


def request(port, method, path, session=None, body=None, expected=200):
    origin = f"http://127.0.0.1:{port}"
    headers = {"Origin": origin, "Content-Type": "application/json"}
    if session:
        headers["Cookie"], headers["X-CSRF-Token"] = session
    with closing(HTTPConnection("127.0.0.1", port, timeout=10)) as client:
        client.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = client.getresponse()
        raw = response.read()
        if response.status != expected:
            raise AssertionError(f"{method} {path}: unexpected {response.status}: {raw[:200]!r}")
        result = json.loads(raw) if response.getheader("Content-Type", "").startswith("application/json") else raw
        return result, response.getheader("Set-Cookie")


def login(port, username, passwords):
    data, cookie = request(port, "POST", "/api/login", body={"username": username, "password": passwords[username]})
    return cookie.split(";", 1)[0], data["csrf"]


def main():
    with tempfile.TemporaryDirectory(prefix="opzro-restore-test-") as temp:
        parent = Path(temp)
        primary = parent / "live"
        backup = parent / "original.sqlite3"
        names = ("red.author", "purple.reviewer", "blue.viewer")
        passwords = {n: secrets.token_urlsafe(24) for n in names}
        cli(primary, "init", "--username", names[0], "--password-stdin", password=passwords[names[0]])
        cid = cli(primary, "seed-demo", "--username", names[0])
        for name, role in zip(names[1:], ("analyst", "viewer")):
            cli(primary, "add-user", "--username", name, "--role", role, "--password-stdin", password=passwords[name])
            cli(primary, "grant", "--case", cid, "--username", name)
        base = f"/api/cases/{cid}"
        sample = b"Forwarded six synthetic alert identifiers to the reviewed queue."
        with instance(primary) as port:
            author, reviewer, viewer = [login(port, name, passwords) for name in names]
            finding, _ = request(port, "POST", base + "/records", author, {"kind":"finding","team":"RedZro",
                "title":"Rehearsal routing discrepancy","details":"A captured alert missed a synthetic queue."}, 201)
            route = base + "/records/" + finding["id"]
            revised, _ = request(port, "PATCH", route, author, {"revision":finding["revision"],
                "details":"Receipt for corrected queue routing is available."})
            rev = revised["revision"]
            evidence, _ = request(port, "POST", base + "/evidence", author, {"record_id":finding["id"],
                "name":"receipt.txt","data":base64.b64encode(sample).decode()}, 201)
            request(port, "POST", route + "/review", reviewer, {"revision":rev,"result":"planned","expected":"Six delivered."})
            request(port, "POST", route + "/review", reviewer, {"revision":rev,"result":"pass",
                "observed":"Six reviewed delivery receipts.","evidence_id":evidence["id"]})
            request(port, "PATCH", route, author, {"revision":rev,"status":"closed"})
            request(port, "POST", base + "/records", viewer, {"kind":"task","title":"Denied"}, 403)
            cli(primary, "backup", str(backup))
            request(port, "POST", base + "/records", author, {"kind":"task","title":"After backup sentinel"}, 201)

        with backup.open("rb") as f:
            before = hashlib.file_digest(f, "sha256").hexdigest()
        for target in (parent / "recovered", parent / "rollback"):
            cli(target, "restore", str(backup))
            with instance(target) as port:
                request(port, "GET", "/api/session", viewer, expected=401)
                reader = login(port, names[2], passwords)
                identity, _ = request(port, "GET", "/api/session", reader)
                assert identity["user"]["role"] == "viewer" and [r["id"] for r in identity["cases"]] == [cid]
                data, _ = request(port, "GET", route, reader)
                assert data["status"] == "closed" and data["validated_revision"] == rev
                assert data["reviews"][0]["reviewer"] == names[1] and data["reviews"][0]["revision"] == rev
                payload, _ = request(port, "GET", base + "/evidence/" + evidence["id"], reader)
                assert payload == sample and hashlib.sha256(payload).hexdigest() == evidence["sha256"]
                results, _ = request(port, "GET", base + "/records?q=After%20backup%20sentinel", reader)
                assert results["total"] == 0
                incident, _ = request(port, "GET", base + "/records?kind=incident", reader)
                assert incident["items"][0]["impact"]
        with backup.open("rb") as f:
            assert hashlib.file_digest(f, "sha256").hexdigest() == before
    print("PASS: CLI provisioning, independent revision sign-off, viewer isolation, online backup,"
          " fresh restore and rollback restore, byte integrity, audit identity, session invalidation.")


if __name__ == "__main__":
    main()
