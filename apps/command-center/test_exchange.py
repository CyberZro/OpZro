import base64
import copy
import csv
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import domain
import exchange
import server


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / server.DB_NAME
        server.initialize(self.path)
        self.db = server.connect(self.path)
        self.addCleanup(self.db.close)
        self.users = []
        for name, role in (("lead", "analyst"), ("second", "analyst"), ("read", "viewer"), ("other", "analyst")):
            ident = self.db.execute(
                "INSERT INTO users(username,role,password_hash,salt) VALUES(?,?,?,?)",
                (name, role, b"training-only", b"training-only")).lastrowid
            self.users.append(dict(id=ident, username=name, role=role))
        self.lead, self.second, self.viewer, self.other = self.users
        self.case = domain.create_case(self.db, self.lead, {"title": "Synthetic case"})["id"]
        self.foreign = domain.create_case(self.db, self.other, {"title": "Synthetic foreign case"})["id"]
        self.db.executemany("INSERT INTO members VALUES(?,?)", [(self.case, self.second["id"]),
                                                                (self.case, self.viewer["id"])])
        self.args = self.db, self.lead, self.case

    def example(self, fmt="sarif"):
        name = {"sarif": "review.sarif", "opzro": "cockpit.json", "stix": "briefing.stix.json"}[fmt]
        return dict(format=fmt, source="Synthetic controller", payload=json.loads(
            (Path(__file__).parent / "examples" / name).read_text()))

    def preview(self, data):
        with server.transaction(self.db, write=True):
            return exchange.preview_import(*self.args, data)

    def commit_import(self, data):
        with server.transaction(self.db, write=True):
            return exchange.commit_import(*self.args, data)

    def denied(self, status, fn, *args):
        with self.assertRaises(domain.DomainError) as ctx:
            fn(*args)
        self.assertEqual(ctx.exception.status, status)

    def record(self, kind, **data):
        return domain.save_record(*self.args, dict(kind=kind, title="Panel", **data))

    def attachment(self, record=None):
        return domain.add_evidence(*self.args, dict(name="fixture.bin", record_id=record,
            content_base64=base64.b64encode(b"synthetic\x00bytes").decode()))

    def test_import_all_formats_and_idempotence(self):
        for fmt in ("sarif", "stix", "opzro"):
            payload = self.example(fmt)
            preview = self.preview(payload)
            self.assertGreater(preview["count"], 0)
            payload["receipt"] = preview["receipt"]
            result = self.commit_import(payload)
            self.assertEqual(result["created"], preview["count"])
            self.assertEqual(self.commit_import(payload), dict(count=preview["count"], created=0,
                                                               duplicates=preview["count"]))
        self.assertFalse(self.db.execute("SELECT 1 FROM records WHERE status<>'open'").fetchone())

    def test_new_revision_of_upstream_snapshot_creates_new_observation(self):
        payload = self.example("opzro")
        payload["receipt"] = self.preview(payload)["receipt"]
        self.commit_import(payload)
        payload["payload"]["findings"][0]["title"] += " revised"
        payload["receipt"] = self.preview(payload)["receipt"]
        revised = self.commit_import(payload)
        self.assertEqual(revised["created"], 1)
        self.assertEqual(revised["duplicates"], revised["count"]-1)

    def test_unassigned_viewer_and_cross_source_receipts(self):
        payload = self.example()
        payload["receipt"] = self.preview(payload)["receipt"]
        for fn in (exchange.preview_import, exchange.commit_import):
            self.denied(403, fn, self.db, self.viewer, self.case, payload)
            self.denied(404, fn, self.db, self.other, self.case, payload)
        self.denied(409, exchange.commit_import, self.db, self.second, self.case, payload)
        self.db.execute("INSERT INTO members VALUES(?,?)", (self.foreign,self.lead["id"]))
        self.denied(409, exchange.commit_import, self.db, self.lead, self.foreign, payload)
        for data in ({**payload, "source": "other"}, {**self.example("stix"), "receipt": payload["receipt"]}):
            self.denied(409, self.commit_import, data)
        edited = copy.deepcopy(payload)
        edited["payload"]["runs"][0]["results"][0]["message"]["text"] += " changed"
        self.denied(409, self.commit_import, edited)
        with patch.object(exchange.time, "time", return_value=9_999_999_999):
            self.denied(409, self.commit_import, payload)
        self.assertEqual(self.db.execute("SELECT count(*) FROM records").fetchone()[0], 0)

    def test_failed_batch_rolls_back_every_record_and_audit(self):
        payload = self.example()
        original = payload["payload"]["runs"][0]["results"][0]
        payload["payload"]["runs"][0]["results"].append({**original,"ruleId":"second"})
        payload["receipt"] = self.preview(payload)["receipt"]
        pre = self.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        self.db.execute("""CREATE TEMP TRIGGER exercise_failure BEFORE INSERT ON records
                        WHEN NEW.title LIKE 'second%' BEGIN SELECT RAISE(ABORT,'simulation'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.commit_import(payload)
        for table in ("import_keys", "records"):
            self.assertEqual(self.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0], pre)
        self.db.execute("DROP TRIGGER exercise_failure")
        self.assertEqual(self.commit_import(payload)["created"], 2)

    def test_import_validation_and_size_bounds(self):
        self.denied(400, self.preview, {**self.example(), "payload": '{"version":"2.1.0","version":"2.1.0"}'})
        self.denied(413, self.preview, {**self.example(), "payload":" " * (exchange.MAX_IMPORT+1)})
        self.denied(400, self.preview, {**self.example("stix"), "payload":{"type":"bundle","objects":[]}})
        bad = self.example()
        bad["payload"]["runs"][0]["results"][0]["level"] = {}
        self.denied(400, self.preview, bad)
        bad = self.example()
        bad["payload"]["runs"][0]["results"] *= 501
        self.denied(413, self.preview, bad)

    def test_private_brief_independence_stale_update_and_reset(self):
        brief = exchange.save_brief(*self.args, dict(revision=0,contact_name="callback-marker",
                                                     callback="training-number",organization="duty"))
        self.denied(403, exchange.verify_brief, *self.args, dict(revision=1))
        self.denied(403, exchange.save_brief, self.db, self.second, self.case, dict(revision=1))
        self.denied(403, exchange.verify_brief, self.db, self.viewer, self.case, dict(revision=1))
        self.denied(404, exchange.get_brief, self.db, self.other, self.case)
        attested = exchange.verify_brief(self.db,self.second,self.case,dict(revision=brief["revision"]))
        amended = exchange.save_brief(*self.args, dict(revision=attested["revision"],notes="Updated during shift"))
        self.assertEqual((attested["verified_by"],attested["verified_at"]),
                         (amended["verified_by"],amended["verified_at"]))
        self.denied(409, exchange.save_brief, *self.args, dict(revision=1, callback="stale"))
        reset = exchange.save_brief(*self.args, dict(revision=amended["revision"],callback="new-number"))
        self.assertIsNone(reset["verified_by"])
        self.assertIsNone(reset["verified_at"])
        self.assertTrue(attested["can_verify"])

    def test_reports_scoped_complete_and_callback_redacted(self):
        incident = self.record("incident", impact="IMPACT A", details="Decision A")
        other = self.record("incident", impact="IMPACT B")
        domain.save_record(*self.args, dict(status="resolved",revision=1), incident["id"])
        self.attachment(incident["id"])
        exchange.save_brief(*self.args, dict(revision=0,contact_name="restricted-name",callback="restricted-callback"))
        external = domain.save_record(self.db,self.other,self.foreign,dict(kind="incident",title="Foreign marker"))
        for fmt in ("json", "csv", "markdown", "manifest", "audit", "summary", "handoff"):
            target = incident["id"] if fmt == "handoff" else None
            _, _, content = exchange.export_case(self.db, self.viewer, self.case, fmt, target)
            for marker in (b"restricted-name",b"restricted-callback",b"Foreign marker"):
                self.assertNotIn(marker, content)
            if fmt == "handoff":
                self.assertIn(b"IMPACT A", content)
                self.assertIn(b"resolved", content)
                self.assertNotIn(b"IMPACT B", content)
                self.assertNotIn(other["id"].encode(), content)
            self.denied(404, exchange.export_case, self.db,self.other,self.case,fmt,target)
        self.denied(400, exchange.export_case, *self.args, "handoff")
        self.denied(404, exchange.export_case, *self.args, "handoff", external["id"])

    def test_csv_formula_and_markdown_markup_stay_literal(self):
        self.record("task", details=" \t=2+2", source="![reference](https://example.invalid/a)")
        csv_data = exchange.export_case(*self.args, "csv")[2].decode()
        row = list(csv.DictReader(io.StringIO(csv_data)))[0]
        self.assertTrue(row["details"].startswith("'"))
        md = exchange.export_case(*self.args, "markdown")[2].decode()
        self.assertIn("\n    ![reference](https://example.invalid/a)\n", md)

    def test_corrupt_bytes_fail_manifest_and_backup_without_partial_file(self):
        ev = self.attachment()
        manifest = json.loads(exchange.export_case(*self.args, "manifest")[2])
        self.assertEqual(manifest["evidence"][0]["sha256"], ev["sha256"])
        self.db.execute("UPDATE evidence SET content=zeroblob(size) WHERE id=?", (ev["id"],))
        self.denied(409, exchange.export_case, *self.args, "manifest")
        dest = self.root / "failed.sqlite"
        self.denied(409, exchange.backup, self.path, dest)
        self.assertFalse(dest.exists())
        self.assertFalse(list(self.root.glob(".opzro-copy-*")))

    def test_missing_evidence_row_blocks_case_manifest_and_recovery(self):
        ev = self.attachment()
        self.db.execute("DELETE FROM evidence WHERE id=?", (ev["id"],))
        self.denied(409, exchange.export_case, *self.args, "manifest")
        destination = self.root / "missing-row.sqlite"
        self.denied(409, exchange.backup, self.path, destination)
        self.assertFalse(destination.exists())

    def test_recovery_restores_signoffs_memberships_and_wal_after_sanitization(self):
        finding = self.record("finding")
        self.record("incident", impact="owned")
        ev = self.attachment(finding["id"])
        args = self.db, self.second, self.case, finding["id"]
        domain.review(*args, dict(revision=1,result="planned",expected="Fixed configuration"))
        domain.review(*args, dict(revision=1,result="pass",observed="Evidence checked",evidence_id=ev["id"]))
        domain.save_record(*self.args,dict(revision=1,status="resolved"),finding["id"])
        self.db.execute("INSERT INTO sessions VALUES('session-token',1,'unique-session-secret',99999999)")
        self.db.execute("INSERT INTO login_limits VALUES('training-bucket',1,1)")
        self.preview(self.example())
        archived = self.root / "backup.sqlite"
        exchange.backup(self.path, archived)
        self.assertEqual(archived.stat().st_mode & 0o777,0o600)
        self.assertNotIn(b"unique-session-secret",archived.read_bytes())
        self.denied(409, exchange.backup,self.path,archived)
        folder = self.root / "rehearsal"
        folder.mkdir(mode=0o700)
        restored = folder / server.DB_NAME
        exchange.restore(archived,restored)
        self.denied(409,exchange.restore,archived,restored)
        with closing(server.connect(restored)) as db:
            for table in ("sessions","login_limits","import_receipts"):
                self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0],0)
            self.assertEqual(domain.evidence_bytes(db,self.viewer,self.case,ev["id"])[1],b"synthetic\0bytes")
            self.assertEqual(domain.cases_for(db,self.viewer)[0]["id"],self.case)
            self.assertEqual(domain.get_record(db,self.viewer,self.case,finding["id"])["validated_revision"],1)
            self.assertEqual(domain.snapshot(db,self.viewer,self.case)["counts"]["open_incidents"],1)
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0],"wal")
            with server.transaction(db):
                initial = json.loads(exchange.export_case(db,self.viewer,self.case,"manifest")[2])["evidence"]
                with closing(server.connect(restored)) as writer, server.transaction(writer,write=True):
                    domain.add_evidence(writer,self.lead,self.case,dict(name="new.bin",content_base64=""))
                stable = json.loads(exchange.export_case(db,self.viewer,self.case,"manifest")[2])["evidence"]
            self.assertEqual(initial,stable)
            self.assertEqual(len(json.loads(exchange.export_case(db,self.viewer,self.case,"manifest")[2])["evidence"]),2)
        self.assertEqual(self.db.execute("SELECT count(*) FROM sessions").fetchone()[0],1)

    def test_malformed_schema_unexpected_triggers_and_existing_destinations_rejected(self):
        malformed = self.root / "not-a-database"
        malformed.write_bytes(b"synthetic junk input")
        folder = self.root / "restore"
        folder.mkdir(mode=0o700)
        dest = folder / server.DB_NAME
        self.denied(409, exchange.restore,malformed,dest)
        self.db.execute("CREATE TRIGGER unexpected AFTER DELETE ON sessions BEGIN DELETE FROM cases; END")
        self.denied(409, exchange.restore,self.path,dest)
        self.assertFalse(dest.exists())
        self.db.execute("DROP TRIGGER unexpected")
        (folder / "operator-notes").touch()
        self.denied(409, exchange.restore,self.path,dest)
        (folder / "operator-notes").unlink()
        dest.symlink_to(self.root / "missing")
        self.denied(409, exchange.restore,self.path,dest)


if __name__ == "__main__":
    unittest.main()
