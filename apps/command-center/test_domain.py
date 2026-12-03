import base64
import hashlib
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import domain


def connect(path):
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


class CaseDomainTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "cases.sqlite"
        self.db = connect(self.path)
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
            CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,role TEXT,disabled INTEGER NOT NULL DEFAULT 0);
            INSERT INTO users(id,username,role) VALUES(1,'lead','analyst'),(2,'reviewer','analyst'),
              (3,'observer','viewer'),(4,'outside','analyst'),(5,'admin','admin');""")
        domain.init_schema(self.db)
        self.lead, self.reviewer, self.viewer, self.outside, self.admin = [
            dict(row) for row in self.db.execute("SELECT * FROM users ORDER BY id")]
        self.case = domain.create_case(self.db, self.lead, {"title": "Case A"})["id"]
        self.other = domain.create_case(self.db, self.outside, {"title": "Case B"})["id"]
        self.db.executemany("INSERT INTO members VALUES(?,?)", [(self.case, 2), (self.case, 3)])
        self.finding = self.record("finding")
        self.db.commit()

    def record(self, kind, **extra):
        return domain.save_record(self.db, self.lead, self.case, {"kind": kind, "title": "Sample", **extra})

    def attachment(self, record=None):
        return domain.add_evidence(self.db, self.lead, self.case, {
            "record_id": (record or self.finding)["id"], "name": "receipt.bin",
            "content_base64": base64.b64encode(b"\x00observation\xff").decode()})

    def deny(self, code, func, *args):
        with self.assertRaises(domain.DomainError) as raised:
            func(*args)
        self.assertEqual(raised.exception.status, code)

    def validation(self, result, **data):
        return domain.review(self.db, self.reviewer, self.case, self.finding["id"],
                             {"revision": 1, "result": result, **data})

    def test_authorization_including_all_case_reads(self):
        self.assertEqual([c["id"] for c in domain.cases_for(self.db, self.viewer)], [self.case])
        self.assertEqual(len(domain.cases_for(self.db, self.admin)), 2)
        self.deny(403, domain.create_case, self.db, self.viewer, {"title": "Unauthorized"})
        evidence = self.attachment()
        for operation, tail in [
                (domain.snapshot, ()), (domain.list_records, ({},)), (domain.audit_page, ({},)),
                (domain.get_record, (self.finding["id"],)), (domain.evidence_page, ({},)),
                (domain.evidence_bytes, (evidence["id"],))]:
            self.deny(404, operation, self.db, self.outside, self.case, *tail)
        for operation, tail in [(domain.save_record, ({"title": "Attempt", "kind": "task"},)),
                                (domain.add_evidence, ({"name": "x", "content_base64": ""},)),
                                (domain.review, (self.finding["id"], {"revision": 1}))]:
            self.deny(403, operation, self.db, self.viewer, self.case, *tail)
        self.assertEqual(domain.evidence_bytes(self.db, self.viewer, self.case, evidence["id"])[1],
                         b"\x00observation\xff")
        self.deny(404, domain.get_record, self.db, self.admin, self.other, self.finding["id"])
        self.deny(404, domain.evidence_bytes, self.db, self.admin, self.other, evidence["id"])
        self.deny(404, domain.save_record, self.db, self.admin, self.other,
                  {"kind": "task", "title": "Cross-link", "linked_id": self.finding["id"]})

    def test_review_requires_exact_revision_independent_actor_and_linked_evidence(self):
        args = (self.db, self.lead, self.case, self.finding["id"])
        self.deny(403, domain.review, *args, {"revision": 1, "result": "planned", "expected": "Signal"})
        evidence = self.attachment()
        self.deny(409, self.validation, "pass")
        self.validation("planned", expected="Signal reaches duty analyst")
        other = self.attachment(self.record("incident"))
        with self.assertRaises(domain.DomainError) as raised:
            self.validation("pass", observed="Wrong artefact", evidence_id=other["id"])
        self.assertEqual(raised.exception.status, 404)
        domain.save_record(self.db, self.lead, self.case, {"title": "Changed", "revision": 1}, self.finding["id"])
        with self.assertRaisesRegex(domain.DomainError, "record changed"):
            self.validation("pass", observed="Old result", evidence_id=evidence["id"])
        self.deny(409, domain.review, self.db, self.reviewer, self.case, self.finding["id"],
                  {"revision": 2, "result": "pass", "observed": "No new plan", "evidence_id": evidence["id"]})
        self.deny(409, domain.save_record, *args[:3], {"status": "closed", "revision": 2}, args[3])

    def test_review_newer_failure_blocks_closure(self):
        evidence = self.attachment()
        for verdict, date in (("pass", "2026-02-01"), ("fail", "2026-01-01")):
            with patch.object(domain, "_utc", return_value=date + "T10:01:00Z"):
                self.validation("planned", expected="All control events arrive")
                self.validation(verdict, observed="Validated offline", evidence_id=evidence["id"])
        self.deny(409, domain.save_record, self.db, self.lead, self.case,
                  {"revision": 1, "status": "resolved"}, self.finding["id"])

    def test_closure_and_reopen_bind_revisions(self):
        evidence = self.attachment()
        self.validation("planned", expected="No missing alerts")
        self.validation("pass", evidence_id=evidence["id"], observed="6/6 received")
        self.deny(409, domain.save_record, self.db, self.lead, self.case,
                  {"revision": 1, "status": "closed", "details": "Revised while closing"}, self.finding["id"])
        closed = domain.save_record(self.db, self.lead, self.case, {"status": "closed", "revision": 1}, self.finding["id"])
        self.assertEqual(closed["validated_revision"], 1)
        self.assertEqual(closed["revision"], 2)
        domain.save_record(self.db, self.lead, self.case, {"revision": 2, "status": "open"}, self.finding["id"])
        self.deny(409, domain.save_record, self.db, self.lead, self.case,
                  {"revision": 3, "status": "closed"}, self.finding["id"])

    def test_corrupt_evidence_blocks_download_review_and_closure(self):
        evidence = self.attachment()
        self.validation("planned", expected="6/6 captured")
        self.db.execute("UPDATE evidence SET size=size+1 WHERE id=?", (evidence["id"],))
        self.deny(409, domain.evidence_bytes, self.db, self.viewer, self.case, evidence["id"])
        with self.assertRaisesRegex(domain.DomainError, "integrity"):
            self.validation("pass", evidence_id=evidence["id"], observed="6/6")
        self.db.execute("UPDATE evidence SET size=size-1 WHERE id=?", (evidence["id"],))
        self.validation("pass", evidence_id=evidence["id"], observed="6/6")
        self.db.execute("UPDATE evidence SET content=zeroblob(size) WHERE id=?", (evidence["id"],))
        self.deny(409, domain.save_record, self.db, self.lead, self.case,
                  {"status": "closed", "revision": 1}, self.finding["id"])

    def test_receipts_detect_missing_rows_and_joint_digest_content_changes(self):
        evidence = domain.add_evidence(self.db, self.lead, self.case, {
            "record_id": self.finding["id"], "name": "original · audit · sample.txt",
            "content_base64": base64.b64encode(b"original").decode()})
        domain.verify_evidence_inventory(self.db)
        self.assertEqual(domain.evidence_bytes(self.db, self.viewer, self.case, evidence["id"])[1], b"original")
        modified = b"altered!"
        self.db.execute("UPDATE evidence SET content=?,sha256=? WHERE id=?",
                        (modified, hashlib.sha256(modified).hexdigest(), evidence["id"]))
        self.deny(409, domain.verify_evidence_inventory, self.db, self.case)
        self.deny(409, domain.evidence_bytes, self.db, self.viewer, self.case, evidence["id"])
        self.db.execute("DELETE FROM evidence WHERE id=?", (evidence["id"],))
        self.deny(409, domain.verify_evidence_inventory, self.db)
        domain.verify_evidence_inventory(self.db, self.other)

    def test_input_limits_invalid_reference_and_literal_search(self):
        self.deny(400, domain.add_evidence, self.db, self.lead, self.case,
                  {"name": "../../data", "content_base64": ""})
        self.deny(400, domain.add_evidence, self.db, self.lead, self.case,
                  {"name": "bad", "content_base64": "%%"})
        self.deny(400, domain.save_record, self.db, self.lead, self.case,
                  {"kind": "invalid", "title": "bad"})
        self.deny(400, domain.save_record, self.db, self.lead, self.case,
                  {"kind": "incident", "revision": 1}, self.finding["id"])
        self.deny(400, domain.save_record, self.db, self.lead, self.case,
                  {"linked_id": self.finding["id"], "revision": 1}, self.finding["id"])
        self.deny(400, domain.list_records, self.db, self.lead, self.case, {"limit": "101"})
        self.assertEqual(domain.list_records(self.db, self.lead, self.case, {"q": "%_"})["items"], [])
        self.deny(400, domain.save_record, self.db, self.lead, self.case, {"kind": "task", "title": chr(0xdc80)})
        item = self.record("intel", source="Source_100%_complete")
        result = domain.list_records(self.db, self.viewer, self.case, {"q": "%_"})
        self.assertEqual([row["id"] for row in result["items"]], [item["id"]])

    def test_keyset_cursor_scope_equal_sort_keys_and_intervening_insert(self):
        frozen = "2026-01-01T09:00:00.000000Z"
        with patch.object(domain, "_utc", return_value=frozen):
            ids = [self.record("task", title=f"Review {i}")["id"] for i in range(5)]
        first = domain.list_records(self.db, self.lead, self.case, {"limit": 2, "kind": "task"})
        cursor = first["next_cursor"]
        self.record("task", title="Newer record")
        rest = domain.list_records(self.db, self.lead, self.case, {"cursor": cursor, "kind": "task"})
        self.assertEqual([i["id"] for i in first["items"] + rest["items"]], sorted(ids, reverse=True))
        self.assertEqual(rest["total"], 6)
        self.deny(400, domain.list_records, self.db, self.admin, self.other, {"cursor": cursor, "kind": "task"})
        self.deny(400, domain.list_records, self.db, self.admin, self.case, {"cursor": cursor, "kind": "intel"})
        self.deny(400, domain.audit_page, self.db, self.admin, self.case, {"cursor": cursor})
        self.deny(400, domain.list_records, self.db, self.lead, self.case, {"cursor": "X" + cursor, "kind": "task"})
        self.db.execute("DELETE FROM members WHERE user_id=? AND case_id=?", (self.lead["id"], self.case))
        self.deny(404, domain.list_records, self.db, self.lead, self.case, {"cursor": cursor, "kind": "task"})

    def test_aggregate_totals_search_and_audit_remain_complete(self):
        for i in range(110):
            self.record("incident", title=f"Investigate {i}", details="Sentinel" if i == 2 else "")
        snap = domain.snapshot(self.db, self.viewer, self.case)
        self.assertEqual(snap["counts"]["open_incidents"], 110)
        self.record("incident", status="resolved")
        self.assertEqual(domain.list_records(self.db, self.viewer, self.case,
                         {"active": "1", "kind": "incident"})["total"], 110)
        self.assertEqual(len(snap["recent_records"]), 8)
        self.assertEqual(len(snap["recent_audit"]), 8)
        self.assertEqual(domain.list_records(self.db, self.viewer, self.case, {"q": "Sentinel"})["total"], 1)
        first = domain.audit_page(self.db, self.viewer, self.case, {"limit": 2})
        self.record("task", title="Intervening")
        second = domain.audit_page(self.db, self.viewer, self.case, {"cursor": first["next_cursor"]})
        self.assertGreater(min(r["id"] for r in first["items"]), max(r["id"] for r in second["items"]))
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM audit WHERE case_id=?", (self.case,))

    def test_audit_failure_and_mutation_rollback_together(self):
        self.db.execute("""CREATE TRIGGER reject_event BEFORE INSERT ON audit BEGIN
            SELECT RAISE(ABORT,'simulated audit outage'); END""")
        self.db.commit()
        with self.assertRaises(sqlite3.IntegrityError), self.db:
            self.db.execute("BEGIN IMMEDIATE")
            domain.save_record(self.db, self.lead, self.case, {"revision": 1, "title": "Lost audit"}, self.finding["id"])
        after = domain.get_record(self.db, self.lead, self.case, self.finding["id"])
        self.assertEqual((after["title"], after["revision"]), ("Sample", 1))

    def test_simultaneous_updates_preserve_one_revision_and_audit(self):
        barrier = threading.Barrier(2)
        outcomes = []
        def worker(title):
            conn = connect(self.path)
            try:
                barrier.wait(timeout=5)
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    domain.save_record(conn, self.lead, self.case, {"revision": 1, "title": title}, self.finding["id"])
                outcomes.append(200)
            except domain.DomainError as error:
                outcomes.append(error.status)
            finally:
                conn.close()
        threads = [threading.Thread(target=worker, args=(name,)) for name in ("Update A", "Update B")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(sorted(outcomes), [200, 409])
        result = domain.get_record(self.db, self.lead, self.case, self.finding["id"])
        self.assertEqual(result["revision"], 2)
        self.assertIn(result["title"], ("Update A", "Update B"))
        self.assertEqual(self.db.execute("SELECT count(*) FROM audit WHERE action='record.updated'").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
