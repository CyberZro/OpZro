from contextlib import closing
import base64
import json
from pathlib import Path
import tempfile
import unittest

import domain
import exchange
import operations
import server


class PilotOperationsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / server.DB_NAME
        server.initialize(self.path)
        self.db = server.connect(self.path)
        self.addCleanup(self.db.close)
        with server.transaction(self.db, write=True):
            users = (
                ("owner", "analyst"),
                ("peer", "analyst"),
                ("third", "analyst"),
                ("view", "viewer"),
                ("outside", "analyst"),
            )
            for name, role in users:
                setattr(self, name, server.add_user(self.db, name, "synthetic test passphrase", role))
            self.case = domain.create_case(self.db, self.owner, {"title": "synthetic confidential label"})["id"]
            self.foreign = domain.create_case(self.db, self.outside, {"title": "Other case"})["id"]
            for operator in (self.peer, self.third, self.view):
                server.change_membership(self.db, self.case, operator, True)

    def test_pending_review_recovery_preserves_evidence_and_newer_failure(self):
        f = domain.save_record(self.db, self.owner, self.case, {"title": "Training finding", "kind": "finding"})
        eid = domain.add_evidence(
            self.db,
            self.owner,
            self.case,
            {
                "name": "fixture.txt",
                "record_id": f["id"],
                "content_base64": base64.b64encode(b"training evidence").decode(),
            },
        )["id"]
        plan = {"revision": 1, "result": "planned", "expected": "Expected audit result"}
        domain.review(self.db, self.peer, self.case, f["id"], plan)
        existing = domain.review(self.db, self.third, self.case, f["id"], plan)
        pid = next(r["id"] for r in existing["reviews"] if r["reviewer"] == "peer")
        result = {"revision": 1, "result": "pass", "observed": "Observed audit result", "evidence_id": eid}
        domain.review(self.db, self.third, self.case, f["id"], result)
        data = {"revision": 1, "review_id": pid, "reason": "Operator left the shift", "action": "cancel"}
        with self.assertRaisesRegex(domain.DomainError, "Only the engagement owner"):
            domain.recover_review(self.db, self.third, self.case, f["id"], data)
        server.disable_user(self.db, "peer")
        with self.assertRaisesRegex(domain.DomainError, "unfinished reviews"):
            domain.save_record(self.db, self.owner, self.case, {"revision": 1, "status": "resolved"}, f["id"])
        updated = domain.recover_review(self.db, self.owner, self.case, f["id"], data)
        self.assertEqual(next(r["result"] for r in updated["reviews"] if r["id"] == pid), "cancelled")
        self.assertTrue(any(event["action"] == "review.cancelled" for event in updated["timeline"]))
        with self.assertRaisesRegex(domain.DomainError, "already completed or cancelled"):
            domain.recover_review(self.db, self.owner, self.case, f["id"], data)
        domain.review(self.db, self.third, self.case, f["id"], plan)
        domain.review(self.db, self.third, self.case, f["id"], dict(result, result="fail"))
        with self.assertRaisesRegex(domain.DomainError, "independent passing"):
            domain.save_record(self.db, self.owner, self.case, {"revision": 1, "status": "resolved"}, f["id"])
        domain.review(self.db, self.third, self.case, f["id"], plan)
        domain.review(self.db, self.third, self.case, f["id"], result)
        self.assertEqual(
            domain.save_record(self.db, self.owner, self.case, {"revision": 1, "status": "resolved"}, f["id"])[
                "validated_revision"
            ],
            1,
        )

    def test_reassignment_validation(self):
        f = domain.save_record(
            self.db, self.owner, self.case, {"title": "Test review ownership", "kind": "finding"}
        )
        data = domain.review(
            self.db,
            self.peer,
            self.case,
            f["id"],
            {"revision": 1, "expected": "original expectation", "result": "planned"},
        )
        options = {
            "action": "reassign",
            "review_id": data["reviews"][0]["id"],
            "reason": "Shift change",
            "revision": 1,
        }
        with self.assertRaises(domain.DomainError):
            domain.recover_review(
                self.db, self.owner, self.case, f["id"], dict(options, assignee_id=self.owner["id"])
            )
        with self.assertRaises(domain.DomainError):
            domain.recover_review(
                self.db, self.owner, self.case, f["id"], dict(options, assignee_id=self.outside["id"])
            )
        new = domain.recover_review(
            self.db, self.owner, self.case, f["id"], dict(options, assignee_id=self.third["id"])
        )
        self.assertEqual(
            (new["reviews"][0]["result"], new["reviews"][0]["expected"], new["reviews"][0]["reviewer_id"]),
            ("planned", "original expectation", self.third["id"]),
        )

    def test_case_policy_offboarding_and_transfer(self):
        operations.require_capability(self.db, self.view, self.case, "viewer_brief")
        data = {"action": "policy", "viewer_exports": False, "viewer_brief": False}
        with self.assertRaises(domain.DomainError):
            operations.manage(self.db, self.peer, self.case, data)
        operations.manage(self.db, self.owner, self.case, data)
        for capability in ("viewer_exports", "viewer_brief"):
            with self.assertRaises(domain.DomainError):
                operations.require_capability(self.db, self.view, self.case, capability)
        operations.manage(self.db, self.owner, self.case, {"action": "transfer", "id": self.peer["id"]})
        with self.assertRaises(domain.DomainError):
            operations.settings(self.db, self.owner, self.case)
        with self.assertRaisesRegex(domain.DomainError, "Transfer ownership"):
            operations.manage(self.db, self.peer, self.case, {"action": "revoke", "username": "peer"})
        operations.manage(self.db, self.peer, self.case, {"action": "revoke", "username": "view"})
        with self.assertRaisesRegex(domain.DomainError, "unavailable"):
            domain.require_access(self.db, self.view, self.case)

    def test_structured_assignee_and_deadline(self):
        fields = {
            "kind": "incident",
            "title": "Fictional alert queue",
            "status": "blocked",
            "blocked_reason": "Waiting for receipt",
            "due_at": "2026-12-04T10:00:00-06:00",
            "checklist": [{"done": True, "label": "Review source"}],
        }
        for forbidden in (self.view["id"], self.outside["id"], True):
            with self.assertRaises(domain.DomainError):
                domain.save_record(self.db, self.owner, self.case, dict(fields, assignee_id=forbidden))
        with self.assertRaises(domain.DomainError):
            domain.save_record(self.db, self.owner, self.case, dict(fields, due_at="2026-12-04T10:00:00"))
        saved = domain.save_record(self.db, self.owner, self.case, dict(fields, assignee_id=self.peer["id"]))
        record = domain.get_record(self.db, self.peer, self.case, saved["id"])
        self.assertEqual(record["operations"]["due_at"], "2026-12-04T16:00:00.000000Z")
        self.assertEqual(record["operations"]["assignee"], "peer")
        self.assertEqual(record["operations"]["checklist"], fields["checklist"])
        mine = domain.list_records(self.db, self.peer, self.case, {"assignee": "me"})
        self.assertEqual([r["id"] for r in mine["items"]], [saved["id"]])
        self.assertEqual(domain.list_records(self.db, self.owner, self.case, {"assignee": "me"})["total"], 0)
        domain.save_record(self.db, self.owner, self.case, {"revision": 1, "details": "update"}, saved["id"])
        meta = operations.record_meta(self.db, self.case, saved["id"])
        self.assertEqual(meta["checklist"], fields["checklist"])
        operations.manage(self.db, self.owner, self.case, {"action": "revoke", "username": "peer"})
        self.assertEqual(operations.record_meta(self.db, self.case, saved["id"])["assignee_active"], 0)

    def test_scoped_back_navigation_and_audit_filters(self):
        for title in ("Alpha", "Beta", "Gamma"):
            domain.save_record(self.db, self.owner, self.case, {"kind": "task", "title": title})
        first = domain.list_records(self.db, self.owner, self.case, {"sort": "title", "limit": "1"})
        second = domain.list_records(
            self.db, self.owner, self.case, {"sort": "title", "limit": "1", "cursor": first["next_cursor"]}
        )
        again = domain.list_records(
            self.db, self.owner, self.case, {"sort": "title", "limit": "1", "before": second["previous_cursor"]}
        )
        self.assertEqual(first["items"], again["items"])
        with self.assertRaises(domain.DomainError):
            domain.list_records(self.db, self.owner, self.case, {"limit": "1", "cursor": first["next_cursor"]})
        history = domain.audit_page(
            self.db, self.owner, self.case, {"actor": "owner", "action": "record.created", "q": "Beta"}
        )
        self.assertEqual(history["total"], 1)
        self.assertIsNotNone(history["items"][0]["record_id"])
        with self.assertRaises(domain.DomainError):
            domain.audit_page(self.db, self.owner, self.case, {"since": "2026-02-31"})
        self.assertEqual(operations.checkpoint(self.db, self.case), operations.checkpoint(self.db, self.case))

    def test_offline_ticket_import_and_safe_redacted_report(self):
        payload = {
            "schema": "opzro.ticket-observations.v1",
            "tickets": [
                {
                    "id": "QA-1",
                    "title": "sensitive test title",
                    "description": "sensitive note",
                    "status": "closed",
                    "assignee_id": self.outside["id"],
                }
            ],
        }
        request = {"format": "tickets", "source": "training fixture", "payload": payload}
        ticket = exchange.preview_import(self.db, self.owner, self.case, request)
        exchange.commit_import(self.db, self.owner, self.case, dict(request, receipt=ticket["receipt"]))
        row = domain.list_records(self.db, self.owner, self.case, {"kind": "task"})["items"][0]
        self.assertEqual(row["status"], "open")
        self.assertIn("QA-1", row["source"])
        redacted = exchange.export_case(self.db, self.owner, self.case, "redacted")[2]
        self.assertEqual(json.loads(redacted)["counts"]["records"], 1)
        for secret in ("sensitive", self.case, "training fixture", "QA-1"):
            self.assertNotIn(secret.encode(), redacted)

    def test_known_predecessor_restore(self):
        destination = Path(self.temp.name) / "restored"
        destination.mkdir(mode=0o700)
        for table in ("record_operations", "case_policy"):
            self.db.execute("DROP TABLE " + table)
        recovered = destination / server.DB_NAME
        exchange.restore(self.path, recovered)
        with closing(server.connect(recovered)) as connection:
            self.assertEqual(domain.cases_for(connection, self.view)[0]["id"], self.case)
            self.assertEqual(operations.policy(connection, self.case), {"viewer_exports": 1, "viewer_brief": 1})
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_schema WHERE name='case_policy'").fetchone())


if __name__ == "__main__":
    unittest.main()
