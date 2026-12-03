import copy
import json
from pathlib import Path
import unittest

from domain import DomainError
from snapshot_import import parse_cockpit


class SnapshotInteropTests(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads((Path(__file__).parent / "examples" / "cockpit.json").read_text())

    def test_ledger_identity_and_local_disposition(self):
        result = parse_cockpit(self.fixture)
        self.assertEqual([r["kind"] for r in result], ["finding", "task"])
        self.assertIn(self.fixture["engagementId"], result[0]["key"])
        self.assertIn("CONFIRMED", result[0]["details"])
        self.assertNotIn("status", result[0])
        self.assertEqual(result[0]["severity"], "medium")
        self.assertNotIn("mode", result[1])

    def test_foreign_engagement_duplicates_and_dangling_links(self):
        for fault in ("foreign", "duplicate", "link", "huge", "missing"):
            with self.subTest(fault=fault), self.assertRaises(DomainError):
                data = copy.deepcopy(self.fixture)
                if fault == "foreign":
                    data["tasks"][0]["task"]["engagement_id"] = "b" * 36
                elif fault == "duplicate":
                    data["findings"] *= 2
                elif fault == "link":
                    data["tasks"][0]["proposal_id"] = "absent"
                elif fault == "huge":
                    data["findings"][0]["cvss_score"] = 10**400
                else:
                    del data["engagementId"]
                parse_cockpit(data)
