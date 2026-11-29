"""Durable evidence receipts backed by the authoritative finding and ledger."""

import re
from uuid import UUID

import psycopg

from store import ArtifactStore


class MissingEvidence(LookupError):
    """The three references do not identify an intact, same-engagement link."""


class AmbiguousFinding(LookupError):
    """The caller must specify which engagement owns the intended finding."""


class LinkIndex:
    def __init__(self, database_url: str, store: ArtifactStore) -> None:
        self._database_url = database_url
        self._store = store

    def link(
        self, finding_id: str, sha256: str, record_hash: str, engagement_id: UUID | None = None,
    ) -> None:
        if not re.fullmatch(r"[0-9a-f]{64}", record_hash) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise MissingEvidence("Invalid evidence reference")
        with psycopg.connect(self._database_url) as conn:
            # record_hash is not UNIQUE in MS0. Do not guess which ledger row
            # the caller meant, even when only one owner contains this finding.
            rows = conn.execute(
                """SELECT l.seq_id, l.engagement_id
                   FROM immutable_audit_log AS l
                   JOIN findings AS f ON f.engagement_id = l.engagement_id AND f.id = %s
                   WHERE l.record_hash = %s AND (%s::uuid IS NULL OR l.engagement_id = %s)
                   ORDER BY l.seq_id LIMIT 2
                   FOR SHARE OF l, f""",
                (finding_id, record_hash, engagement_id, engagement_id),
            ).fetchall()
            if len(rows) != 1 or not self._store.verified(sha256):
                raise MissingEvidence("Finding, ledger record and artifact do not form a valid link")
            seq_id, owner = rows[0]
            conn.execute(
                """INSERT INTO finding_evidence_receipts
                       (engagement_id, finding_id, sha256, ledger_seq_id, record_hash)
                   VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING""",
                (owner, finding_id, sha256, seq_id, record_hash),
            )

    def _candidates(self, finding_id: str, engagement_id: UUID | None) -> list[str]:
        with psycopg.connect(self._database_url) as conn:
            conn.read_only = True
            conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            owners = conn.execute(
                """SELECT engagement_id FROM findings
                   WHERE id = %s AND (%s::uuid IS NULL OR engagement_id = %s) LIMIT 2""",
                (finding_id, engagement_id, engagement_id),
            ).fetchall()
            if not owners:
                return []
            if len(owners) > 1:
                raise AmbiguousFinding("Specify engagement_id for this finding ID")
            owner = owners[0][0]
            links = conn.execute(
                """SELECT sha256::text FROM finding_evidence_receipts
                   WHERE engagement_id = %s AND finding_id = %s ORDER BY sha256""",
                (owner, finding_id),
            ).fetchall()
        return sorted({digest for digest, in links})

    def artifacts(self, finding_id: str, engagement_id: UUID | None = None) -> list[str]:
        return [
            digest for digest in self._candidates(finding_id, engagement_id)
            if self._store.verified(digest)
        ]

    def has_linked_evidence(self, finding_id: str, engagement_id: UUID | None = None) -> bool:
        return any(self._store.verified(digest) for digest in self._candidates(finding_id, engagement_id))
