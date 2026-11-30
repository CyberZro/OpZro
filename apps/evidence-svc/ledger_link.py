"""Durable evidence receipts backed by the authoritative finding and ledger."""

import re
from uuid import UUID

import psycopg

from store import ArtifactStore


# ADR-0013 authenticates scoped-proxy audit writes at M2. M7 treats the
# resulting immutable event as authority and keeps SQLite as a projection only.
FINDING_EVIDENCE_EVENT = "FINDING_EVIDENCE_LINKED"
FINDING_EVIDENCE_PURPOSE = "FINDING_VALIDATION"
CAPTURE_EVENT_TYPES = ("PROXY_REQUEST_COMPLETED", "PROXY_REQUEST_INCOMPLETE")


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
    ) -> UUID:
        if not re.fullmatch(r"[0-9a-f]{64}", record_hash) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise MissingEvidence("Invalid evidence reference")
        if not self._store.verified(sha256):
            raise MissingEvidence("Invalid evidence artifact")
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
            row = conn.execute(
                """SELECT engagement_id, ledger_seq_id FROM verified_finding_evidence
                   WHERE record_hash = %s AND finding_id = %s AND sha256 = %s
                     AND (%s::uuid IS NULL OR engagement_id = %s)""",
                (record_hash, finding_id, sha256, engagement_id, engagement_id),
            ).fetchone()
            if row is None:
                raise MissingEvidence("Finding, ledger record and artifact do not form a valid link")
            owner, seq_id = row
            conn.execute(
                """INSERT INTO finding_evidence_receipts
                   (engagement_id, finding_id, sha256, ledger_seq_id, record_hash)
                   VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING""",
                (owner, finding_id, sha256, seq_id, record_hash),
            )
        return UUID(str(owner))

    @staticmethod
    def _ledger_associations(
        conn: psycopg.Connection[tuple[object, ...]], record_hashes: list[str],
        engagement_id: UUID | None,
    ) -> set[tuple[UUID, str, str, str]]:
        """Return only uniquely recorded, authoritative finding-evidence associations."""
        if not record_hashes:
            return set()
        rows = conn.execute(
            """SELECT engagement_id, finding_id, sha256, record_hash
               FROM verified_finding_evidence
               WHERE record_hash = ANY(%s::char(64)[])
                 AND (%s::uuid IS NULL OR engagement_id = %s)""",
            (record_hashes, engagement_id, engagement_id),
        ).fetchall()
        return {
            (UUID(str(owner)), str(finding_id), str(digest), str(record_hash))
            for owner, finding_id, digest, record_hash in rows
        }

    def _candidates(self, finding_id: str, engagement_id: UUID | None) -> tuple[UUID | None, list[str]]:
        with psycopg.connect(self._database_url) as conn:
            conn.read_only = True
            conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            owners = conn.execute(
                """SELECT engagement_id FROM findings
                   WHERE id = %s AND (%s::uuid IS NULL OR engagement_id = %s) LIMIT 2""",
                (finding_id, engagement_id, engagement_id),
            ).fetchall()
            if not owners:
                return None, []
            if len(owners) > 1:
                raise AmbiguousFinding("Specify engagement_id for this finding ID")
            owner = owners[0][0]
            links = conn.execute(
                """SELECT sha256::text FROM finding_evidence_receipts
                   WHERE engagement_id = %s AND finding_id = %s ORDER BY sha256""",
                (owner, finding_id),
            ).fetchall()
        return sorted({digest for digest, in links})
            with closing(self._open_index()) as db:
                links = db.execute(
                    """SELECT sha256, record_hash FROM evidence_links
                       WHERE engagement_id = ? AND finding_id = ?""",
                    (str(owner), finding_id),
                ).fetchall()
            links.extend(conn.execute(
                """SELECT sha256::text, record_hash::text FROM finding_evidence_receipts
                   WHERE engagement_id = %s AND finding_id = %s""", (owner, finding_id),
            ).fetchall())
            if not links:
                return owner, []
            hashes = list({record_hash for _, record_hash in links})
            live = self._ledger_associations(conn, hashes, UUID(str(owner)))
        return owner, sorted({
            digest for digest, record_hash in links
            if (UUID(str(owner)), finding_id, digest, record_hash) in live
        })

    def artifacts_with_owner(
        self, finding_id: str, engagement_id: UUID | None = None,
    ) -> tuple[UUID | None, list[str]]:
        owner, candidates = self._candidates(finding_id, engagement_id)
        return owner, [digest for digest in candidates if self._store.verified(digest)]

    def artifacts(self, finding_id: str, engagement_id: UUID | None = None) -> list[str]:
        return self.artifacts_with_owner(finding_id, engagement_id)[1]

    def has_linked_evidence(self, finding_id: str, engagement_id: UUID | None = None) -> bool:
        return bool(self.artifacts(finding_id, engagement_id))

    def has_live_artifact_link(self, engagement_id: UUID, sha256: str) -> bool:
        """Require an authoritative ledger association before a CAS object can be read."""
        with psycopg.connect(self._database_url) as conn:
            conn.read_only = True
            conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            direct = conn.execute(
                """SELECT 1 FROM immutable_audit_log
                   WHERE engagement_id = %s
                     AND payload->>'event_type' = 'PROXY_REQUEST_COMPLETED'
                     AND payload->>'actor_kind' = 'SYSTEM'
                     AND payload->>'actor_id' = 'scoped-proxy'
                     AND payload->'payload'->>'evidence_sha256' = %s
                     AND payload->'payload'->'evidence_acknowledged' = 'true'::jsonb
                   LIMIT 1""",
                (engagement_id, sha256),
            ).fetchone()
            if direct is not None:
                return True
            with closing(self._open_index()) as db:
                links = db.execute(
                    """SELECT finding_id, record_hash FROM evidence_links
                       WHERE engagement_id = ? AND sha256 = ?""",
                    (str(engagement_id), sha256),
                ).fetchall()
            links.extend(conn.execute(
                """SELECT finding_id, record_hash::text FROM finding_evidence_receipts
                   WHERE engagement_id = %s AND sha256 = %s""", (engagement_id, sha256),
            ).fetchall())
            if not links:
                return False
            record_hashes = list({record_hash for _, record_hash in links})
            live = self._ledger_associations(conn, record_hashes, engagement_id)
        return any(
            (engagement_id, finding_id, sha256, record_hash) in live
            for finding_id, record_hash in links
        )
