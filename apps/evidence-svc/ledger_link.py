"""Service-owned evidence links backed by the authoritative finding and ledger."""

import os
import re
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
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
    def __init__(self, root: Path, database_url: str, store: ArtifactStore) -> None:
        self._index = root.absolute() / "evidence-links.sqlite3"
        self._database_url = database_url
        self._store = store
        # SQLite otherwise creates its main database using 0666 and the
        # process umask. It derives journal/WAL permissions from this file.
        try:
            fd = os.open(self._index, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        with closing(self._open_index()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS evidence_links (
                    engagement_id TEXT NOT NULL, finding_id TEXT NOT NULL,
                    sha256 TEXT NOT NULL, record_hash TEXT NOT NULL,
                    PRIMARY KEY (engagement_id, finding_id, sha256, record_hash)
                ) WITHOUT ROWID
            """)

    def _open_index(self) -> sqlite3.Connection:
        # ArtifactStore owns a directory tree without untrusted writers.
        # Reject unsafe files restored into it before SQLite opens them.
        for suffix in ("", "-journal", "-wal", "-shm"):
            path = self._index.with_name(self._index.name + suffix)
            try:
                attributes = path.lstat()
            except FileNotFoundError:
                if suffix:
                    continue
                raise
            if (
                not stat.S_ISREG(attributes.st_mode) or attributes.st_mode & 0o077
                or attributes.st_uid != os.geteuid() or attributes.st_nlink != 1
            ):
                raise PermissionError("Unsafe evidence metadata file")
        return sqlite3.connect(self._index)

    def link(
        self, finding_id: str, sha256: str, record_hash: str, engagement_id: UUID | None = None,
    ) -> UUID:
        if not re.fullmatch(r"[0-9a-f]{64}", record_hash) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise MissingEvidence("Invalid evidence reference")
        if not self._store.verified(sha256):
            raise MissingEvidence("Invalid evidence artifact")
        with psycopg.connect(self._database_url) as conn:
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
