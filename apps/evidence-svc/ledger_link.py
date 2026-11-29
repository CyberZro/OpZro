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


LINK_EVENT_TYPE = "FINDING_EVIDENCE_LINKED"
EVIDENCE_PURPOSE = "finding_evidence"
CAPTURE_EVENT_TYPES = frozenset({"PROXY_REQUEST_COMPLETED", "PROXY_REQUEST_INCOMPLETE"})


class MissingEvidence(LookupError):
    """The references do not identify an intact, ledger-authorized evidence link."""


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

    @staticmethod
    def _capture_id(
        event: object, owner: UUID, finding_id: str, sha256: str,
    ) -> str | None:
        if not isinstance(event, dict) or (
            event.get("engagement_id") != str(owner)
            or event.get("actor_kind") != "SYSTEM"
            or event.get("actor_id") != "scoped-proxy"
            or event.get("event_type") != LINK_EVENT_TYPE
        ):
            return None
        payload = event.get("payload")
        if not isinstance(payload, dict) or (
            payload.get("engagement_id") != str(owner)
            or payload.get("finding_id") != finding_id
            or payload.get("evidence_sha256") != sha256
            or payload.get("evidence_purpose") != EVIDENCE_PURPOSE
            or payload.get("evidence_acknowledged") is not True
        ):
            return None
        capture_id = payload.get("capture_event_id")
        if not isinstance(capture_id, str):
            return None
        try:
            parsed = UUID(capture_id)
        except ValueError:
            return None
        return capture_id if str(parsed) == capture_id else None

    @staticmethod
    def _is_capture(event: object, owner: UUID, capture_id: str, sha256: str) -> bool:
        if not isinstance(event, dict) or (
            event.get("event_id") != capture_id
            or event.get("engagement_id") != str(owner)
            or event.get("actor_kind") != "SYSTEM"
            or event.get("actor_id") != "scoped-proxy"
            or event.get("event_type") not in CAPTURE_EVENT_TYPES
        ):
            return False
        payload = event.get("payload")
        return isinstance(payload, dict) and (
            payload.get("evidence_sha256") == sha256
            and payload.get("evidence_acknowledged") is True
        )

    def _ledger_owner(
        self, conn: psycopg.Connection[tuple[object, ...]], finding_id: str, sha256: str,
        record_hash: str, engagement_id: UUID | None,
    ) -> UUID | None:
        rows = conn.execute(
            """SELECT l.seq_id, l.engagement_id, l.payload, EXISTS (
                       SELECT 1 FROM findings f
                       WHERE f.engagement_id = l.engagement_id AND f.id = %s
                   )
               FROM immutable_audit_log l
               WHERE l.record_hash = %s AND (%s::uuid IS NULL OR l.engagement_id = %s)
               LIMIT 2""",
            (finding_id, record_hash, engagement_id, engagement_id),
        ).fetchall()
        if len(rows) != 1 or rows[0][3] is not True:
            return None
        sequence, owner = rows[0][0], rows[0][1]
        if not isinstance(sequence, int) or not isinstance(owner, UUID):
            return None
        capture_id = self._capture_id(rows[0][2], owner, finding_id, sha256)
        if capture_id is None:
            return None
        captures = conn.execute(
            """SELECT payload FROM immutable_audit_log
               WHERE engagement_id = %s AND payload ? 'actor_kind'
                 AND payload->>'event_id' = %s AND seq_id < %s
               LIMIT 2""",
            (owner, capture_id, sequence),
        ).fetchall()
        if len(captures) != 1 or not self._is_capture(captures[0][0], owner, capture_id, sha256):
            return None
        return owner

    def link(
        self, finding_id: str, sha256: str, record_hash: str, engagement_id: UUID | None = None,
    ) -> None:
        if not re.fullmatch(r"[0-9a-f]{64}", record_hash) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise MissingEvidence("Invalid evidence reference")
        with psycopg.connect(self._database_url) as conn:
            conn.read_only = True
            conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            owner = self._ledger_owner(conn, finding_id, sha256, record_hash, engagement_id)
        if owner is None or not self._store.verified(sha256):
            raise MissingEvidence("Finding, ledger record and artifact do not form a valid link")
        with closing(self._open_index()) as db, db:
            db.execute(
                """INSERT INTO evidence_links (engagement_id, finding_id, sha256, record_hash)
                   VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING""",
                (str(owner), finding_id, sha256, record_hash),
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
            with closing(self._open_index()) as db:
                links = db.execute(
                    """SELECT sha256, record_hash FROM evidence_links
                       WHERE engagement_id = ? AND finding_id = ?""",
                    (str(owner), finding_id),
                ).fetchall()
            if not links:
                return []
            valid = {
                digest for digest, record_hash in links
                if self._ledger_owner(conn, finding_id, digest, record_hash, owner) == owner
            }
        return sorted(valid)

    def artifacts(self, finding_id: str, engagement_id: UUID | None = None) -> list[str]:
        return [
            digest for digest in self._candidates(finding_id, engagement_id)
            if self._store.verified(digest)
        ]

    def has_linked_evidence(self, finding_id: str, engagement_id: UUID | None = None) -> bool:
        return any(self._store.verified(digest) for digest in self._candidates(finding_id, engagement_id))
