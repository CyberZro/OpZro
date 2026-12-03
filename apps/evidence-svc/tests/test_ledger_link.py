import asyncio
import hashlib
import json
import os
import sqlite3
import stat
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from ledger_link import (
    FINDING_EVIDENCE_EVENT,
    FINDING_EVIDENCE_PURPOSE,
    AmbiguousFinding,
    LinkIndex,
    MissingEvidence,
)
from store import ArtifactStore


@pytest.fixture
def migrated_database() -> Iterator[str]:
    url = os.getenv("EVIDENCE_TEST_DATABASE_URL")
    if not url:
        pytest.skip("EVIDENCE_TEST_DATABASE_URL selects a disposable PostgreSQL database")
    schema = "evidence_test_" + uuid4().hex
    with psycopg.connect(url, autocommit=True) as admin:
        name = sql.Identifier(schema)
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(name))
        try:
            isolated = make_conninfo(url, options=f"-c search_path={schema}")
            with psycopg.connect(isolated, autocommit=True) as conn:
                assert conn.execute("SELECT current_schema()").fetchone() == (schema,)
                for migration in sorted((Path(__file__).resolve().parents[3] / "db/migrations").glob("*.sql")):
                    with conn.transaction():
                        conn.execute(migration.read_text())
            yield isolated
        finally:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(name))


@dataclass(frozen=True)
class Seed:
    engagement_id: UUID
    finding_id: str
    transition_hash: str
    capture_hash: str
    audit_hash: str


def seed_ledger(
    database_url: str, finding_id: str = "F-1", evidence_sha256: str | None = None, *,
    link_payload_changes: dict[str, object] | None = None,
    capture_payload_changes: dict[str, object] | None = None,
    link_event_changes: dict[str, object] | None = None,
    capture_event_changes: dict[str, object] | None = None,
) -> Seed:
    engagement = uuid4()
    common = {"event_id": str(uuid4()), "engagement_id": str(engagement), "occurred_at": "2026-01-01T00:00:00Z"}
    transition: dict[str, object] = {
        **common, "from_state": "EVIDENCE_VERIFICATION", "to_state": "REMEDIATION_SYNTHESIS",
        "actor_type": "HUMAN_OPERATOR", "actor_id": "reviewer", "hitl_signature": None,
    }
    capture_id = uuid4()
    audit_payload: dict[str, object] = {"reason": "SCOPE_DENIED"}
    if evidence_sha256 is not None:
        audit_payload = {"evidence_sha256": evidence_sha256, "evidence_acknowledged": True}
        audit_payload.update(capture_payload_changes or {})
    capture: dict[str, object] = {
        **common, "event_id": str(capture_id), "actor_kind": "SYSTEM", "actor_id": "scoped-proxy",
        "event_type": "PROXY_REQUEST_COMPLETED" if evidence_sha256 is not None else "policy.denied",
        "payload": audit_payload,
    }
    capture.update(capture_event_changes or {})
    events = [transition, capture]
    if evidence_sha256 is not None:
        link_payload: dict[str, object] = {
            "engagement_id": str(engagement),
            "finding_id": finding_id,
            "evidence_sha256": evidence_sha256,
            "evidence_purpose": FINDING_EVIDENCE_PURPOSE,
            "capture_event_id": str(capture_id),
            "evidence_acknowledged": True,
        }
        link_payload.update(link_payload_changes or {})
        link: dict[str, object] = {
            **common, "event_id": str(uuid4()), "actor_kind": "SYSTEM", "actor_id": "scoped-proxy",
            "event_type": FINDING_EVIDENCE_EVENT, "payload": link_payload,
        }
        link.update(link_event_changes or {})
        events.append(link)
    digests: list[str] = []
    with psycopg.connect(database_url) as conn:
        conn.execute("INSERT INTO engagements (id, current_state) VALUES (%s, 'REMEDIATION_SYNTHESIS')", (engagement,))
        conn.execute(
            "INSERT INTO findings (engagement_id, id, title, confidence_score) VALUES (%s, %s, 'Example', 0.5)",
            (engagement, finding_id),
        )
        previous = "0" * 64
        for event in events:
            payload = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            digest = hashlib.sha256(bytes.fromhex(previous) + payload.encode()).hexdigest()
            conn.execute(
                "INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash) VALUES (%s::jsonb, %s, %s)",
                (payload, previous, digest),
            )
            digests.append(digest)
            previous = digest
    return Seed(engagement, finding_id, digests[0], digests[1], digests[-1])


def upload(store: ArtifactStore, data: bytes) -> str:
    async def chunks() -> AsyncIterator[bytes]:
        yield data

    digest, _ = asyncio.run(store.put(chunks()))
    return digest


def test_metadata_is_private_on_a_traversable_root(tmp_path: Path) -> None:
    tmp_path.chmod(0o755)
    prior_umask = os.umask(0o022)
    try:
        store = ArtifactStore(tmp_path)
        LinkIndex(tmp_path, "unused", store)
    finally:
        os.umask(prior_umask)
    index = tmp_path / "evidence-links.sqlite3"
    assert stat.S_IMODE(index.stat().st_mode) == 0o600
    index.chmod(0o644)
    with pytest.raises(PermissionError):
        LinkIndex(tmp_path, "unused", store)


@pytest.mark.parametrize("suffix", ["", "-journal", "-wal", "-shm"])
def test_metadata_symlinks_are_refused(tmp_path: Path, suffix: str) -> None:
    root = tmp_path / "cas"
    store = ArtifactStore(root)
    outside = tmp_path / "outside"
    outside.write_bytes(b"preserve")
    (root / ("evidence-links.sqlite3" + suffix)).symlink_to(outside)
    with pytest.raises(PermissionError):
        LinkIndex(root, "unused", store)
    assert outside.read_bytes() == b"preserve"


def test_retries_persist_deduplicated_authoritative_link(migrated_database: str, tmp_path: Path) -> None:
    raw = b"alpha"
    digest = hashlib.sha256(raw).hexdigest()
    seed = seed_ledger(migrated_database, evidence_sha256=digest)
    store = ArtifactStore(tmp_path)
    index = LinkIndex(tmp_path, migrated_database, store)
    assert upload(store, raw) == digest
    with ThreadPoolExecutor(4) as pool:
        attempts = [pool.submit(index.link, seed.finding_id, digest, seed.audit_hash) for _ in range(6)]
        for attempt in attempts:
            attempt.result()
    index.link(seed.finding_id, digest, seed.audit_hash, seed.engagement_id)
    restarted = LinkIndex(tmp_path, migrated_database, ArtifactStore(tmp_path))
    assert restarted.artifacts(seed.finding_id) == [digest]
    assert restarted.has_linked_evidence(seed.finding_id)
    with psycopg.connect(migrated_database) as conn:
        assert conn.execute("SELECT status FROM findings WHERE id = %s", (seed.finding_id,)).fetchone() == ("HYPOTHESIS",)


def test_shared_finding_id_requires_owner_on_lookup(migrated_database: str, tmp_path: Path) -> None:
    raw = b"left"
    digest = hashlib.sha256(raw).hexdigest()
    left = seed_ledger(migrated_database, evidence_sha256=digest)
    right = seed_ledger(migrated_database)
    store = ArtifactStore(tmp_path)
    assert upload(store, raw) == digest
    index = LinkIndex(tmp_path, migrated_database, store)
    index.link(left.finding_id, digest, left.audit_hash)
    with pytest.raises(MissingEvidence):
        index.link(left.finding_id, digest, left.audit_hash, right.engagement_id)
    with pytest.raises(AmbiguousFinding):
        index.artifacts(left.finding_id)
    with pytest.raises(AmbiguousFinding):
        index.has_linked_evidence(left.finding_id)
    assert index.artifacts(left.finding_id, left.engagement_id) == [digest]
    assert not index.has_linked_evidence(right.finding_id, right.engagement_id)
    assert index.has_live_artifact_link(left.engagement_id, digest)
    assert not index.has_live_artifact_link(right.engagement_id, digest)


def test_ledger_payload_scopes_artifact_without_finding_link(migrated_database: str, tmp_path: Path) -> None:
    raw = b"proxy evidence"
    digest = hashlib.sha256(raw).hexdigest()
    owner = seed_ledger(migrated_database, evidence_sha256=digest)
    other = seed_ledger(migrated_database)
    store = ArtifactStore(tmp_path)
    assert upload(store, raw) == digest
    index = LinkIndex(tmp_path, migrated_database, store)
    assert index.has_live_artifact_link(owner.engagement_id, digest)
    assert not index.has_live_artifact_link(other.engagement_id, digest)


def test_revalidates_blob_finding_and_ledger(migrated_database: str, tmp_path: Path) -> None:
    raw = b"valid evidence"
    digest = hashlib.sha256(raw).hexdigest()
    seed = seed_ledger(
        migrated_database, evidence_sha256=digest,
        capture_event_changes={"event_type": "PROXY_REQUEST_INCOMPLETE"},
    )
    other = seed_ledger(
        migrated_database, "other", evidence_sha256=digest,
        capture_event_changes={"event_type": "PROXY_REQUEST_INCOMPLETE"},
    )
    store = ArtifactStore(tmp_path)
    assert upload(store, raw) == digest
    index = LinkIndex(tmp_path, migrated_database, store)
    for name, artifact, record in [
        (seed.finding_id, "f"*64, seed.audit_hash), (seed.finding_id, digest, "f"*64),
        (seed.finding_id, digest, seed.transition_hash), (seed.finding_id, digest, seed.capture_hash),
        (seed.finding_id, digest, other.audit_hash), ("missing", digest, seed.audit_hash),
    ]:
        with pytest.raises(MissingEvidence):
            index.link(name, artifact, record)
    index.link(seed.finding_id, digest, seed.audit_hash)
    assert index.has_live_artifact_link(seed.engagement_id, digest)
    blob = store.path_for(digest)
    blob.write_bytes(b"wrong content")
    assert not index.has_linked_evidence(seed.finding_id)
    with pytest.raises(MissingEvidence):
        index.link(seed.finding_id, digest, seed.audit_hash)
    blob.unlink()
    assert index.artifacts(seed.finding_id) == []
    assert upload(store, raw) == digest
    assert index.artifacts(seed.finding_id) == [digest]
    # Durable receipts preserve the owning finding. A stale local index
    # cannot remove or transfer the PostgreSQL association.
    with pytest.raises(psycopg.errors.ForeignKeyViolation), psycopg.connect(migrated_database) as conn:
        conn.execute("DELETE FROM findings WHERE engagement_id = %s", (seed.engagement_id,))
    assert index.has_live_artifact_link(seed.engagement_id, digest)



def test_hash_collision_in_ledger_is_ambiguous(migrated_database: str, tmp_path: Path) -> None:
    raw = b"sample"
    digest = hashlib.sha256(raw).hexdigest()
    seed = seed_ledger(
        migrated_database, evidence_sha256=digest,
        capture_event_changes={"event_type": "PROXY_REQUEST_INCOMPLETE"},
    )
    store = ArtifactStore(tmp_path)
    assert upload(store, raw) == digest
    index = LinkIndex(tmp_path, migrated_database, store)
    index.link(seed.finding_id, digest, seed.audit_hash)
    # MS0 allows duplicate hashes; inject duplicate rows only in this test schema.
    with psycopg.connect(migrated_database) as conn:
        conn.execute(
            """INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash)
               SELECT payload, prev_record_hash, record_hash FROM immutable_audit_log WHERE record_hash = %s""",
            (seed.audit_hash,),
        )
    with pytest.raises(MissingEvidence):
        index.link(seed.finding_id, digest, seed.audit_hash)
    assert not index.has_linked_evidence(seed.finding_id)
    assert not index.has_live_artifact_link(seed.engagement_id, digest)


def test_transition_reusing_capture_event_id_keeps_link(migrated_database: str, tmp_path: Path) -> None:
    raw = b"namespaced capture"
    digest = hashlib.sha256(raw).hexdigest()
    seed = seed_ledger(
        migrated_database, evidence_sha256=digest,
        capture_event_changes={"event_type": "PROXY_REQUEST_INCOMPLETE"},
    )
    store = ArtifactStore(tmp_path)
    assert upload(store, raw) == digest
    index = LinkIndex(tmp_path, migrated_database, store)
    index.link(seed.finding_id, digest, seed.audit_hash)

    def append(event: dict[str, object], record_hash: str) -> None:
        with psycopg.connect(migrated_database) as conn:
            conn.execute(
                "INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash) VALUES (%s::jsonb, %s, %s)",
                (json.dumps(event), seed.audit_hash, record_hash),
            )

    with psycopg.connect(migrated_database) as conn:
        row = conn.execute(
            "SELECT payload->>'event_id' FROM immutable_audit_log WHERE record_hash = %s", (seed.capture_hash,),
        ).fetchone()
    assert row is not None
    common = {"event_id": row[0], "engagement_id": str(seed.engagement_id), "occurred_at": "2026-01-02T00:00:00Z"}
    # Transition event IDs are a separate namespace from audit event IDs, so a
    # non-human transition that reuses the capture's ID must not void the link.
    append({
        **common, "from_state": "ANALYTICAL_TRIAGE", "to_state": "REMEDIATION_SYNTHESIS",
        "actor_type": "AI_AGENT", "actor_id": "triage-agent", "hitl_signature": None,
    }, "d" * 64)
    index.link(seed.finding_id, digest, seed.audit_hash, seed.engagement_id)
    assert index.artifacts(seed.finding_id, seed.engagement_id) == [digest]
    assert index.has_live_artifact_link(seed.engagement_id, digest)
    # A second audit event under the capture's ID remains ambiguous.
    append({
        **common, "actor_kind": "SYSTEM", "actor_id": "scoped-proxy",
        "event_type": "policy.denied", "payload": {"reason": "SCOPE_DENIED"},
    }, "e" * 64)
    with pytest.raises(MissingEvidence):
        index.link(seed.finding_id, digest, seed.audit_hash, seed.engagement_id)
    assert not index.has_linked_evidence(seed.finding_id, seed.engagement_id)
    assert not index.has_live_artifact_link(seed.engagement_id, digest)


def test_unrelated_local_links_are_rejected_on_read(migrated_database: str, tmp_path: Path) -> None:
    seed = seed_ledger(migrated_database)
    store = ArtifactStore(tmp_path)
    digest = upload(store, b"legacy unsafe association")
    index = LinkIndex(tmp_path, migrated_database, store)
    with sqlite3.connect(tmp_path / "evidence-links.sqlite3") as db:
        db.execute(
            "INSERT INTO evidence_links (engagement_id, finding_id, sha256, record_hash) VALUES (?, ?, ?, ?)",
            (str(seed.engagement_id), seed.finding_id, digest, seed.transition_hash),
        )
    assert index.artifacts(seed.finding_id, seed.engagement_id) == []
    assert not index.has_linked_evidence(seed.finding_id, seed.engagement_id)
    assert not index.has_live_artifact_link(seed.engagement_id, digest)


@pytest.mark.parametrize(
    ("link_payload_changes", "link_event_changes"),
    [
        ({"engagement_id": str(uuid4())}, {}),
        ({"finding_id": "different"}, {}),
        ({"evidence_sha256": "f" * 64}, {}),
        ({"evidence_purpose": "UNSCOPED"}, {}),
        ({"capture_event_id": str(uuid4())}, {}),
        ({"evidence_acknowledged": False}, {}),
        ({}, {"event_type": "EVIDENCE_FIXTURE"}),
        ({}, {"actor_id": "untrusted-service"}),
    ],
)
def test_link_rejects_unbound_evidence_events(
    migrated_database: str, tmp_path: Path, link_payload_changes: dict[str, object],
    link_event_changes: dict[str, object],
) -> None:
    raw = b"bound evidence"
    digest = hashlib.sha256(raw).hexdigest()
    seed = seed_ledger(
        migrated_database, evidence_sha256=digest, link_payload_changes=link_payload_changes,
        link_event_changes=link_event_changes,
    )
    store = ArtifactStore(tmp_path)
    assert upload(store, raw) == digest
    index = LinkIndex(tmp_path, migrated_database, store)
    with pytest.raises(MissingEvidence):
        index.link(seed.finding_id, digest, seed.audit_hash, seed.engagement_id)


@pytest.mark.parametrize(
    ("capture_payload_changes", "capture_event_changes"),
    [
        ({"evidence_sha256": "f" * 64}, {}),
        ({"evidence_acknowledged": False}, {}),
        ({}, {"event_type": "POLICY_DENIED"}),
        ({}, {"actor_id": "untrusted-service"}),
    ],
)
def test_link_rejects_untrusted_capture_events(
    migrated_database: str, tmp_path: Path, capture_payload_changes: dict[str, object],
    capture_event_changes: dict[str, object],
) -> None:
    raw = b"captured evidence"
    digest = hashlib.sha256(raw).hexdigest()
    seed = seed_ledger(
        migrated_database, evidence_sha256=digest,
        capture_payload_changes=capture_payload_changes,
        capture_event_changes=capture_event_changes,
    )
    store = ArtifactStore(tmp_path)
    assert upload(store, raw) == digest
    index = LinkIndex(tmp_path, migrated_database, store)
    with pytest.raises(MissingEvidence):
        index.link(seed.finding_id, digest, seed.audit_hash, seed.engagement_id)
