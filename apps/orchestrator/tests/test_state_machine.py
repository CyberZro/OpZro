"""Live database acceptance tests for the authoritative transition graph."""

import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Barrier
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from contracts.events import ActorType, Ed25519Signature, EngagementState, TransitionEvent
from contracts.ledger import LedgerRecord
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from redis import Redis

from ledger import GENESIS_HASH, get_active_plan, get_state, hash_record, read_ledger, record_review_transition
from main import create_app
from roe_helpers import seed_manifest
from state_machine import Reason, TransitionDenied


@pytest.fixture(scope="module")
def urls() -> tuple[str, str]:
    database = os.environ.get("ORCHESTRATOR_TEST_DATABASE_URL")
    redis = os.environ.get("ORCHESTRATOR_TEST_REDIS_URL")
    if not database or not redis:
        pytest.skip("Set ORCHESTRATOR_TEST_DATABASE_URL and ORCHESTRATOR_TEST_REDIS_URL")
    return database, redis


def archive_request(
    engagement: UUID, source: EngagementState, actor: str, key: Ed25519PrivateKey,
) -> TransitionEvent:
    event = TransitionEvent(
        event_id=str(uuid4()), engagement_id=str(engagement),
        from_state=source, to_state=EngagementState.COMPLETED_ARCHIVED,
        actor_type=ActorType.HUMAN_OPERATOR, actor_id=actor,
        occurred_at=datetime.now(timezone.utc),
    )
    signature = Ed25519Signature(
        signer_id=actor, signature=key.sign(event.canonical_envelope()).hex(),
    )
    return event.model_copy(update={"hitl_signature": signature})


def transition_request(
    engagement: UUID, source: EngagementState, destination: EngagementState,
    key: Ed25519PrivateKey | None = None, actor_type: ActorType = ActorType.HUMAN_OPERATOR,
    *, plan_id: UUID | None = None, plan_hash: str | None = None,
    roe_hash: str | None = None,
) -> TransitionEvent:
    event = TransitionEvent(
        event_id=str(uuid4()), engagement_id=str(engagement), from_state=source, to_state=destination,
        actor_type=actor_type, actor_id="scope-reviewer", occurred_at=datetime.now(timezone.utc),
        approved_plan_id=plan_id, approved_plan_hash=plan_hash, roe_manifest_hash=roe_hash,
    )
    if key is None:
        return event
    return event.model_copy(update={"hitl_signature": Ed25519Signature(
        signer_id=event.actor_id, signature=key.sign(event.canonical_envelope()).hex(),
    )})


def seed_plan(
    db: psycopg.Connection, engagement: UUID, key: Ed25519PrivateKey,
) -> tuple[UUID, str]:
    """Independently sign the action digest and hash the complete stored row."""
    plan_id = uuid4()
    action = {
        "scheme": "https", "authority": "api.staging.example.com:443", "method": "GET",
        "path_and_query": "/v1/report?format=json", "headers": [],
        "body_sha256": hashlib.sha256(b"").hexdigest(),
        "expected_delta": "Read the approved report", "max_executions": 1,
        "expires_at": "2030-01-01T00:00:00Z", "nonce": str(uuid4()),
    }
    action_bytes = json.dumps(action, sort_keys=True, separators=(",", ":")).encode()
    action_digest = hashlib.sha256(action_bytes).hexdigest()
    approver = {"signer_id": "scope-reviewer", "signature": key.sign(bytes.fromhex(action_digest)).hex()}
    db.execute(
        """INSERT INTO validation_plans
               (engagement_id, id, blast_radius, approved_action, action_digest, approver_sig)
           VALUES (%s, %s, 'READ_ONLY', %s::jsonb, %s, %s::jsonb)""",
        (engagement, str(plan_id), json.dumps(action), action_digest, json.dumps(approver)),
    )
    plan = {
        "engagement_id": str(engagement), "id": str(plan_id), "blast_radius": "READ_ONLY",
        "approved_action": action, "action_digest": action_digest,
        "approver_sig": approver, "second_approver_sig": None,
def seed_plan(db: psycopg.Connection, engagement: UUID) -> tuple[UUID, str]:
    """Independently compute the digest of the exact action-bearing plan row."""
    plan_id = uuid4()
    action = {
        "scheme": "https", "authority": "api.example.com:443", "method": "POST",
        "path_and_query": "/validate?case=1", "headers": [],
        "body_sha256": hashlib.sha256(b"").hexdigest(), "expected_delta": "A synthetic 204 response",
        "max_executions": 1, "expires_at": "2099-01-01T00:00:00Z", "nonce": str(uuid4()),
    }
    db.execute(
        """INSERT INTO validation_plans (engagement_id, id, blast_radius, approved_action)
           VALUES (%s, %s, 'READ_ONLY', %s::jsonb)""",
        (engagement, str(plan_id), json.dumps(action)),
    )
    plan = {
        "engagement_id": str(engagement), "id": str(plan_id), "blast_radius": "READ_ONLY",
        "approved_action": action, "approver_sig": None, "second_approver_sig": None,
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return plan_id, hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def assert_journal(
    client: TestClient, database: str, engagement: UUID, state: EngagementState,
    events: list[TransitionEvent], key: Ed25519PrivateKey | None = None,
) -> list[LedgerRecord]:
    """Compare API and committed DB data, independently recomputing every byte/hash."""
    state_response = client.get(f"/engagements/{engagement}/state")
    assert state_response.status_code == 200, state_response.text
    authority = state_response.json()
    assert authority["state"] == state.value
    assert ("approval" in authority) is (state == EngagementState.CONTROLLED_VALIDATION)
    if state == EngagementState.CONTROLLED_VALIDATION:
        assert events[-1].approved_plan_id is not None
        assert authority["approval"]["plan_id"] == str(events[-1].approved_plan_id)
        assert authority["approval"]["plan_hash"] == events[-1].approved_plan_hash
        assert authority["approval"]["action"]["path_and_query"] == "/validate?case=1"
    response = client.get(f"/engagements/{engagement}/ledger")
    assert response.status_code == 200, response.text
    records = [LedgerRecord.model_validate(row) for row in response.json()]
    with psycopg.connect(database) as reader:
        assert get_state(reader, engagement) == state
        assert read_ledger(reader, engagement, 0) == records
    assert [record.event for record in records] == events
    previous, sequence = GENESIS_HASH, 0
    for record, event in zip(records, events, strict=True):
        assert record.seq_id > sequence
        assert record.prev_record_hash == previous
        envelope = json.dumps(
            event.model_dump(mode="json", exclude={"hitl_signature"}), sort_keys=True,
            separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        assert event.canonical_envelope() == envelope
        if event.hitl_signature is not None:
            assert key is not None
            key.public_key().verify(bytes.fromhex(event.hitl_signature.signature), envelope)
        body = json.dumps(event.model_dump(mode="json"), sort_keys=True, ensure_ascii=False,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
        assert record.record_hash == hashlib.sha256(bytes.fromhex(previous) + body).hexdigest()
        previous, sequence = record.record_hash, record.seq_id
    return records


def test_competing_signed_archives_commit_one_winner(urls: tuple[str, str]) -> None:
    database, redis = urls
    engagement = uuid4()
    source = EngagementState.REMEDIATION_SYNTHESIS
    history = TransitionEvent(
        engagement_id=str(engagement), event_id=str(uuid4()), from_state=EngagementState.EVIDENCE_VERIFICATION,
        to_state=source, actor_id="historical-operator", actor_type=ActorType.HUMAN_OPERATOR,
        occurred_at=datetime.now(timezone.utc),
    )
    previous_hash = hash_record(GENESIS_HASH, history)
    with psycopg.connect(database) as connection:
        connection.execute("INSERT INTO engagements (id, current_state) VALUES (%s, %s)", (engagement, source))
        connection.execute(
            """INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash)
               VALUES (%s::jsonb, %s, %s)""", (history.model_dump_json(), GENESIS_HASH, previous_hash),
        )

    keys = {actor: Ed25519PrivateKey.generate() for actor in ("human-A", "human-B")}
    events = [archive_request(engagement, source, actor, key) for actor, key in keys.items()]
    app = create_app(
        database_url=database, redis_url=redis,
        trusted_public_keys={actor: key.public_key() for actor, key in keys.items()},
    )
    with TestClient(app) as client:
        ready = Barrier(2, timeout=10)

        def post(event: TransitionEvent) -> httpx.Response:
            ready.wait()
            response = client.post(f"/engagements/{engagement}/transition", json=event.model_dump(mode="json"))
            assert isinstance(response, httpx.Response)
            return response

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(post, events))

    assert sorted(r.status_code for r in responses) == [200, 409], [r.text for r in responses]
    ordered = sorted(zip(events, responses, strict=True), key=lambda pair: pair[1].status_code)
    (winner, applied), (_, rejected) = ordered
    assert applied.json()["status"] == "applied"
    assert rejected.json()["reason"] == "STATE_MISMATCH"
    with psycopg.connect(database) as reader:
        assert get_state(reader, engagement) == EngagementState.COMPLETED_ARCHIVED
        prior, final = read_ledger(reader, engagement, 0)
    assert prior.event == history
    assert final.seq_id > prior.seq_id
    assert prior.record_hash == final.prev_record_hash == previous_hash
    assert final.event == winner
    assert final.record_hash == hash_record(previous_hash, winner) == applied.json()["ledger_hash"]


def test_signed_archival_is_bound_to_its_engagement(urls: tuple[str, str]) -> None:
    database, redis = urls
    engagement, other = uuid4(), uuid4()
    source = EngagementState.RETEST_VERIFICATION
    with psycopg.connect(database) as connection, connection.cursor() as cursor:
        cursor.executemany("INSERT INTO engagements (id, current_state) VALUES (%s, %s)",
                           [(engagement, source), (other, source)])
    key = Ed25519PrivateKey.generate()
    event = archive_request(engagement, source, "archivist", key)
    app = create_app(database_url=database, redis_url=redis,
                     trusted_public_keys={event.actor_id: key.public_key()})
    with TestClient(app) as client:
        payload = event.model_dump(mode="json")
        mismatch = client.post(f"/engagements/{other}/transition", json=payload)
        assert 400 <= mismatch.status_code < 500, mismatch.text
        assert mismatch.json()["reason"] == "ENGAGEMENT_ID_MISMATCH"
        with psycopg.connect(database) as reader:
            for engagement_id in (engagement, other):
                assert get_state(reader, engagement_id) == source
                assert read_ledger(reader, engagement_id, 0) == []
        accepted = client.post(f"/engagements/{engagement}/transition", json=payload)
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["status"] == "applied"
    with psycopg.connect(database) as reader:
        assert get_state(reader, engagement) == EngagementState.COMPLETED_ARCHIVED
        final, = read_ledger(reader, engagement, 0)
    assert final.event == event
    assert final.prev_record_hash == GENESIS_HASH
    assert final.record_hash == hash_record(GENESIS_HASH, event) == accepted.json()["ledger_hash"]


def test_archive_denial_is_atomic_for_each_invalid_signature(urls: tuple[str, str]) -> None:
    database, redis = urls
    engagement = uuid4()
    source = EngagementState.REMEDIATION_SYNTHESIS
    with psycopg.connect(database) as connection:
        connection.execute("INSERT INTO engagements (id, current_state) VALUES (%s, %s)", (engagement, source))

    key = Ed25519PrivateKey.generate()
    event = archive_request(engagement, source, "archivist", key)
    assert event.hitl_signature is not None
    wrong_signer = event.hitl_signature.model_copy(update={"signer_id": "another-operator"})
    app = create_app(database_url=database, redis_url=redis,
                     trusted_public_keys={event.actor_id: key.public_key()})
    with TestClient(app) as client, psycopg.connect(database, autocommit=True) as reader:
        for modified in (
            event.model_copy(update={"event_id": str(uuid4())}),
            event.model_copy(update={"hitl_signature": None}),
            event.model_copy(update={"hitl_signature": wrong_signer}),
        ):
            response = client.post(f"/engagements/{engagement}/transition", json=modified.model_dump(mode="json"))
            assert response.status_code == 403, response.text
            assert response.json()["reason"] == "HUMAN_SIGNATURE_REQUIRED"
            assert get_state(reader, engagement) == source
            assert read_ledger(reader, engagement, 0) == []


@pytest.mark.parametrize(
    ("source", "destination"),
    [
        (EngagementState.INIT_SCOPING, EngagementState.ROE_LOCKED),
        (EngagementState.ROE_LOCKED, EngagementState.DISCOVERY_PASSIVE),
        (EngagementState.DISCOVERY_PASSIVE, EngagementState.ANALYTICAL_TRIAGE),
        (EngagementState.ANALYTICAL_TRIAGE, EngagementState.AWAITING_HITL_GATE),
        (EngagementState.AWAITING_HITL_GATE, EngagementState.ANALYTICAL_TRIAGE),
        (EngagementState.CONTROLLED_VALIDATION, EngagementState.EVIDENCE_VERIFICATION),
        (EngagementState.DISCOVERY_PASSIVE, EngagementState.REMEDIATION_SYNTHESIS),
        (EngagementState.ANALYTICAL_TRIAGE, EngagementState.REMEDIATION_SYNTHESIS),
        (EngagementState.EVIDENCE_VERIFICATION, EngagementState.REMEDIATION_SYNTHESIS),
        (EngagementState.EVIDENCE_VERIFICATION, EngagementState.ANALYTICAL_TRIAGE),
        (EngagementState.REMEDIATION_SYNTHESIS, EngagementState.RETEST_VERIFICATION),
        (EngagementState.REMEDIATION_SYNTHESIS, EngagementState.COMPLETED_ARCHIVED),
        (EngagementState.RETEST_VERIFICATION, EngagementState.REMEDIATION_SYNTHESIS),
        (EngagementState.RETEST_VERIFICATION, EngagementState.COMPLETED_ARCHIVED),
    ],
)
def test_all_running_nonstop_handoffs(
    urls: tuple[str, str], source: EngagementState, destination: EngagementState,
) -> None:
    database, redis = urls
    engagement = uuid4()
    key = Ed25519PrivateKey.generate()
    previous = GENESIS_HASH
    events: list[TransitionEvent] = []
    with psycopg.connect(database) as connection:
        connection.execute("INSERT INTO engagements (id, current_state) VALUES (%s, %s)", (engagement, source))
        roe_hash = seed_manifest(connection, engagement) if destination == EngagementState.ROE_LOCKED else None
        plan_id, plan_hash = (
            seed_plan(connection, engagement, key)
            if destination == EngagementState.CONTROLLED_VALIDATION
            else (None, None)
        )
        event = transition_request(
            engagement, source, destination,
            key if destination in {
                EngagementState.ROE_LOCKED, EngagementState.CONTROLLED_VALIDATION,
                EngagementState.COMPLETED_ARCHIVED,
            } else None, plan_id=plan_id, plan_hash=plan_hash,
            roe_hash=roe_hash,
            engagement, source, destination, key, plan_id=plan_id, plan_hash=plan_hash,
        )
        if source == EngagementState.EVIDENCE_VERIFICATION:
            unsigned_history = event.model_copy(update={
                "event_id": str(uuid4()), "from_state": EngagementState.CONTROLLED_VALIDATION, "to_state": source,
                "hitl_signature": None,
            })
            history = unsigned_history.model_copy(update={"hitl_signature": Ed25519Signature(
                signer_id=unsigned_history.actor_id,
                signature=key.sign(unsigned_history.canonical_envelope()).hex(),
            )})
            events.append(history)
            previous = hash_record(GENESIS_HASH, history)
            connection.execute(
                """INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash)
                   VALUES (%s::jsonb, %s, %s)""", (history.model_dump_json(), GENESIS_HASH, previous),
            )

    app = create_app(database_url=database, redis_url=redis,
                     trusted_public_keys={event.actor_id: key.public_key()})
    with TestClient(app) as client:
        path = f"/engagements/{engagement}/transition"
        payload = event.model_dump(mode="json", exclude_none=True)
        applied = client.post(path, json=payload)
        assert applied.status_code == 200, applied.text
        digest = hash_record(previous, event)
        assert applied.json() == {"status": "applied", "next_state": destination.value, "ledger_hash": digest}

        with psycopg.connect(database) as reader:
            assert get_state(reader, engagement) == destination
            records = read_ledger(reader, engagement, 0)
        assert [r.record_hash for r in records] == ([previous, digest] if previous != GENESIS_HASH else [digest])
        latest = records[-1]
        assert latest.prev_record_hash == previous
        assert latest.event == event
        events.append(event)
        assert assert_journal(client, database, engagement, destination, events, key) == records

        # Replay the identical valid envelope so the row-lock state check decides.
        stale = client.post(path, json=payload)
        assert stale.status_code == 409, stale.text
        assert stale.json()["reason"] == "STATE_MISMATCH"
        with psycopg.connect(database) as reader:
            assert get_state(reader, engagement) == destination
            assert read_ledger(reader, engagement, 0) == records


def test_remediation_requires_and_checks_human_signature(urls: tuple[str, str]) -> None:
    database, redis = urls
    engagement = uuid4()
    source = EngagementState.EVIDENCE_VERIFICATION
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO engagements (id, current_state) VALUES (%s, %s)", (engagement, source))

    key = Ed25519PrivateKey.generate()
    event = TransitionEvent(
        event_id=str(uuid4()), engagement_id=str(engagement), from_state=source,
        to_state=EngagementState.REMEDIATION_SYNTHESIS, actor_type=ActorType.HUMAN_OPERATOR,
        actor_id="reviewer", occurred_at=datetime.now(timezone.utc),
    )
    signed = event.model_copy(update={"hitl_signature": Ed25519Signature(
        signer_id=event.actor_id, signature=key.sign(event.canonical_envelope()).hex(),
    )})
    app = create_app(database_url=database, redis_url=redis, trusted_public_keys={event.actor_id: key.public_key()})
    with TestClient(app) as client, psycopg.connect(database, autocommit=True) as reader:
        payload = signed.model_dump(mode="json")
        path = f"/engagements/{engagement}/transition"
        unsigned = client.post(path, json=event.model_dump(mode="json"))
        assert unsigned.status_code == 403 and unsigned.json()["reason"] == "HUMAN_SIGNATURE_REQUIRED"
        assert get_state(reader, engagement) == source and not read_ledger(reader, engagement, 0)
        denied = client.post(path, json={**payload, "event_id": str(uuid4())})
        assert denied.status_code == 403 and denied.json()["reason"] == "INVALID_SIGNATURE"
        assert get_state(reader, engagement) == source and not read_ledger(reader, engagement, 0)
        assert client.post(path, json=payload).status_code == 200
        record, = read_ledger(reader, engagement, 0)
        assert record.event == signed


@pytest.mark.parametrize(
    ("source", "destination"),
    [
        (EngagementState.INIT_SCOPING, EngagementState.ROE_LOCKED),
    ],
)
def test_human_gate_is_denied_without_writes(
    urls: tuple[str, str], source: EngagementState, destination: EngagementState,
) -> None:
    database, redis = urls
    engagement = uuid4()
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO engagements (id, current_state) VALUES (%s, %s)", (engagement, source))

    key = Ed25519PrivateKey.generate()
    signed = transition_request(engagement, source, destination, key)
    app = create_app(database_url=database, redis_url=redis,
                     trusted_public_keys={signed.actor_id: key.public_key()})
    invalid_humans = [
        signed.model_copy(update={"hitl_signature": None}),
        signed.model_copy(update={"event_id": str(uuid4())}),
    ]
    invalid_services: list[TransitionEvent] = []
    for actor_type in (ActorType.AI_AGENT, ActorType.SYSTEM):
        # These envelopes have valid trusted-key signatures, but non-human actors.
        nonhuman = transition_request(engagement, source, destination, key, actor_type)
        assert nonhuman.hitl_signature is not None
        key.public_key().verify(bytes.fromhex(nonhuman.hitl_signature.signature), nonhuman.canonical_envelope())
        invalid_services.append(nonhuman)
    with TestClient(app) as client:
        assert_journal(client, database, engagement, source, [])
        for event in invalid_humans:
            response = client.post(f"/engagements/{engagement}/transition", json=event.model_dump(mode="json"))
            assert response.status_code == 403, response.text
            assert response.json()["reason"] == "HUMAN_SIGNATURE_REQUIRED"
            assert_journal(client, database, engagement, source, [])
        for event in invalid_services:
            response = client.post(f"/engagements/{engagement}/transition", json=event.model_dump(mode="json"))
            assert response.status_code == 401, response.text
            assert_journal(client, database, engagement, source, [])


def test_roe_lock_binds_manifest_and_authority_response(urls: tuple[str, str]) -> None:
    database, redis = urls
    engagement = uuid4()
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO engagements (id) VALUES (%s)", (engagement,))
        roe_hash = seed_manifest(db, engagement)
    key = Ed25519PrivateKey.generate()

    def lock(digest: str | None) -> TransitionEvent:
        return transition_request(
            engagement, EngagementState.INIT_SCOPING, EngagementState.ROE_LOCKED, key,
            roe_hash=digest,
        )

    app = create_app(
        database_url=database, redis_url=redis,
        trusted_public_keys={"scope-reviewer": key.public_key()},
        m4_audit_token="test-m4",
    )
    path = f"/engagements/{engagement}"
    headers = {"Authorization": "Bearer test-m4"}
    with TestClient(app) as client:
        assert client.get(f"{path}/authority").status_code == 401
        assert client.get(f"{path}/authority", headers=headers).json() == {
            "state": "INIT_SCOPING", "roe_manifest_hash": None,
        }
        for event, status, reason in (
            (lock(None), 422, "ROE_BINDING_REQUIRED"),
            (lock("0" * 64), 409, "ROE_MANIFEST_HASH_MISMATCH"),
        ):
            denied = client.post(f"{path}/transition", json=event.model_dump(mode="json"))
            assert denied.status_code == status and denied.json() == {"reason": reason}
            assert_journal(client, database, engagement, EngagementState.INIT_SCOPING, [])
        event = lock(roe_hash)
        applied = client.post(f"{path}/transition", json=event.model_dump(mode="json"))
        assert applied.status_code == 200, applied.text
        assert client.get(f"{path}/authority", headers=headers).json() == {
            "state": "ROE_LOCKED", "roe_manifest_hash": roe_hash,
        }
    with psycopg.connect(database) as db:
        assert db.execute(
            "SELECT current_state, active_roe_manifest_hash FROM engagements WHERE id = %s",
            (engagement,),
        ).fetchone() == (EngagementState.ROE_LOCKED, roe_hash)
        record, = read_ledger(db, engagement, 0)
        assert record.event == event


def test_plan_gate_rejections_preserve_state_and_ledger(urls: tuple[str, str]) -> None:
def test_active_validation_pause_overrides_signed_plan_binding(urls: tuple[str, str]) -> None:
    database, redis = urls
    engagement, other = uuid4(), uuid4()
    source = EngagementState.AWAITING_HITL_GATE
    destination = EngagementState.CONTROLLED_VALIDATION
    key = Ed25519PrivateKey.generate()
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO engagements (id, current_state) VALUES (%s, %s), (%s, %s)",
                   (engagement, source, other, source))
        plan_id, plan_hash = seed_plan(db, engagement, key)
        foreign_id, foreign_hash = seed_plan(db, other, key)
        plan_id, plan_hash = seed_plan(db, engagement)
        foreign_id, foreign_hash = seed_plan(db, other)
        actionless_id = uuid4()
        db.execute(
            "INSERT INTO validation_plans (engagement_id, id, blast_radius) VALUES (%s, %s, 'READ_ONLY')",
            (engagement, str(actionless_id)),
        )
        actionless = {
            "engagement_id": str(engagement), "id": str(actionless_id),
            "blast_radius": "READ_ONLY",
            "approver_sig": None, "second_approver_sig": None,
        }
        actionless_hash = hashlib.sha256(json.dumps(
            actionless, sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
        untrusted_id, _ = seed_plan(db, engagement)
        db.execute(
            """UPDATE validation_plans SET approver_sig = %s::jsonb
               WHERE engagement_id = %s AND id = %s""",
            (json.dumps({"signer_id": "untrusted", "signature": "00" * 64}),
             engagement, str(untrusted_id)),
        )
        untrusted_document = db.execute(
            "SELECT to_jsonb(p) FROM validation_plans AS p WHERE engagement_id = %s AND id = %s",
            (engagement, str(untrusted_id)),
        ).fetchone()[0]
        untrusted_hash = hashlib.sha256(json.dumps(
            untrusted_document, sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()

    key = Ed25519PrivateKey.generate()

    def approval(plan: UUID | None, digest: str | None) -> TransitionEvent:
        return transition_request(engagement, source, destination, key, plan_id=plan, plan_hash=digest)

    signed = approval(plan_id, plan_hash)
    app = create_app(database_url=database, redis_url=redis,
                     trusted_public_keys={signed.actor_id: key.public_key()})
    with TestClient(app) as client:
        for event in (
            signed,
            approval(None, None),
            approval(foreign_id, foreign_hash),
            approval(plan_id, "0" * 64),
        ):
            result = client.post(
                f"/engagements/{engagement}/transition", json=event.model_dump(mode="json"),
        def reject(event: TransitionEvent, status: int, reason: str) -> None:
            result = client.post(f"/engagements/{engagement}/transition", json=event.model_dump(mode="json"))
            assert result.status_code == status, result.text
            assert result.json() == {"reason": reason}
            assert_journal(client, database, engagement, source, [])

        for incomplete in (approval(None, None), approval(None, plan_hash), approval(plan_id, None)):
            reject(incomplete, 422, "PLAN_BINDING_REQUIRED")
        reject(approval(uuid4(), plan_hash), 404, "PLAN_NOT_FOUND")
        reject(approval(foreign_id, foreign_hash), 404, "PLAN_NOT_FOUND")
        reject(approval(plan_id, "0" * 64), 409, "PLAN_HASH_MISMATCH")
        reject(approval(actionless_id, actionless_hash), 422, "PLAN_ACTION_REQUIRED")
        reject(approval(untrusted_id, untrusted_hash), 403, "PLAN_APPROVAL_INVALID")
        reject(signed.model_copy(update={"approved_plan_hash": "1" * 64}), 403, "HUMAN_SIGNATURE_REQUIRED")
        reject(signed.model_copy(update={"approved_plan_id": foreign_id}), 403, "HUMAN_SIGNATURE_REQUIRED")

        legacy_payload = signed.model_dump(mode="json")
        legacy_payload["approved_plan_id"] = "a" * 64
        legacy = client.post(f"/engagements/{engagement}/transition", json=legacy_payload)
        assert legacy.status_code == 422 and legacy.json() == {"reason": "INVALID_EVENT"}
        assert_journal(client, database, engagement, source, [])

        with psycopg.connect(database) as db:
            legacy_id = uuid4()
            db.execute(
                """INSERT INTO validation_plans (engagement_id, id, blast_radius)
                   VALUES (%s, %s, 'READ_ONLY')""",
                (engagement, str(legacy_id)),
            )
            row = db.execute(
                "SELECT to_jsonb(p) FROM validation_plans AS p WHERE engagement_id = %s AND id = %s",
                (engagement, str(legacy_id)),
            ).fetchone()
            assert row is not None
            legacy_hash = hashlib.sha256(json.dumps(
                row[0], sort_keys=True, separators=(",", ":"),
            ).encode()).hexdigest()
        reject(approval(legacy_id, legacy_hash), 422, "PLAN_ACTION_REQUIRED")

        with psycopg.connect(database) as db:
            db.execute(
                """UPDATE validation_plans
                   SET approver_sig = jsonb_set(approver_sig, '{signature}', to_jsonb(%s::text))
                   WHERE engagement_id = %s AND id = %s""",
                ("00" * 64, engagement, str(plan_id)),
            )
            row = db.execute(
                "SELECT to_jsonb(p) FROM validation_plans AS p WHERE engagement_id = %s AND id = %s",
                (engagement, str(plan_id)),
            ).fetchone()
            assert row is not None
            invalid_approval_hash = hashlib.sha256(json.dumps(
                row[0], sort_keys=True, separators=(",", ":"),
            ).encode()).hexdigest()
        reject(approval(plan_id, invalid_approval_hash), 403, "PLAN_APPROVAL_INVALID")

        # A reviewer may have fetched and signed a snapshot before another writer amended the row.
        with psycopg.connect(database) as db:
            db.execute(
                """UPDATE validation_plans SET approved_action =
                       jsonb_set(approved_action, '{expected_delta}', to_jsonb('changed'::text))
                   WHERE engagement_id = %s AND id = %s""", (engagement, str(plan_id)),
            )
            assert result.status_code == 403, result.text
            assert result.json() == {"reason": "TRANSITION_UNAVAILABLE"}
            assert_journal(client, database, engagement, source, [])


def test_paused_validation_does_not_consume_or_lock_plan(urls: tuple[str, str]) -> None:
    database, _ = urls
    engagement = uuid4()
    source = EngagementState.AWAITING_HITL_GATE
    key = Ed25519PrivateKey.generate()
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO engagements (id, current_state) VALUES (%s, %s)", (engagement, source))
        plan_id, plan_hash = seed_plan(db, engagement, key)
    event = transition_request(engagement, source, EngagementState.CONTROLLED_VALIDATION, key,
                               plan_id=plan_id, plan_hash=plan_hash)
    with psycopg.connect(database, autocommit=True) as connection:
        with pytest.raises(TransitionDenied) as denied:
            record_review_transition(connection, engagement, event, {event.actor_id: key.public_key()})
        assert denied.value.reason == Reason.TRANSITION_UNAVAILABLE
        assert get_state(connection, engagement) == source
        assert read_ledger(connection, engagement, 0) == []
        assert connection.execute(
            "UPDATE validation_plans SET blast_radius = 'REVERSIBLE' "
            "WHERE engagement_id = %s AND id = %s",
            (engagement, str(plan_id)),
        ).rowcount == 1
    update = "UPDATE validation_plans SET blast_radius = 'REVERSIBLE' WHERE engagement_id = %s AND id = %s"
    with psycopg.connect(database) as writer, psycopg.connect(database, autocommit=True) as editor:
        editor.execute("SET lock_timeout = '100ms'")
        with writer.transaction():
            record_review_transition(writer, engagement, event, {event.actor_id: key.public_key()})
            with pytest.raises(psycopg.errors.LockNotAvailable):
                editor.execute(update, (engagement, str(plan_id)))
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
            editor.execute(update, (engagement, str(plan_id)))
        receipt, = read_ledger(editor, engagement, 0)
        assert receipt.event == event
        with pytest.raises(TransitionDenied) as denied:
            get_active_plan(editor, engagement, {event.actor_id: key.public_key()})
        assert denied.value.reason == Reason.PLAN_HASH_MISMATCH


@pytest.mark.parametrize(
    "states",
    [
        pytest.param([
            EngagementState.INIT_SCOPING, EngagementState.ROE_LOCKED,
            EngagementState.DISCOVERY_PASSIVE, EngagementState.ANALYTICAL_TRIAGE,
            EngagementState.AWAITING_HITL_GATE, EngagementState.ANALYTICAL_TRIAGE,
            EngagementState.REMEDIATION_SYNTHESIS,
            EngagementState.COMPLETED_ARCHIVED,
        ], id="main-progression"),
        pytest.param([
            EngagementState.INIT_SCOPING, EngagementState.ROE_LOCKED,
            EngagementState.DISCOVERY_PASSIVE, EngagementState.ANALYTICAL_TRIAGE,
            EngagementState.AWAITING_HITL_GATE, EngagementState.ANALYTICAL_TRIAGE,
            EngagementState.REMEDIATION_SYNTHESIS, EngagementState.RETEST_VERIFICATION,
            EngagementState.REMEDIATION_SYNTHESIS, EngagementState.RETEST_VERIFICATION,
            EngagementState.COMPLETED_ARCHIVED,
        ], id="triage-and-retest-loops"),
    ],
)
def test_full_signed_assessment_progression(urls: tuple[str, str], states: list[EngagementState]) -> None:
    database, redis = urls
    engagement = uuid4()
    key = Ed25519PrivateKey.generate()
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO engagements (id) VALUES (%s)", (engagement,))
        plan_id, expected_plan_hash = seed_plan(db, engagement, key)
        roe_hash = seed_manifest(db, engagement)
        plan_id, expected_plan_hash = seed_plan(db, engagement)
    key = Ed25519PrivateKey.generate()
    app = create_app(database_url=database, redis_url=redis,
                     trusted_public_keys={"scope-reviewer": key.public_key()})
    events: list[TransitionEvent] = []
    previous_approval: TransitionEvent | None = None
    with TestClient(app) as client:
        listed = client.get(f"/engagements/{engagement}/plans")
        assert listed.status_code == 200, listed.text
        plan, = listed.json()
        assert plan["id"] == str(plan_id) and plan["engagement_id"] == str(engagement)
        reviewed = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        plan_hash = hashlib.sha256(reviewed.encode("utf-8")).hexdigest()
        assert plan_hash == expected_plan_hash
        assert_journal(client, database, engagement, states[0], [])
        for source, destination in zip(states[:-1], states[1:], strict=True):
            # Every available hop is signed, including both reachable human-only targets.
            needs_plan = destination == EngagementState.CONTROLLED_VALIDATION
            path = f"/engagements/{engagement}/transition"
            if needs_plan and previous_approval is not None:
                replay = client.post(path, json=previous_approval.model_dump(mode="json"))
                assert replay.status_code == 409 and replay.json() == {"reason": "EVENT_REPLAY"}
                assert_journal(client, database, engagement, source, events, key)
            event = transition_request(engagement, source, destination, key,
                                       plan_id=plan_id if needs_plan else None,
                                       plan_hash=plan_hash if needs_plan else None,
                                       roe_hash=roe_hash if destination == EngagementState.ROE_LOCKED else None)
            response = client.post(path, json=event.model_dump(mode="json"))
            assert response.status_code == 200, response.text
            if needs_plan:
                previous_approval = event
                active = client.get(f"/engagements/{engagement}/active-plan")
                assert active.status_code == 200
                assert active.json() == {"plan": plan, "approved_plan_hash": plan_hash}
            events.append(event)
            records = assert_journal(client, database, engagement, destination, events, key)
            assert response.json() == {
                "status": "applied", "next_state": destination.value,
                "ledger_hash": records[-1].record_hash,
            }
            # Cursor reads must expose this hop alone without replaying prior rows.
            since = records[-2].seq_id if len(records) > 1 else 0
            delta = client.get(f"/engagements/{engagement}/ledger", params={"since": since})
            assert delta.status_code == 200, delta.text
            assert [LedgerRecord.model_validate(row) for row in delta.json()] == records[-1:]


def test_different_legal_transitions_race_from_existing_tail(urls: tuple[str, str]) -> None:
    database, redis = urls
    engagement = uuid4()
    source = EngagementState.DISCOVERY_PASSIVE
    key = Ed25519PrivateKey.generate()
    history = transition_request(engagement, EngagementState.ROE_LOCKED, source)
    previous = hash_record(GENESIS_HASH, history)
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO engagements (id, current_state) VALUES (%s, %s)", (engagement, source))
        db.execute(
            """INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash)
               VALUES (%s::jsonb, %s, %s)""", (history.model_dump_json(), GENESIS_HASH, previous),
        )
    events = [
        transition_request(engagement, source, EngagementState.ANALYTICAL_TRIAGE, key),
        transition_request(engagement, source, EngagementState.REMEDIATION_SYNTHESIS, key),
    ]
    assert events[0].to_state != events[1].to_state
    app = create_app(
        database_url=database, redis_url=redis,
        trusted_public_keys={events[0].actor_id: key.public_key()},
    )
    with TestClient(app) as client:
        before = assert_journal(client, database, engagement, source, [history], key)
        ready = Barrier(2, timeout=10)

        def post(event: TransitionEvent) -> httpx.Response:
            ready.wait()
            response = client.post(f"/engagements/{engagement}/transition", json=event.model_dump(mode="json"))
            assert isinstance(response, httpx.Response)
            return response

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(post, events))
        assert sorted(response.status_code for response in responses) == [200, 409], [r.text for r in responses]
        winner, applied = next((event, response) for event, response in zip(events, responses, strict=True)
                               if response.status_code == 200)
        loser, rejected = next((event, response) for event, response in zip(events, responses, strict=True)
                               if response.status_code == 409)
        assert rejected.json()["reason"] == "STATE_MISMATCH"
        records = assert_journal(client, database, engagement, winner.to_state, [history, winner], key)
        assert records[:-1] == before
        assert records[-1].prev_record_hash == previous
        assert records[-1].event != loser
        assert applied.json() == {
            "status": "applied", "next_state": winner.to_state.value, "ledger_hash": records[-1].record_hash,
        }


def test_manual_reset_requires_signed_human_and_extends_real_stop(urls: tuple[str, str]) -> None:
    database, redis = urls
    engagement = uuid4()
    with psycopg.connect(database) as db:
        db.execute("INSERT INTO engagements (id) VALUES (%s)", (engagement,))
        roe_hash = seed_manifest(db, engagement)
    key = Ed25519PrivateKey.generate()
    app = create_app(database_url=database, redis_url=redis,
                     trusted_public_keys={"scope-reviewer": key.public_key()},
                     operator_killswitch_token="test-operator-killswitch")
    with TestClient(app) as client:
        locked = transition_request(
            engagement, EngagementState.INIT_SCOPING, EngagementState.ROE_LOCKED, key,
            roe_hash=roe_hash,
        )
        assert client.post(f"/engagements/{engagement}/transition", json=locked.model_dump(mode="json")).status_code == 200
        stopped = client.post(
            f"/engagements/{engagement}/killswitch",
            headers={"Authorization": "Bearer test-operator-killswitch"},
        )
        assert stopped.status_code == 200, stopped.text
        with psycopg.connect(database) as reader:
            prior, stop = read_ledger(reader, engagement, 0)
        assert isinstance(stop.event, TransitionEvent)
        assert stop.event.actor_type == ActorType.SYSTEM
        assert stop.event.actor_id == "orchestrator:killswitch"
        assert stop.event.from_state == EngagementState.ROE_LOCKED
        assert stop.event.to_state == EngagementState.HALTED_KILLSWITCH
        assert stop.record_hash == stopped.json()["ledger_hash"]
        assert stop.prev_record_hash == prior.record_hash
        events = [locked, stop.event]
        before = assert_journal(client, database, engagement, EngagementState.HALTED_KILLSWITCH, events, key)
        reset = transition_request(
            engagement, EngagementState.HALTED_KILLSWITCH, EngagementState.ROE_LOCKED, key,
            roe_hash=roe_hash,
        )
        for invalid in (
        reset = transition_request(engagement, EngagementState.HALTED_KILLSWITCH, EngagementState.ROE_LOCKED, key)
        invalid_humans = (
            reset.model_copy(update={"hitl_signature": None}),
            reset.model_copy(update={"event_id": str(uuid4())}),
        )
        invalid_services = (
            transition_request(engagement, reset.from_state, reset.to_state, key, ActorType.AI_AGENT),
            transition_request(engagement, reset.from_state, reset.to_state, key, ActorType.SYSTEM),
        )
        for invalid in invalid_humans:
            denied = client.post(f"/engagements/{engagement}/transition", json=invalid.model_dump(mode="json"))
            assert denied.status_code == 403, denied.text
            assert denied.json()["reason"] == "HUMAN_SIGNATURE_REQUIRED"
            assert assert_journal(client, database, engagement, reset.from_state, events, key) == before
        for invalid in invalid_services:
            denied = client.post(f"/engagements/{engagement}/transition", json=invalid.model_dump(mode="json"))
            assert denied.status_code == 401, denied.text
            assert assert_journal(client, database, engagement, reset.from_state, events, key) == before
        response = client.post(f"/engagements/{engagement}/transition", json=reset.model_dump(mode="json"))
        assert response.status_code == 200, response.text
        events.append(reset)
        records = assert_journal(client, database, engagement, EngagementState.ROE_LOCKED, events, key)
        assert records[:-1] == before
        assert records[-1].prev_record_hash == stop.record_hash
        assert records[-1].record_hash == response.json()["ledger_hash"]
        state = client.get(f"/engagements/{engagement}/state")
        assert state.headers["X-Killswitch-Epoch"] == str(records[-1].seq_id)
        with Redis.from_url(redis, decode_responses=True) as control:
            assert control.get(f"redops:killswitch:v1:{engagement}") == f"{records[-1].seq_id}:0"


def test_new_transition_rolls_back_when_journal_insert_fails(urls: tuple[str, str]) -> None:
    database, _ = urls
    engagement = uuid4()
    key = Ed25519PrivateKey.generate()
    with psycopg.connect(database, autocommit=True) as db:
        db.execute("INSERT INTO engagements (id) VALUES (%s)", (engagement,))
        roe_hash = seed_manifest(db, engagement)
        event = transition_request(
            engagement, EngagementState.INIT_SCOPING, EngagementState.ROE_LOCKED, key,
            roe_hash=roe_hash,
        )
        # Session-local failure injection leaves the shared append-only table intact.
        db.execute(
            """CREATE TEMP TABLE immutable_audit_log (
                   LIKE public.immutable_audit_log INCLUDING ALL, CHECK (false)
               )"""
        )
        with pytest.raises(psycopg.errors.CheckViolation):
            record_review_transition(db, engagement, event, {event.actor_id: key.public_key()})
        assert get_state(db, engagement) == event.from_state
        assert read_ledger(db, engagement, 0) == []
    with psycopg.connect(database) as reader:
        assert get_state(reader, engagement) == event.from_state
        assert read_ledger(reader, engagement, 0) == []
