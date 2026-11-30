"""Static-source regression cases for evidence-gated finding promotion."""

from collections.abc import Iterator
from datetime import datetime, timezone
from uuid import UUID, uuid4

import psycopg
import pytest
from contracts.events import Ed25519Signature
from contracts.findings import FindingStatus
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from finding_promotions import FindingPromotion
from main import create_app
from test_api import service_urls as service_urls

AUDIT_HEADERS = {"Authorization": "Bearer test-m4-service"}
ARTIFACT_DIGEST = "a" * 64
OPERATOR = "finding-reviewer"


@pytest.fixture
def operator() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def promotion_client(
    service_urls: tuple[str, str], operator: Ed25519PrivateKey,
) -> Iterator[TestClient]:
    database, redis = service_urls
    with TestClient(create_app(
        database_url=database, redis_url=redis, m4_audit_token="test-m4-service",
        trusted_public_keys={OPERATOR: operator.public_key()},
    )) as client:
        yield client


def seed_finding(database: str) -> tuple[UUID, str]:
    engagement_id, finding_id = uuid4(), "F-promote"
    with psycopg.connect(database) as conn:
        conn.execute("INSERT INTO engagements (id) VALUES (%s)", (engagement_id,))
        conn.execute(
            """INSERT INTO findings (engagement_id, id, title, confidence_score)
               VALUES (%s, %s, 'Evidence-backed review', 0.9)""",
            (engagement_id, finding_id),
        )
    return engagement_id, finding_id


def link_receipt(
    client: TestClient, database: str, engagement_id: UUID, finding_id: str,
) -> str:
    capture_id = str(uuid4())
    capture = client.post(
        f"/engagements/{engagement_id}/audit-events",
        json={"actor_kind": "SYSTEM", "actor_id": "scoped-proxy", "event_type": "PROXY_REQUEST_COMPLETED",
              "payload": {"evidence_sha256": ARTIFACT_DIGEST, "evidence_acknowledged": True}},
        headers={**AUDIT_HEADERS, "Idempotency-Key": capture_id},
    )
    assert capture.status_code == 201
    audit = client.post(
        f"/engagements/{engagement_id}/audit-events",
        json={
            "actor_kind": "SYSTEM", "actor_id": "scoped-proxy",
            "event_type": "EVIDENCE_FIXTURE", "payload": {"synthetic": True},
            "event_type": "FINDING_EVIDENCE_LINKED", "payload": {
                "finding_id": finding_id, "engagement_id": str(engagement_id),
                "capture_event_id": capture_id, "evidence_sha256": ARTIFACT_DIGEST,
                "evidence_purpose": "FINDING_VALIDATION", "evidence_acknowledged": True,
            },
        },
        headers=AUDIT_HEADERS,
    )
    assert audit.status_code == 201
    record = audit.json()
    with psycopg.connect(database) as conn:
        conn.execute(
            """INSERT INTO finding_evidence_receipts
                   (engagement_id, finding_id, sha256, ledger_seq_id, record_hash)
               VALUES (%s, %s, %s, %s, %s)""",
            (engagement_id, finding_id, ARTIFACT_DIGEST, record["seq_id"], record["record_hash"]),
        )
    return str(record["record_hash"])


def signed_promotion(
    key: Ed25519PrivateKey, engagement_id: UUID, finding_id: str, record_hash: str,
    *, expected_status: FindingStatus = FindingStatus.HYPOTHESIS,
    new_status: FindingStatus = FindingStatus.CONFIRMED,
) -> FindingPromotion:
    draft = FindingPromotion(
        event_id=uuid4(), engagement_id=engagement_id, finding_id=finding_id,
        expected_status=expected_status, new_status=new_status,
        actor_id=OPERATOR, occurred_at=datetime.now(timezone.utc),
        evidence_sha256=ARTIFACT_DIGEST, evidence_record_hash=record_hash,
        promotion_signature=Ed25519Signature(signer_id=OPERATOR, signature="0" * 128),
    )
    return draft.model_copy(update={"promotion_signature": Ed25519Signature(
        signer_id=OPERATOR, signature=key.sign(draft.canonical_envelope()).hex(),
    )})


def test_receipt_pointing_to_an_unrelated_event_cannot_promote(
    promotion_client: TestClient, service_urls: tuple[str, str], operator: Ed25519PrivateKey,
) -> None:
    database = service_urls[0]
    owner, finding = seed_finding(database)
    audit = promotion_client.post(
        f"/engagements/{owner}/audit-events",
        json={"actor_kind": "SYSTEM", "actor_id": "scoped-proxy",
              "event_type": "EVIDENCE_FIXTURE", "payload": {"synthetic": True}},
        headers=AUDIT_HEADERS,
    )
    assert audit.status_code == 201
    record = audit.json()
    with psycopg.connect(database) as conn:
        conn.execute(
            """INSERT INTO finding_evidence_receipts
               (engagement_id, finding_id, sha256, ledger_seq_id, record_hash)
               VALUES (%s, %s, %s, %s, %s)""",
            (owner, finding, ARTIFACT_DIGEST, record["seq_id"], record["record_hash"]),
        )
    promotion = signed_promotion(operator, owner, finding, record["record_hash"])
    result = promotion_client.post(
        f"/engagements/{owner}/finding-promotions", json=promotion.model_dump(mode="json"),
    )
    assert result.status_code == 409
    with psycopg.connect(database) as conn:
        assert conn.execute(
            "SELECT status, status_event_id FROM findings WHERE engagement_id=%s AND id=%s",
            (owner, finding),
        ).fetchone() == ("HYPOTHESIS", None)
        assert conn.execute(
            "SELECT count(*) FROM immutable_audit_log WHERE engagement_id=%s", (owner,),
        ).fetchone() == (1,)


def test_promotion_requires_receipt_and_atomically_records_human_review(
    promotion_client: TestClient, service_urls: tuple[str, str], operator: Ed25519PrivateKey,
) -> None:
    database = service_urls[0]
    engagement_id, finding_id = seed_finding(database)

    missing = signed_promotion(operator, engagement_id, finding_id, "b" * 64)
    refused = promotion_client.post(
        f"/engagements/{engagement_id}/finding-promotions",
        json=missing.model_dump(mode="json"),
    )
    assert refused.status_code == 409
    with psycopg.connect(database) as conn:
        assert conn.execute(
            "SELECT status::text, status_event_id FROM findings WHERE engagement_id=%s AND id=%s",
            (engagement_id, finding_id),
        ).fetchone() == ("HYPOTHESIS", None)
        assert conn.execute(
            "SELECT count(*) FROM immutable_audit_log WHERE engagement_id=%s",
            (engagement_id,),
        ).fetchone() == (0,)

    evidence_hash = link_receipt(promotion_client, database, engagement_id, finding_id)
    promotion = signed_promotion(operator, engagement_id, finding_id, evidence_hash)
    path = f"/engagements/{engagement_id}/finding-promotions"
    first = promotion_client.post(path, json=promotion.model_dump(mode="json"))
    replay = promotion_client.post(path, json=promotion.model_dump(mode="json"))
    assert first.status_code == replay.status_code == 200
    assert first.json() == replay.json()
    assert first.json()["next_status"] == "CONFIRMED"

    with psycopg.connect(database) as conn:
        assert conn.execute(
            "SELECT status::text, status_event_id FROM findings WHERE engagement_id=%s AND id=%s",
            (engagement_id, finding_id),
        ).fetchone() == ("CONFIRMED", promotion.event_id)
        assert conn.execute(
            """SELECT from_status::text, to_status::text FROM finding_status_history
               WHERE engagement_id=%s AND event_id=%s""",
            (engagement_id, promotion.event_id),
        ).fetchone() == ("HYPOTHESIS", "CONFIRMED")
        human_events = conn.execute(
            """SELECT payload FROM immutable_audit_log
               WHERE engagement_id=%s AND payload->>'event_type'='finding.status_changed'""",
            (engagement_id,),
        ).fetchall()
        assert len(human_events) == 1
        assert human_events[0][0]["payload"] == {
            "finding_id": finding_id,
            "from_status": "HYPOTHESIS",
            "to_status": "CONFIRMED",
            "evidence_sha256": ARTIFACT_DIGEST,
            "evidence_record_hash": evidence_hash,
            "operator_signature": promotion.promotion_signature.model_dump(mode="json"),
            "requested_at": promotion.occurred_at.isoformat(),
        }

        # Even with a qualifying receipt, a direct status write has no new
        # human audit event and must fail at the database boundary.
        with pytest.raises(psycopg.errors.CheckViolation, match="promotion audit event"):
            with conn.transaction():
                conn.execute(
                    """UPDATE findings SET status='FALSE_POSITIVE'
                       WHERE engagement_id=%s AND id=%s""",
                    (engagement_id, finding_id),
                )

    demotion = signed_promotion(
        operator, engagement_id, finding_id, evidence_hash,
        expected_status=FindingStatus.CONFIRMED, new_status=FindingStatus.HYPOTHESIS,
    )
    assert promotion_client.post(path, json=demotion.model_dump(mode="json")).status_code == 200
    with psycopg.connect(database) as conn:
        # Once the finding cycles back, the old otherwise-valid event remains
        # permanently consumed and cannot authorize a fresh direct promotion.
        with pytest.raises(psycopg.errors.UniqueViolation):
            with conn.transaction():
                conn.execute(
                    """UPDATE findings SET status='CONFIRMED',status_event_id=%s
                       WHERE engagement_id=%s AND id=%s""",
                    (promotion.event_id, engagement_id, finding_id),
                )
        assert conn.execute(
            "SELECT status::text,status_event_id FROM findings WHERE engagement_id=%s AND id=%s",
            (engagement_id, finding_id),
        ).fetchone() == ("HYPOTHESIS", demotion.event_id)


def test_final_insert_and_tampered_signature_are_refused(
    promotion_client: TestClient, service_urls: tuple[str, str], operator: Ed25519PrivateKey,
) -> None:
    database = service_urls[0]
    engagement_id = uuid4()
    with psycopg.connect(database, autocommit=True) as conn:
        conn.execute("INSERT INTO engagements (id) VALUES (%s)", (engagement_id,))
        with pytest.raises(psycopg.errors.CheckViolation, match="must start as HYPOTHESIS"):
            conn.execute(
                """INSERT INTO findings (engagement_id,id,title,confidence_score,status)
                   VALUES (%s,'F-final','Unsupported final',0.5,'CONFIRMED')""",
                (engagement_id,),
            )

    engagement_id, finding_id = seed_finding(database)
    promotion = signed_promotion(operator, engagement_id, finding_id, "c" * 64)
    tampered = promotion.model_copy(update={"new_status": FindingStatus.FALSE_POSITIVE})
    response = promotion_client.post(
        f"/engagements/{engagement_id}/finding-promotions",
        json=tampered.model_dump(mode="json"),
    )
    assert response.status_code == 403
    with psycopg.connect(database) as conn:
        assert conn.execute(
            "SELECT status::text FROM findings WHERE engagement_id=%s AND id=%s",
            (engagement_id, finding_id),
        ).fetchone() == ("HYPOTHESIS",)
