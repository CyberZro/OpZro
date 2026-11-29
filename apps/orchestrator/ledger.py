"""Read the journal and serialize all appends under the engagement row lock."""

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from uuid import UUID, uuid4

from contracts.events import ActorType, AuditEvent, EngagementState, RecordedAuditEvent, TransitionEvent
from contracts.ledger import LedgerRecord
from contracts.plans import ValidationPlan
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from psycopg import Connection
from pydantic import ValidationError

from state_machine import Reason, TransitionDenied, require_engagement_id, require_review_transition

GENESIS_HASH = "0" * 64


class EngagementNotFound(LookupError):
    pass


class AuditReplayConflict(ValueError):
    pass


def get_state(conn: Connection, engagement_id: UUID) -> EngagementState:
    row = conn.execute(
        "SELECT current_state FROM engagements WHERE id = %s", (engagement_id,)
    ).fetchone()
    if row is None:
        raise EngagementNotFound(engagement_id)
    return EngagementState(row[0])


def read_ledger(conn: Connection, engagement_id: UUID, since: int) -> list[LedgerRecord]:
    get_state(conn, engagement_id)
    rows = conn.execute(
        """SELECT seq_id, payload, prev_record_hash, record_hash
           FROM immutable_audit_log WHERE engagement_id = %s AND seq_id > %s
           ORDER BY seq_id""",
        (engagement_id, since),
    )
    return [
        LedgerRecord.model_validate({
            "seq_id": seq, "payload": payload, "prev_record_hash": previous, "record_hash": digest,
        })
        for seq, payload, previous, digest in rows
    ]


def hash_record(previous_hash: str, event: TransitionEvent | RecordedAuditEvent) -> str:
    """Hash the 32-byte predecessor digest followed by the complete canonical event JSON."""
    payload = json.dumps(event.model_dump(mode="json"), sort_keys=True,
                         ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(bytes.fromhex(previous_hash) + payload.encode("utf-8")).hexdigest()


def _canonical_plan(document: object) -> tuple[bytes, ValidationPlan]:
    canonical = json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    try:
        plan = ValidationPlan.model_validate(document)
    except ValidationError as exc:
        raise TransitionDenied(Reason.PLAN_ACTION_REQUIRED, 422) from exc
    return canonical, plan


def _require_action_approvals(
    plan: ValidationPlan, trusted_keys: Mapping[str, Ed25519PublicKey],
) -> None:
    if plan.approved_action is None or plan.action_digest is None or plan.approver_sig is None:
        raise TransitionDenied(Reason.PLAN_ACTION_REQUIRED, 422)
    signatures = [plan.approver_sig]
    if plan.second_approver_sig is not None:
        signatures.append(plan.second_approver_sig)
    message = bytes.fromhex(plan.action_digest)
    for signature in signatures:
        key = trusted_keys.get(signature.signer_id)
        if key is None:
            raise TransitionDenied(Reason.PLAN_APPROVAL_INVALID, 403)
        try:
            key.verify(bytes.fromhex(signature.signature), message)
        except (InvalidSignature, ValueError) as exc:
            raise TransitionDenied(Reason.PLAN_APPROVAL_INVALID, 403) from exc


def _require_approved_plan(
    conn: Connection, engagement_id: UUID, event: TransitionEvent,
    trusted_keys: Mapping[str, Ed25519PublicKey],
) -> None:
    if event.approved_plan_id is None or event.approved_plan_hash is None:
        raise TransitionDenied(Reason.PLAN_BINDING_REQUIRED, 422)
    # The frozen composite key uses text for the plan ID. Resolve the signed
    # UUID against its canonical spelling without casting unrelated legacy IDs.
    row = conn.execute(
        """SELECT to_jsonb(p) FROM validation_plans AS p
           WHERE p.engagement_id = %s AND p.id = %s FOR SHARE""",
        (engagement_id, str(event.approved_plan_id)),
    ).fetchone()
    if row is None:
        raise TransitionDenied(Reason.PLAN_NOT_FOUND, 404)
    # Lock the reviewed row through the state change and ledger commit. Hash
    # every column, including the action envelope, approvals, and explicit nulls.
    canonical, plan = _canonical_plan(row[0])
    if hashlib.sha256(canonical).hexdigest() != event.approved_plan_hash:
        raise TransitionDenied(Reason.PLAN_HASH_MISMATCH, 409)
    _require_action_approvals(plan, trusted_keys)


def get_active_plan(
    conn: Connection, engagement_id: UUID, trusted_keys: Mapping[str, Ed25519PublicKey],
) -> tuple[ValidationPlan, str]:
    """Return only the unchanged plan bound by the active validation transition."""
    row = conn.execute(
        """SELECT e.current_state, binding.plan_id, binding.plan_hash, to_jsonb(p)
           FROM engagements AS e
           LEFT JOIN LATERAL (
               SELECT payload->>'approved_plan_id' AS plan_id,
                      payload->>'approved_plan_hash' AS plan_hash
               FROM immutable_audit_log
               WHERE engagement_id = e.id
                 AND payload ? 'from_state'
                 AND payload->>'to_state' = 'CONTROLLED_VALIDATION'
               ORDER BY seq_id DESC LIMIT 1
           ) AS binding ON TRUE
           LEFT JOIN validation_plans AS p
             ON p.engagement_id = e.id AND p.id = binding.plan_id
           WHERE e.id = %s""",
        (engagement_id,),
    ).fetchone()
    if row is None:
        raise EngagementNotFound(engagement_id)
    state, plan_id, plan_hash, document = row
    if EngagementState(state) != EngagementState.CONTROLLED_VALIDATION:
        raise TransitionDenied(Reason.PLAN_NOT_ACTIVE, 409)
    if plan_id is None or plan_hash is None or document is None:
        raise TransitionDenied(Reason.PLAN_NOT_ACTIVE, 409)
    canonical, plan = _canonical_plan(document)
    if hashlib.sha256(canonical).hexdigest() != plan_hash:
        raise TransitionDenied(Reason.PLAN_HASH_MISMATCH, 409)
    _require_action_approvals(plan, trusted_keys)
    return plan, str(plan_hash)


def _lock_engagement(conn: Connection, engagement_id: UUID) -> EngagementState:
    row = conn.execute(
        "SELECT current_state FROM engagements WHERE id = %s FOR UPDATE", (engagement_id,),
    ).fetchone()
    if row is None:
        raise EngagementNotFound(engagement_id)
    return EngagementState(row[0])


def _tail_hash(conn: Connection, engagement_id: UUID) -> str | None:
    row = conn.execute(
        """SELECT record_hash FROM immutable_audit_log
           WHERE engagement_id = %s ORDER BY seq_id DESC LIMIT 1""",
        (engagement_id,),
    ).fetchone()
    return str(row[0]) if row else None


def record_audit_event(
    conn: Connection, engagement_id: UUID, event: AuditEvent, key: UUID | None,
) -> tuple[LedgerRecord, bool]:
    """Append once per engagement and key. Return the receipt and whether it is new."""
    with conn.transaction():
        _lock_engagement(conn, engagement_id)
        if key is not None:
            prior = conn.execute(
                """SELECT seq_id, payload, prev_record_hash, record_hash,
                          (payload - ARRAY['event_id', 'engagement_id', 'occurred_at']) = %s::jsonb
                   FROM immutable_audit_log
                   WHERE engagement_id = %s AND payload ? 'actor_kind' AND payload->>'event_id' = %s""",
                (event.model_dump_json(), engagement_id, str(key)),
            ).fetchone()
            if prior is not None:
                seq, body, previous, digest, matches = prior
                if not matches:
                    raise AuditReplayConflict(key)
                return LedgerRecord.model_validate({
                    "seq_id": seq, "payload": body, "prev_record_hash": previous, "record_hash": digest,
                }), False

        recorded = RecordedAuditEvent(
            **event.model_dump(), event_id=key or uuid4(), engagement_id=engagement_id,
            occurred_at=datetime.now(timezone.utc),
        )
        previous = _tail_hash(conn, engagement_id) or GENESIS_HASH
        digest = hash_record(previous, recorded)
        row = conn.execute(
            """INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash)
               VALUES (%s::jsonb, %s, %s) RETURNING seq_id""",
            (recorded.model_dump_json(), previous, digest),
        ).fetchone()
        assert row is not None  # INSERT ... RETURNING always supplies the inserted row.
        return LedgerRecord(
            seq_id=row[0], event=recorded, prev_record_hash=previous, record_hash=digest,
        ), True


def record_review_transition(
    conn: Connection, engagement_id: UUID, event: TransitionEvent,
    trusted_keys: Mapping[str, Ed25519PublicKey],
) -> str:
    require_engagement_id(engagement_id, event)
    require_review_transition(event, trusted_keys)
    with conn.transaction():
        if _lock_engagement(conn, engagement_id) != event.from_state:
            raise TransitionDenied(Reason.STATE_MISMATCH, 409)
        # Cycles must not make an already consumed approval valid a second time.
        # Audit-only event IDs occupy a separate namespace from transitions.
        prior = conn.execute(
            """SELECT 1 FROM immutable_audit_log
               WHERE engagement_id = %s AND payload ? 'from_state'
                 AND payload->>'event_id' = %s LIMIT 1""",
            (engagement_id, event.event_id),
        ).fetchone()
        if prior is not None:
            raise TransitionDenied(Reason.EVENT_REPLAY, 409)
        if event.to_state == EngagementState.CONTROLLED_VALIDATION:
            # The graph admits this target only from AWAITING_HITL_GATE.
            _require_approved_plan(conn, engagement_id, event, trusted_keys)
        previous = _tail_hash(conn, engagement_id) or GENESIS_HASH
        digest = hash_record(previous, event)
        conn.execute(
            """WITH recorded AS (
                   UPDATE engagements SET current_state = %s
                   WHERE id = %s RETURNING id
               )
               INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash)
               SELECT %s::jsonb, %s, %s FROM recorded""",
            (event.to_state, engagement_id, event.model_dump_json(), previous, digest),
        )
        return digest


def halt_engagement(conn: Connection, engagement_id: UUID) -> str | None:
    """Stop under the engagement lock. An already halted, unjournaled row has no hash."""
    with conn.transaction():
        state = _lock_engagement(conn, engagement_id)
        if state == EngagementState.HALTED_KILLSWITCH:
            # Audit-only events may follow a stop. Return the stop's own receipt on retry.
            row = conn.execute(
                """SELECT record_hash FROM immutable_audit_log
                   WHERE engagement_id = %s AND payload->>'to_state' = 'HALTED_KILLSWITCH'
                   ORDER BY seq_id DESC LIMIT 1""",
                (engagement_id,),
            ).fetchone()
            return str(row[0]) if row else None

        stop = TransitionEvent(
            event_id=str(uuid4()), engagement_id=str(engagement_id), from_state=state,
            to_state=EngagementState.HALTED_KILLSWITCH, actor_type=ActorType.SYSTEM,
            actor_id="orchestrator:killswitch", occurred_at=datetime.now(timezone.utc),
        )
        previous = _tail_hash(conn, engagement_id) or GENESIS_HASH
        digest = hash_record(previous, stop)
        conn.execute(
            """WITH halted AS (
                   UPDATE engagements SET current_state = 'HALTED_KILLSWITCH'
                   WHERE id = %s RETURNING id
               )
               INSERT INTO immutable_audit_log (payload, prev_record_hash, record_hash)
               SELECT %s::jsonb, %s, %s FROM halted""",
            (engagement_id, stop.model_dump_json(), previous, digest),
        )
        return digest
