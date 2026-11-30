"""Human-signed, evidence-gated finding status changes."""

import json
from typing import Annotated, Literal
from uuid import UUID

from contracts.events import ActorType, AuditEvent, Ed25519Signature
from contracts.findings import FindingStatus
from contracts.roe import Sha256Hex
from fastapi import APIRouter, Depends, HTTPException
from pydantic import AwareDatetime, AfterValidator, BaseModel, ConfigDict, Field, model_validator

from deps import Services, services
from ledger import (
    AuditReplayConflict, EngagementNotFound, FindingEvidenceMissing, FindingNotFound,
    FindingStatusMismatch, record_finding_promotion,
)
from signatures import verify_operator_signature

router = APIRouter(prefix="/engagements")
Resources = Annotated[Services, Depends(services)]


def valid_finding_id(value: str) -> str:
    if "\x00" in value:
        raise ValueError("finding_id must contain valid PostgreSQL text")
    value.encode("utf-8")
    return value


FindingId = Annotated[str, Field(strict=True, min_length=1), AfterValidator(valid_finding_id)]


class FindingPromotion(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: UUID
    engagement_id: UUID
    finding_id: FindingId
    expected_status: FindingStatus
    new_status: FindingStatus
    actor_id: str = Field(strict=True, min_length=1)
    occurred_at: AwareDatetime
    evidence_sha256: Sha256Hex | None = None
    evidence_record_hash: Sha256Hex | None = None
    promotion_signature: Ed25519Signature

    @model_validator(mode="after")
    def complete_evidence_reference(self) -> "FindingPromotion":
        references = (self.evidence_sha256, self.evidence_record_hash)
        if (references[0] is None) != (references[1] is None):
            raise ValueError("evidence digest and ledger hash must be supplied together")
        if self.new_status != FindingStatus.HYPOTHESIS and references[0] is None:
            raise ValueError("a non-hypothesis status requires linked evidence")
        return self

    def canonical_envelope(self) -> bytes:
        payload = self.model_dump(mode="json", exclude={"promotion_signature"})
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")


class FindingPromotionResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: Literal["applied"] = "applied"
    previous_status: FindingStatus
    next_status: FindingStatus
    ledger_hash: Sha256Hex


def promotion_audit(body: FindingPromotion) -> AuditEvent:
    return AuditEvent(
        actor_kind=ActorType.HUMAN_OPERATOR,
        actor_id=body.actor_id,
        event_type="finding.status_changed",
        payload={
            "finding_id": body.finding_id,
            "from_status": body.expected_status.value,
            "to_status": body.new_status.value,
            "evidence_sha256": body.evidence_sha256,
            "evidence_record_hash": body.evidence_record_hash,
            "operator_signature": body.promotion_signature.model_dump(mode="json"),
            "requested_at": body.occurred_at.isoformat(),
        },
    )


@router.post("/{id}/finding-promotions")
def promote_finding(
    id: UUID, body: FindingPromotion, resources: Resources,
) -> FindingPromotionResponse:
    if body.engagement_id != id:
        raise HTTPException(422, "Promotion belongs to a different engagement")
    if body.expected_status == body.new_status:
        raise HTTPException(409, "Finding already has the requested status")
    if not verify_operator_signature(
        body.actor_id, body.promotion_signature, body.canonical_envelope(),
        resources.trusted_public_keys,
    ):
        raise HTTPException(403, "A trusted human promotion signature is required")

    try:
        with resources.database.connection() as conn:
            receipt = record_finding_promotion(
                conn, id, body.finding_id, body.expected_status, body.new_status,
                body.evidence_sha256, body.evidence_record_hash,
                promotion_audit(body), body.event_id,
            )
    except (EngagementNotFound, FindingNotFound) as exc:
        raise HTTPException(404, "Engagement or finding not found") from exc
    except FindingEvidenceMissing as exc:
        raise HTTPException(409, "Finding has no matching immutable evidence receipt") from exc
    except FindingStatusMismatch as exc:
        raise HTTPException(409, "Finding status changed; review and sign again") from exc
    except AuditReplayConflict as exc:
        raise HTTPException(409, "Promotion event ID was already used") from exc

    return FindingPromotionResponse(
        previous_status=body.expected_status,
        next_status=body.new_status,
        ledger_hash=receipt.record_hash,
    )
