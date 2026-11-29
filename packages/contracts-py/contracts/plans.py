"""Validation plan and exact human-approved action records."""

import hashlib
import json
from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from .events import Ed25519Signature, Sha256Hex


class BlastRadius(StrEnum):
    READ_ONLY = "READ_ONLY"
    REVERSIBLE = "REVERSIBLE"
    DESTRUCTIVE = "DESTRUCTIVE"


class ApprovedHeader(BaseModel):
    """One end-to-end request header after proxy normalization."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(pattern=r"^[!#$%&'*+\-.^_`|~0-9a-z]+$", max_length=256)
    value_hex: str = Field(pattern=r"^(?:[0-9a-f]{2})*$", max_length=131_072)


class ApprovedAction(BaseModel):
    """Canonical request identity and bounded execution authority."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scheme: Literal["http", "https"]
    authority: str = Field(min_length=3, max_length=512)
    method: str = Field(pattern=r"^[!#$%&'*+\-.^_`|~0-9A-Z]+$", max_length=64)
    path_and_query: str = Field(min_length=1, max_length=8192)
    headers: tuple[ApprovedHeader, ...] = Field(max_length=512)
    body_sha256: Sha256Hex
    expected_delta: str = Field(min_length=1, max_length=8192)
    max_executions: int = Field(ge=1, le=10_000)
    expires_at: AwareDatetime
    nonce: UUID

    @field_validator("path_and_query")
    @classmethod
    def require_origin_form(cls, value: str) -> str:
        if not value.startswith("/") or "#" in value:
            raise ValueError("approved request target must be origin-form without a fragment")
        return value

    @field_validator("headers")
    @classmethod
    def require_canonical_headers(
        cls, value: tuple[ApprovedHeader, ...],
    ) -> tuple[ApprovedHeader, ...]:
        forbidden = {
            "connection", "content-length", "host", "keep-alive", "proxy-authenticate",
            "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
            "proxy-connection", "x-security-assessment-id",
        }
        if any(item.name in forbidden for item in value):
            raise ValueError("proxy-managed and hop-by-hop headers are not approvable")
        if sum(len(item.name) + len(item.value_hex) // 2 for item in value) > 65_536:
            raise ValueError("approved headers exceed the proxy header budget")
        # Stable name sorting preserves the order of repeated values, which can
        # be security-relevant for headers whose recipients process them in order.
        if list(value) != sorted(value, key=lambda item: item.name):
            raise ValueError("approved headers must use canonical sorted order")
        return value

    def canonical_envelope(self) -> bytes:
        return json.dumps(
            self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    def digest(self) -> str:
        return hashlib.sha256(self.canonical_envelope()).hexdigest()


class ValidationPlan(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    blast_radius: BlastRadius
    # Null only for historical/proposed rows. Such a row is never activatable.
    approved_action: ApprovedAction | None = None
    action_digest: Sha256Hex | None = None
    approver_sig: Ed25519Signature | None = None
    second_approver_sig: Ed25519Signature | None = None

    @model_validator(mode="after")
    def require_action_approvals(self) -> Self:
        if (self.approved_action is None) != (self.action_digest is None):
            raise ValueError("approved action and digest must be supplied together")
        if self.approved_action is not None:
            if self.action_digest != self.approved_action.digest():
                raise ValueError("approved action digest does not match its canonical envelope")
            if self.approver_sig is None:
                raise ValueError("activatable plans require an approval signature")
        if self.blast_radius == BlastRadius.DESTRUCTIVE:
            first, second = self.approver_sig, self.second_approver_sig
            if first is None or second is None:
                raise ValueError("destructive plans require two approvals")
            if first.signer_id == second.signer_id or first.signature == second.signature:
                raise ValueError("destructive plans require distinct approvers and signatures")
        return self
