"""Validation plan and exact human-approved action records."""

import hashlib
import json
from enum import StrEnum
from typing import Literal, Self
import ipaddress
import json
from enum import StrEnum
from typing import Literal, Self
from urllib.parse import urlsplit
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
    """One end-to-end request header after proxy transport headers are removed."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(
        min_length=1, max_length=128, pattern=r"^[!#$%&'*+\-.^_`|~0-9a-z]+$",
    )
    value_hex: str = Field(max_length=131_072, pattern=r"^(?:[0-9a-f]{2})*$")

    @field_validator("name")
    @classmethod
    def require_lowercase_name(cls, value: str) -> str:
        if value != value.lower():
            raise ValueError("approved header names must be lowercase")
        return value


class ApprovedAction(BaseModel):
    """Canonical request and execution limits reviewed by a human operator."""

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
    method: str = Field(
        min_length=1, max_length=32, pattern=r"^[!#$%&'*+\-.^_`|~0-9A-Z]+$",
    )
    path_and_query: str = Field(min_length=1, max_length=8192)
    headers: tuple[ApprovedHeader, ...] = Field(max_length=256)
    body_sha256: Sha256Hex
    expected_delta: str = Field(min_length=1, max_length=8192)
    max_executions: int = Field(strict=True, ge=1, le=1000)
    expires_at: AwareDatetime
    nonce: UUID

    @model_validator(mode="after")
    def require_proxy_canonical_form(self) -> Self:
        try:
            parsed = urlsplit(f"{self.scheme}://{self.authority}")
            host = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise ValueError("approved authority is invalid") from exc
        if (
            host is None
            or port is None
            or port == 0
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
            or not self.authority.isascii()
        ):
            raise ValueError("approved authority must be a normalized host with explicit port")
        normalized_host = host.lower()
        try:
            address = ipaddress.ip_address(normalized_host)
        except ValueError:
            labels = normalized_host.rstrip(".").split(".")
            if (
                len(normalized_host) > 253
                or any(
                    not label
                    or len(label) > 63
                    or label.startswith("-")
                    or label.endswith("-")
                    or any(not (character.isascii() and (character.isalnum() or character == "-"))
                           for character in label)
                    for label in labels
                )
            ):
                raise ValueError("approved authority host is invalid")
        else:
            normalized_host = address.compressed
        canonical_authority = (
            f"[{normalized_host}]:{port}" if ":" in normalized_host else f"{normalized_host}:{port}"
        )
        if self.authority != canonical_authority:
            raise ValueError("approved authority is not normalized")

        path = self.path_and_query.split("?", 1)[0]
        if (
            not path.startswith("/")
            or "#" in self.path_and_query
            or not self.path_and_query.isascii()
            or any(ord(character) < 0x21 or ord(character) > 0x7e
                   for character in self.path_and_query)
        ):
            raise ValueError("approved path and query are invalid")
        segments = path[1:].split("/")
        if any(
            segment in (".", "..")
            or (not segment and index + 1 != len(segments))
            or any(not (character.isalnum() or character in "._~-") for character in segment)
            for index, segment in enumerate(segments)
        ):
            raise ValueError("approved path is not in proxy canonical form")
        names = [header.name for header in self.headers]
        if names != sorted(names):
            raise ValueError("approved headers must be sorted by name")
        if sum(len(header.name) + len(header.value_hex) for header in self.headers) > 132_096:
            raise ValueError("approved headers exceed the proxy header limit")
        return self

    def request_envelope(self) -> dict[str, object]:
        """Return exactly the request fields M4 computes from the egress request."""
        return {
            "authority": self.authority,
            "body_sha256": self.body_sha256,
            "headers": [header.model_dump(mode="json") for header in self.headers],
            "method": self.method,
            "path_and_query": self.path_and_query,
            "scheme": self.scheme,
        }

    def canonical_envelope(self) -> bytes:
        return json.dumps(
            self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    def digest(self) -> str:
        return hashlib.sha256(self.canonical_envelope()).hexdigest()
    def request_digest(self) -> str:
        request = json.dumps(
            self.request_envelope(), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(request).hexdigest()


class ValidationPlan(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    blast_radius: BlastRadius
    # Null only for historical/proposed rows. Such a row is never activatable.
    approved_action: ApprovedAction | None = None
    action_digest: Sha256Hex | None = None
    approved_action: ApprovedAction | None = Field(
        default=None, exclude_if=lambda value: value is None,
    )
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


class ActivePlan(BaseModel):
    """The immutable plan identity currently authorizing controlled validation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_id: UUID
    plan_hash: Sha256Hex
    action: ApprovedAction
