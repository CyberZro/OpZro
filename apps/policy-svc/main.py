"""Admission decisions for HTTP requests under an active, operator-provisioned RoE.

Only trusted service configuration supplies manifests, the orchestrator/OPA
origins, and Redis accounting. Request identifiers never select a network origin.
"""

import calendar
import asyncio
import hashlib
import json
import os
import re
import secrets
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import BoundedSemaphore, Lock
from typing import Self, TypedDict
from uuid import UUID, uuid4

import httpx
from contracts.plans import ApprovedHeader, ValidationPlan
from typing import Literal, TypedDict
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from contracts.events import EngagementState
from contracts.plans import ActivePlan, ApprovedHeader
from contracts.roe import ExecutionMode, RoeManifest
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from redis import Redis
from redis.exceptions import RedisError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from settlements import (
    Completion, ConflictingCompletion, SettlementAcknowledgement, SettlementBatch, SettlementResponse,
)


MAX_REQUEST_BODY_BYTES = 128 * 1024
REQUEST_BODY_TIMEOUT_SECONDS = 10


class _RequestBodyTooLarge(Exception):
    pass


class _RequestBodyTimedOut(Exception):
    pass


class RequestBodyLimitMiddleware:
    """Bound HTTP request bodies before Starlette can accumulate them."""

    def __init__(
        self, app: ASGIApp, *, max_bytes: int = MAX_REQUEST_BODY_BYTES,
        timeout_seconds: float = REQUEST_BODY_TIMEOUT_SECONDS,
    ) -> None:
        if max_bytes < 1 or timeout_seconds <= 0:
            raise ValueError("request body limits must be positive")
        self.app = app
        self.max_bytes = max_bytes
        self.timeout_seconds = timeout_seconds

    @staticmethod
    def _content_length(scope: Scope) -> int | None:
        values = [
            value for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if len(values) != 1:
            return None
        try:
            return int(values[0])
        except ValueError:
            # The cumulative counter remains authoritative for absent,
            # malformed, duplicated, or misleading declarations.
            return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if (declared := self._content_length(scope)) is not None and declared > self.max_bytes:
            await JSONResponse(
                status_code=413, content={"detail": "REQUEST_BODY_TOO_LARGE"},
            )(scope, receive, send)
            return

        received = 0
        complete = False
        deadline = asyncio.get_running_loop().time() + self.timeout_seconds
        response_started = False

        async def limited_receive() -> Message:
            nonlocal complete, received
            if complete:
                return await receive()
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise _RequestBodyTimedOut
            try:
                async with asyncio.timeout(remaining):
                    message = await receive()
            except TimeoutError:
                raise _RequestBodyTimedOut from None
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if len(chunk) > self.max_bytes - received:
                    raise _RequestBodyTooLarge
                received += len(chunk)
                complete = not message.get("more_body", False)
            return message

        async def tracked_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except (_RequestBodyTooLarge, _RequestBodyTimedOut) as exc:
            if response_started:
                raise
            status_code, detail = (
                (413, "REQUEST_BODY_TOO_LARGE")
                if isinstance(exc, _RequestBodyTooLarge)
                else (408, "REQUEST_BODY_TIMEOUT")
            )
            await JSONResponse(status_code=status_code, content={"detail": detail})(scope, receive, send)


class HttpRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    method: str
    scheme: str
    authority: str
    host: str
    ip: str
    path: str
    path_and_query: str
    headers: tuple[ApprovedHeader, ...]
    body_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    ts: str
    approved_plan_id: UUID
    approved_plan_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def canonical_destination(self) -> Self:
        if self.scheme not in ("http", "https") or self.path != self.path_and_query.split("?", 1)[0]:
            raise ValueError("inconsistent canonical request target")
        if self.authority.startswith("["):
            closing = self.authority.find("]")
            if closing < 2 or self.authority[closing + 1:closing + 2] != ":":
                raise ValueError("authority requires an explicit port")
            authority_host = self.authority[1:closing]
            port = self.authority[closing + 2:]
        else:
            if self.authority.count(":") != 1:
                raise ValueError("authority requires an explicit port")
            authority_host, port = self.authority.rsplit(":", 1)
        if (
            authority_host != self.host or authority_host != authority_host.lower()
            or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65_535
        ):
            raise ValueError("authority is not normalized")
        return self
    method: str = Field(min_length=1, max_length=32)
    host: str = Field(min_length=1, max_length=253)
    ip: str = Field(min_length=2, max_length=45)
    path: str = Field(min_length=1, max_length=8192)
    ts: str = Field(min_length=1, max_length=64)
    scheme: Literal["http", "https"]
    authority: str = Field(min_length=3, max_length=512)
    path_and_query: str = Field(min_length=1, max_length=8192)
    headers: tuple[ApprovedHeader, ...] = Field(max_length=256)
    body_sha256: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    request_digest: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)

    def request_envelope(self) -> dict[str, object]:
        return {
            "authority": self.authority,
            "body_sha256": self.body_sha256,
            "headers": [header.model_dump(mode="json") for header in self.headers],
            "method": self.method,
            "path_and_query": self.path_and_query,
            "scheme": self.scheme,
        }


class Evaluation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    manifest_hash: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    approved_plan_id: str = Field(
        pattern=r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$",
        min_length=36, max_length=36,
    )
    approved_plan_hash: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    request: HttpRequest


class ActivePlanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    plan: ValidationPlan
    approved_plan_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class Decision(BaseModel):
    allow: bool = False
    reason: str


class StateAuthority(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    state: EngagementState
    approval: ActivePlan | None = None


@dataclass(frozen=True)
class AdmissionAuthority:
    epoch: int
    nonce: str
    max_executions: int
    expires_at: datetime


AuthorityResult = Decision | AdmissionAuthority | int | None
KILLSWITCH_EPOCH_HEADER = "X-Killswitch-Epoch"
POLICY_EPOCH_HEADER = "X-Policy-Killswitch-Epoch"


class Runtime(TypedDict):
    tokens: int
    active_workers: int
    errors_5xx: int


@dataclass(frozen=True)
class PlanAuthorization:
    usage_key: str
    max_executions: int
    expires_at: datetime


class InvalidInput(ValueError):
    pass


class Bucket(BaseModel):
    """Redis state. Credit is stored in millionths of a request."""

    model_config = ConfigDict(extra="forbid", strict=True)
    credit: int = Field(ge=0)
    at_us: int = Field(ge=0)
    rate: int = Field(ge=0)
    active_workers: int = Field(ge=0)
    errors_5xx: int = Field(ge=0)
    plan_uses: dict[str, int] = Field(default_factory=dict, max_length=1024)

    @field_validator("plan_uses")
    @classmethod
    def valid_plan_uses(cls, value: dict[str, int]) -> dict[str, int]:
        if any(re.fullmatch(r"[0-9a-f]{64}", key) is None or type(count) is not int or count < 1
               for key, count in value.items()):
            raise ValueError("invalid plan execution accounting")
        return value


class AuthorityChecks:
    """Bound both active-plan HTTP calls and submitted jobs within this app."""

    def __init__(self, executor: ThreadPoolExecutor, workers: int) -> None:
        self.executor = executor
        self.slots = BoundedSemaphore(workers)

    @contextmanager
    def pending(
        self, check: Callable[[], Decision | PlanAuthorization | None],
    ) -> Iterator[Future[Decision | PlanAuthorization | None]]:
        def fail_closed() -> Decision | PlanAuthorization | None:
    def pending(self, check: Callable[[], AuthorityResult]) -> Iterator[Future[AuthorityResult]]:
        def fail_closed() -> AuthorityResult:
            try:
                return check()
            except Exception:
                # A failed authority task can never become an admission proof.
                return Decision(reason="STATE_UNAVAILABLE")

        self.slots.acquire()
        try:
            try:
                future = self.executor.submit(fail_closed)
            except RuntimeError as exc:
                raise InvalidInput("authority executor unavailable") from exc
            try:
                yield future
            finally:
                # Every request drains its own HTTP operation, including on a
                # failed policy query, denied window, or reservation CAS error.
                future.result()
        finally:
            self.slots.release()


class AccountStore:
    """Per-engagement limits shared by all policy-service processes.

    Trusted provisioning and response observers use initialize and complete.
    A receipt only correlates accounting. It is never accepted by /evaluate.
    Dropping a completion holds its worker slot until it can be reconciled.
    """

    def __init__(self, redis: Redis, time_us: Callable[[], int] | None = None) -> None:
        self.redis = redis
        self.time_us = time_us

    @staticmethod
    def _key(engagement_id: str) -> str:
        try:
            engagement_id = str(UUID(engagement_id))
        except ValueError:
            pass  # The frozen contract also supports opaque engagement identifiers.
        return "redops:policy:v1:" + engagement_id

    @staticmethod
    def _control_key(engagement_id: str) -> str:
        try:
            engagement_id = str(UUID(engagement_id))
        except ValueError:
            pass
        return "redops:killswitch:v1:" + engagement_id

    @staticmethod
    def _approval_key(engagement_id: str, nonce: str) -> str:
        try:
            engagement_id = str(UUID(engagement_id))
        except ValueError:
            pass
        return f"redops:approval:v1:{engagement_id}:{nonce}"

    def initialize(self, engagement_id: str) -> None:
        """Provision once without resetting live limits or outstanding work."""
        empty = Bucket(credit=0, at_us=0, rate=0, active_workers=0, errors_5xx=0)
        self.redis.eval(
            "if redis.call('EXISTS', KEYS[1]) == 0 then "
            "return redis.call('HSET', KEYS[1], 'state', ARGV[1]) end return 0",
            1, self._key(engagement_id), empty.model_dump_json(),
        )

    def _read(self, key: str) -> tuple[str, Bucket]:
        # Read metadata and count outstanding receipts in one snapshot. Broken
        # or partial accounting must never make more worker slots available.
        snapshot: object = self.redis.eval(
            "return {redis.call('HGET', KEYS[1], 'state'), redis.call('HLEN', KEYS[1]) - 1}",
            1, key,
        )
        if not isinstance(snapshot, list) or len(snapshot) != 2:
            raise InvalidInput("invalid accounting response")
        return self._decode_bucket(snapshot[0], snapshot[1])

    @staticmethod
    def _decode_bucket(raw: object, receipts: object) -> tuple[str, Bucket]:
        if not isinstance(raw, (str, bytes)):
            raise InvalidInput("missing accounting")
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        strict_json(raw.encode("utf-8"))
        bucket = Bucket.model_validate_json(raw)
        if type(receipts) is not int or bucket.active_workers != receipts:
            raise InvalidInput("inconsistent worker count")
        if bucket.credit > bucket.rate * 1_000_000:
            raise InvalidInput("invalid bucket credit")
        if bucket.rate == 0 and (
            bucket.at_us or bucket.active_workers or bucket.errors_5xx or bucket.plan_uses
        ):
            raise InvalidInput("invalid initial bucket")
        return raw, bucket

    @staticmethod
    def _lua_time_us(instant: object) -> int:
        # Redis TIME inside Lua returns decimal bulk strings, unlike the
        # redis-py TIME command callback's integer tuple. Never use Lua tonumber
        # or cjson: bucket credit and counters remain exact Python integers.
        if not isinstance(instant, list) or len(instant) != 2:
            raise InvalidInput("invalid accounting clock")
        parts: list[int] = []
        for component in instant:
            if isinstance(component, bytes):
                component = component.decode("ascii")
            if not isinstance(component, str) or re.fullmatch(r"[0-9]{1,19}", component) is None:
                raise InvalidInput("invalid accounting clock")
            parts.append(int(component))
        seconds, micros = parts
        if seconds > 2 ** 63 - 1 or not 0 <= micros < 1_000_000:
            raise InvalidInput("invalid accounting clock")
        return seconds * 1_000_000 + micros

    def _admission_snapshot(self, key: str) -> tuple[str, Bucket, int]:
        if self.time_us is not None:
            # Keep the deterministic injected-clock interface used by trusted
            # tests and callers, including one fresh clock sample per CAS retry.
            raw, bucket = self._read(key)
            now = self._now_us()
            if type(now) is not int or now < 0:
                raise InvalidInput("invalid accounting clock")
            return raw, bucket, now
        snapshot: object = self.redis.eval(
            "return {redis.call('HGET', KEYS[1], 'state'), "
            "redis.call('HLEN', KEYS[1]) - 1, redis.call('TIME')}",
            1, key,
        )
        if not isinstance(snapshot, list) or len(snapshot) != 3:
            raise InvalidInput("invalid accounting response")
        raw, bucket = self._decode_bucket(snapshot[0], snapshot[1])
        return raw, bucket, self._lua_time_us(snapshot[2])

    def _now_us(self) -> int:
        if self.time_us is not None:
            return self.time_us()
        instant = self.redis.time()
        if not isinstance(instant, tuple) or len(instant) != 2:
            raise InvalidInput("invalid accounting clock")
        seconds, micros = instant
        if not isinstance(seconds, int) or not isinstance(micros, int) or not 0 <= micros < 1_000_000:
            raise InvalidInput("invalid accounting clock")
        return seconds * 1_000_000 + micros

    def _update(self, script: str, key: str, *arguments: str) -> str:
        result: object = self.redis.eval(script, 1, key, *arguments)
        if isinstance(result, bytes):
            return result.decode("ascii")
        if isinstance(result, str):
            return result
        raise InvalidInput("invalid accounting response")

    def _reserve(
        self, engagement_id: str, capacity: int, judge: Callable[[Runtime], Decision],
        *, authority: AuthorityChecks | None = None,
        state_check: Callable[[], Decision | PlanAuthorization | None] | None = None,
        allow_recheck: Callable[[Runtime, Decision], Decision] | None = None,
        plan_clock: Callable[[], datetime] | None = None,
    ) -> tuple[Decision, str | None]:
        state_check: Callable[[], AuthorityResult] | None = None,
        allow_recheck: Callable[[Runtime, Decision], Decision] | None = None,
    ) -> tuple[Decision, str | None, int | None]:
        if (authority is None) != (state_check is None):
            raise InvalidInput("incomplete authority configuration")
        key = self._key(engagement_id)
        control_key = self._control_key(engagement_id)
        for _ in range(12):
            raw, bucket, now = self._admission_snapshot(key)
            if now < bucket.at_us:
                return Decision(reason="CLOCK_UNAVAILABLE"), None, None
            # Preserve authority freshness: start M2 only after validated Redis
            # accounting and its clock, then overlap M2 with OPA evaluation.
            context = authority.pending(state_check) if authority is not None and state_check is not None else nullcontext(None)
            with context as pending:
                # At a rate change, refill elapsed time at the more restrictive rate.
                credit = capacity * 1_000_000
                if bucket.rate:
                    earned = (now - bucket.at_us) * min(capacity, bucket.rate)
                    credit = min(credit, bucket.credit + earned)
                runtime = Runtime(tokens=credit // 1_000_000, active_workers=bucket.active_workers,
                                  errors_5xx=bucket.errors_5xx)
                decision = judge(runtime)
                plan: PlanAuthorization | None = None
                if pending is not None:
                    authority_result = pending.result()
                    if isinstance(authority_result, Decision):
                        return authority_result, None
                    plan = authority_result
                if plan is not None:
                    if plan_clock is None:
                        raise InvalidInput("missing plan clock")
                    uses = bucket.plan_uses.get(plan.usage_key, 0)
                    if uses >= plan.max_executions:
                        return Decision(reason="PLAN_LIMIT_DENIED"), None
                    if plan.usage_key not in bucket.plan_uses and len(bucket.plan_uses) >= 1024:
                        return Decision(reason="PLAN_ACCOUNTING_EXHAUSTED"), None
                epoch: int | None = None
                admission: AdmissionAuthority | None = None
                if pending is not None:
                    authority_result = pending.result()
                    if isinstance(authority_result, Decision):
                        return authority_result, None, None
                    if isinstance(authority_result, AdmissionAuthority):
                        admission = authority_result
                        epoch = authority_result.epoch
                    # None preserves direct trusted callers that predate epochs;
                    # production M2 supplies a validated integer on every allow.
                    elif authority_result is None:
                        epoch = 0
                    else:
                        epoch = authority_result
                    if type(epoch) is not int or not 0 <= epoch <= 2**63 - 1:
                        raise InvalidInput("invalid killswitch epoch")
                if decision.allow and allow_recheck is not None:
                    decision = allow_recheck(runtime, decision)
                if not decision.allow:
                    return decision, None, None
                if credit < 1_000_000:
                    return Decision(reason="RATE_DENIED"), None
                if plan is not None:
                    assert plan_clock is not None
                    plan_now = plan_clock()
                    if plan_now.utcoffset() is None:
                        return Decision(reason="CLOCK_UNAVAILABLE"), None
                    if plan_now.astimezone(timezone.utc) >= plan.expires_at.astimezone(timezone.utc):
                        return Decision(reason="PLAN_EXPIRED"), None
                plan_uses = dict(bucket.plan_uses)
                if plan is not None:
                    plan_uses[plan.usage_key] = plan_uses.get(plan.usage_key, 0) + 1
                updated = Bucket(
                    credit=credit - 1_000_000, at_us=now, rate=capacity,
                    active_workers=bucket.active_workers + 1, errors_5xx=bucket.errors_5xx,
                    plan_uses=plan_uses,
                )
                    return Decision(reason="RATE_DENIED"), None, None
                updated = Bucket(credit=credit - 1_000_000, at_us=now, rate=capacity,
                                 active_workers=bucket.active_workers + 1, errors_5xx=bucket.errors_5xx)
                receipt = str(uuid4())
                # Compare the exact snapshot evaluated by Rego. A competing change
                # requires a new decision before any counters are written.
                if admission is None:
                    stored = self._update(
                        "local control = redis.call('GET', ARGV[4]) "
                        "if ARGV[5] ~= '' then "
                        "local expected = ARGV[5] .. ':0' "
                        "if not (ARGV[5] == '0' and not control) and control ~= expected then "
                        "return 'stopped' end end "
                        "if redis.call('HGET', KEYS[1], 'state') ~= ARGV[1] then return 'retry' end "
                        "if redis.call('HEXISTS', KEYS[1], ARGV[3]) == 1 then return 'retry' end "
                        "redis.call('HSET', KEYS[1], 'state', ARGV[2], ARGV[3], '1') return 'ok'",
                        key, raw, updated.model_dump_json(), receipt, control_key,
                        "" if epoch is None else str(epoch),
                    )
                else:
                    expiry = admission.expires_at.astimezone(timezone.utc)
                    expiry_seconds = calendar.timegm(expiry.utctimetuple())
                    stored_value: object = self.redis.eval(
                        "local control = redis.call('GET', ARGV[4]) "
                        "local expected = ARGV[5] .. ':0' "
                        "if not (ARGV[5] == '0' and not control) and control ~= expected then "
                        "return 'stopped' end "
                        "local now = redis.call('TIME') "
                        "if #now[1] > #ARGV[7] or (#now[1] == #ARGV[7] and "
                        "(now[1] > ARGV[7] or (now[1] == ARGV[7] and tonumber(now[2]) >= tonumber(ARGV[8])))) "
                        "then return 'expired' end "
                        "local used = redis.call('GET', KEYS[2]) "
                        "if used and (string.match(used, '^%d+$') == nil or tonumber(used) >= tonumber(ARGV[6])) "
                        "then return used and string.match(used, '^%d+$') and 'exhausted' or 'invalid' end "
                        "if redis.call('HGET', KEYS[1], 'state') ~= ARGV[1] then return 'retry' end "
                        "if redis.call('HEXISTS', KEYS[1], ARGV[3]) == 1 then return 'retry' end "
                        "redis.call('INCR', KEYS[2]) "
                        "redis.call('HSET', KEYS[1], 'state', ARGV[2], ARGV[3], '1') return 'ok'",
                        2, key, self._approval_key(engagement_id, admission.nonce),
                        raw, updated.model_dump_json(), receipt, control_key, str(epoch),
                        str(admission.max_executions), str(expiry_seconds), str(expiry.microsecond),
                    )
                    if isinstance(stored_value, bytes):
                        stored = stored_value.decode("ascii")
                    elif isinstance(stored_value, str):
                        stored = stored_value
                    else:
                        raise InvalidInput("invalid approval accounting response")
                if stored == "ok":
                    return decision, receipt, epoch
                if stored == "stopped":
                    return Decision(reason="STATE_CHANGED"), None, None
                if stored == "expired":
                    return Decision(reason="PLAN_EXPIRED"), None, None
                if stored == "exhausted":
                    return Decision(reason="PLAN_EXHAUSTED"), None, None
                if stored == "invalid":
                    raise InvalidInput("invalid approval accounting")
        return Decision(reason="ACCOUNTING_BUSY"), None, None

    def reserve(
        self, engagement_id: str, capacity: int, judge: Callable[[Runtime], Decision],
        *, authority: AuthorityChecks | None = None,
        state_check: Callable[[], AuthorityResult] | None = None,
        allow_recheck: Callable[[Runtime, Decision], Decision] | None = None,
    ) -> tuple[Decision, str | None]:
        decision, receipt, _ = self._reserve(
            engagement_id, capacity, judge, authority=authority, state_check=state_check,
            allow_recheck=allow_recheck,
        )
        return decision, receipt

    def reserve_authorized(
        self, engagement_id: str, capacity: int, judge: Callable[[Runtime], Decision],
        *, authority: AuthorityChecks,
        state_check: Callable[[], AuthorityResult],
        allow_recheck: Callable[[Runtime, Decision], Decision] | None = None,
    ) -> tuple[Decision, str | None, int | None]:
        return self._reserve(
            engagement_id, capacity, judge, authority=authority, state_check=state_check,
            allow_recheck=allow_recheck,
        )

    def complete(self, engagement_id: str, reservation_id: str, status_code: int) -> bool:
        """Record a final observed HTTP status once. Duplicate completions return false."""
        if type(status_code) is not int or not 200 <= status_code <= 599:
            return False
        key = self._key(engagement_id)
        try:
            receipt = str(UUID(reservation_id))
            for _ in range(12):
                raw, bucket = self._read(key)
                if bucket.active_workers == 0:
                    return False
                updated = bucket.model_copy(update={
                    "active_workers": bucket.active_workers - 1,
                    "errors_5xx": bucket.errors_5xx + int(status_code >= 500),
                })
                outcome = self._update(
                    "if redis.call('HGET', KEYS[1], ARGV[3]) ~= '1' then return 'missing' end "
                    "if redis.call('HGET', KEYS[1], 'state') ~= ARGV[1] then return 'retry' end "
                    "redis.call('HSET', KEYS[1], 'state', ARGV[2]) "
                    "redis.call('HDEL', KEYS[1], ARGV[3]) return 'ok'",
                    key, raw, updated.model_dump_json(), receipt,
                )
                if outcome != "retry":
                    return outcome == "ok"
        except (RedisError, ValueError):
            return False
        return False

    def complete_many(self, engagement_id: str, completions: list[Completion]) -> list[SettlementAcknowledgement]:
        """Atomically consume distinct receipts and retain durable retry proofs.

        No worker is released before the entire CAS commits. A matching retry is
        acknowledged only by its persisted original status; missing receipts are
        never evidence of completion. Retain the :settled hash with the live
        accounting hash, including in backup/restore and engagement archival.
        """
        batch = SettlementBatch(engagement_id=engagement_id, completions=completions)
        key = self._key(batch.engagement_id)
        receipt_ids = [item.reservation_id for item in batch.completions]
        for _ in range(12):
            # A single snapshot covers bucket integrity, outstanding receipts,
            # and durable completion fingerprints. Neither hash has an expiry.
            snapshot: object = self.redis.eval(
                "local a = redis.call('HMGET', KEYS[1], unpack(ARGV)) "
                "local b = redis.call('HMGET', KEYS[2], unpack(ARGV)) "
                "return {redis.call('HGET', KEYS[1], 'state'), "
                "redis.call('HLEN', KEYS[1])-1, a, b}",
                2, key, key + ":settled", *receipt_ids,
            )
            if not isinstance(snapshot, list) or len(snapshot) != 4:
                raise InvalidInput("invalid settlement snapshot")
            raw, count, outstanding, settled = snapshot
            if not isinstance(raw, (str, bytes)) or not isinstance(outstanding, list) or not isinstance(settled, list):
                raise InvalidInput("invalid settlement snapshot")
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            strict_json(raw.encode("utf-8"))
            bucket = Bucket.model_validate_json(raw)
            if (type(count) is not int or count != bucket.active_workers
                    or bucket.credit > bucket.rate * 1_000_000
                    or (bucket.rate == 0 and (bucket.at_us or bucket.active_workers or bucket.errors_5xx))
                    or len(outstanding) != len(receipt_ids) or len(settled) != len(receipt_ids)):
                raise InvalidInput("invalid settlement accounting")
            consumed = 0
            errors = 0
            acknowledgements: list[SettlementAcknowledgement] = []
            arguments: list[str] = []
            for item, pending, prior in zip(batch.completions, outstanding, settled, strict=True):
                if isinstance(pending, bytes):
                    pending = pending.decode("ascii")
                if isinstance(prior, bytes):
                    prior = prior.decode("ascii")
                if pending not in (None, "1") or (prior is not None and (not isinstance(prior, str) or not re.fullmatch(r"[2-5][0-9]{2}", prior))):
                    raise InvalidInput("invalid settlement receipt")
                if pending is not None and prior is not None:
                    raise InvalidInput("receipt outstanding and settled")
                if prior is not None and prior != str(item.status_code):
                    raise ConflictingCompletion("receipt status conflict")
                if pending is not None:
                    consumed += 1
                    errors += int(item.status_code >= 500)
                acknowledgements.append(SettlementAcknowledgement(
                    reservation_id=item.reservation_id,
                    status="committed" if pending is not None or prior is not None else "missing",
                ))
                arguments.extend([item.reservation_id, str(item.status_code), pending or "", prior or ""])
            if consumed > bucket.active_workers:
                raise InvalidInput("invalid settlement workers")
            updated = bucket.model_copy(update={
                "active_workers": bucket.active_workers - consumed,
                "errors_5xx": bucket.errors_5xx + errors,
            })
            outcome: object = self.redis.eval(
                "if redis.call('HGET', KEYS[1], 'state') ~= ARGV[1] then return 'retry' end "
                "for i=3,#ARGV,4 do "
                "if (redis.call('HGET', KEYS[1], ARGV[i]) or '') ~= ARGV[i+2] "
                "or (redis.call('HGET', KEYS[2], ARGV[i]) or '') ~= ARGV[i+3] then return 'retry' end end "
                "for i=3,#ARGV,4 do if ARGV[i+2] == '1' then "
                "redis.call('HDEL', KEYS[1], ARGV[i]) "
                "redis.call('HSET', KEYS[2], ARGV[i], ARGV[i+1]) end end "
                "redis.call('HSET', KEYS[1], 'state', ARGV[2]) return 'ok'",
                2, key, key + ":settled", raw, updated.model_dump_json(), *arguments,
            )
            if outcome in ("ok", b"ok"):
                return acknowledgements
            if outcome not in ("retry", b"retry"):
                raise InvalidInput("invalid settlement response")
        raise InvalidInput("settlement accounting busy")


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise InvalidInput("duplicate field")
    return fields


def strict_json(raw: bytes) -> object:
    def invalid_number(_: str) -> None:
        raise InvalidInput("invalid JSON number")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields, parse_constant=invalid_number)
    except (ValueError, RecursionError) as exc:
        raise InvalidInput("invalid JSON") from exc


async def validate_wire(request: Request) -> None:
    strict_json(await request.body())


class DecisionCache:
    """Bounded manifest-validation and scope-denial cache, never allow authority.

    Scope denials expire after one second: a policy hot reload can temporarily
    over-deny, but cannot grant traffic. There is no cached allow, UTC window,
    state, runtime snapshot, dependency error or reservation.
    """

    def __init__(self) -> None:
        self.lock = Lock()
        self.manifests: OrderedDict[str, tuple[RoeManifest, dict[str, object]]] = OrderedDict()
        self.denials: OrderedDict[tuple[str, ...], float] = OrderedDict()

    def invalidate(self, digest: str) -> None:
        with self.lock:
            self.manifests.pop(digest, None)
            for key in list(self.denials):
                if key[0] == digest:
                    del self.denials[key]

    def read_manifest(self, directory: Path, digest: str) -> tuple[RoeManifest, dict[str, object]]:
        # A stat/mtime cache cannot detect same-size replacement or revocation.
        # Always read and SHA256 the actual registry bytes, even on a hit.
        try:
            raw = (directory / f"{digest}.json").read_bytes()
            if hashlib.sha256(raw).hexdigest() != digest:
                raise InvalidInput("manifest content hash mismatch")
        except (OSError, InvalidInput):
            self.invalidate(digest)
            raise
        with self.lock:
            cached = self.manifests.get(digest)
            if cached is not None:
                self.manifests.move_to_end(digest)
                return cached
        value = parse_manifest(raw)
        with self.lock:
            self.manifests[digest] = value
            self.manifests.move_to_end(digest)
            while len(self.manifests) > 128:
                self.manifests.popitem(last=False)
        return value

    @staticmethod
    def key(evaluation: Evaluation) -> tuple[str, ...]:
        request = evaluation.request
        return (
            evaluation.manifest_hash, evaluation.approved_plan_id, evaluation.approved_plan_hash,
            request.method, request.host, request.ip, request.path, request.ts,
            request.request_digest,
        )

    def scope_denied(self, evaluation: Evaluation) -> bool:
        key = self.key(evaluation)
        with self.lock:
            expiry = self.denials.get(key)
            if expiry is None:
                return False
            if time.monotonic() >= expiry:
                del self.denials[key]
                return False
            self.denials.move_to_end(key)
            return True

    def remember(self, evaluation: Evaluation, decision: Decision) -> None:
        if decision.allow or decision.reason != "SCOPE_DENIED":
            return
        with self.lock:
            self.denials[self.key(evaluation)] = time.monotonic() + 1.0
            self.denials.move_to_end(self.key(evaluation))
            while len(self.denials) > 2048:
                self.denials.popitem(last=False)


def parse_manifest(raw: bytes) -> tuple[RoeManifest, dict[str, object]]:
    document = strict_json(raw)
    if not isinstance(document, dict):
        raise InvalidInput("invalid manifest")
    # Keep original timestamp strings: Python datetime truncates nanoseconds.
    return RoeManifest.model_validate_json(raw, strict=True), document


def read_manifest(directory: Path, digest: str) -> tuple[RoeManifest, dict[str, object]]:
    raw = (directory / f"{digest}.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise InvalidInput("manifest content hash mismatch")
    return parse_manifest(raw)


def check_rules(opa: httpx.Client, manifest: dict[str, object], request: HttpRequest,
                now: datetime, runtime: Runtime) -> Decision:
    if now.utcoffset() is None:
        return Decision(reason="CLOCK_UNAVAILABLE")
    payload = {"manifest": manifest, "request": request.model_dump(mode="json"),
    # Keep the accepted Rego input schema stable; the exact action is enforced
    # locally against M2 before this broad RoE decision can reserve capacity.
    policy_request = {
        "method": request.method, "host": request.host, "ip": request.ip,
        "path": request.path, "ts": request.ts,
    }
    payload = {"manifest": manifest, "request": policy_request,
               "now": now.astimezone(timezone.utc).isoformat(), "runtime": runtime}
    try:
        answer = opa.post("/v1/data/redops", json={"input": payload})
        answer.raise_for_status()
        body = strict_json(answer.content)
    except (httpx.HTTPError, ValueError):
        return Decision(reason="POLICY_UNAVAILABLE")
    result = body.get("result") if isinstance(body, dict) else None
    if not isinstance(result, dict):
        return Decision(reason="POLICY_UNAVAILABLE")
    for name in ("scope", "window", "breaker", "rate"):
        rule = result.get(name)
        if not isinstance(rule, dict) or type(rule.get("allow")) is not bool:
            return Decision(reason="POLICY_UNAVAILABLE")
        if not rule["allow"]:
            return Decision(reason=f"{name.upper()}_DENIED")
    return Decision(allow=True, reason="ALLOWED")


def check_state(
    orchestrator: httpx.Client, engagement_id: str, manifest_hash: str,
) -> Decision | None:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", engagement_id):
        return Decision(reason="INVALID_ENGAGEMENT_ID")
    try:
        answer = orchestrator.get(f"/engagements/{engagement_id}/authority")
def check_plan(
    orchestrator: httpx.Client, engagement_id: str, request: HttpRequest,
) -> Decision | PlanAuthorization:
    """Bind a live canonical request to M2's unchanged active plan."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", engagement_id):
        return Decision(reason="INVALID_ENGAGEMENT_ID")
    try:
        answer = orchestrator.get(f"/engagements/{engagement_id}/active-plan")
        if answer.status_code == 409:
            return Decision(reason="STATE_DENIED")
        if answer.status_code in (403, 422):
            return Decision(reason="PLAN_INVALID")
        answer.raise_for_status()
        strict_json(answer.content)
        active = ActivePlanResponse.model_validate_json(answer.content, strict=True)
    except (httpx.HTTPError, ValueError, ValidationError):
        return Decision(reason="STATE_UNAVAILABLE")
    plan = active.plan
    if str(request.approved_plan_id) != plan.id or request.approved_plan_hash != active.approved_plan_hash:
        return Decision(reason="PLAN_BINDING_MISMATCH")
    action = plan.approved_action
    if action is None or plan.action_digest is None:
        return Decision(reason="PLAN_INVALID")
    if (
        request.scheme != action.scheme
        or request.authority != action.authority
        or request.method != action.method
        or request.path_and_query != action.path_and_query
        or request.headers != action.headers
        or request.body_sha256 != action.body_sha256
    ):
        return Decision(reason="PLAN_MISMATCH")
    # The nonce, not mutable row metadata or signatures, owns replay accounting.
    # Re-signing or re-entering the same plan cannot reset its consumed uses.
    usage_material = f"{plan.engagement_id}\0{action.nonce}".encode("utf-8")
    return PlanAuthorization(
        usage_key=hashlib.sha256(usage_material).hexdigest(),
        max_executions=action.max_executions,
        expires_at=action.expires_at,
def check_state(
    orchestrator: httpx.Client, engagement_id: str, manifest_hash: str,
) -> Decision | None:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", engagement_id):
        return Decision(reason="INVALID_ENGAGEMENT_ID")
    try:
        answer = orchestrator.get(f"/engagements/{engagement_id}/authority")
    orchestrator: httpx.Client, engagement_id: str, evaluation: Evaluation,
    clock: Callable[[], datetime],
) -> Decision | AdmissionAuthority:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", engagement_id):
        return Decision(reason="INVALID_ENGAGEMENT_ID")
    try:
        answer = orchestrator.get(f"/engagements/{engagement_id}/validation-admission")
        if answer.status_code == 423:
            return Decision(reason="ACTIVE_VALIDATION_PAUSED")
        answer.raise_for_status()
        strict_json(answer.content)
        state = StateAuthority.model_validate_json(answer.content)
    except (httpx.HTTPError, ValueError, ValidationError):
        return Decision(reason="STATE_UNAVAILABLE")
    # Keep the active-validation pause authoritative even when M2 authenticates
    # an exact digest binding. This check runs inside every reservation retry,
    # so a paused request cannot consume capacity or receive a receipt.
    if state == {
        "state": EngagementState.CONTROLLED_VALIDATION,
        "roe_manifest_hash": manifest_hash,
    }:
        return Decision(reason="TRANSITION_UNAVAILABLE")
    return Decision(reason="STATE_DENIED")
    # This API evaluates client-target traffic. Active validation requires
    # human approval in M2. A missing or unrecognized state denies admission.
    if state != {
        "state": EngagementState.CONTROLLED_VALIDATION,
        "roe_manifest_hash": manifest_hash,
    }:
    if state.state != EngagementState.CONTROLLED_VALIDATION:
        return Decision(reason="STATE_DENIED")
    epochs = answer.headers.get_list(KILLSWITCH_EPOCH_HEADER)
    if len(epochs) != 1 or re.fullmatch(r"0|[1-9][0-9]{0,18}", epochs[0]) is None:
        return Decision(reason="STATE_UNAVAILABLE")
    epoch = int(epochs[0])
    if epoch > 2**63 - 1:
        return Decision(reason="STATE_UNAVAILABLE")
    approval = state.approval
    if approval is None:
        return Decision(reason="PLAN_BINDING_REQUIRED")
    if (
        str(approval.plan_id) != evaluation.approved_plan_id
        or approval.plan_hash != evaluation.approved_plan_hash
    ):
        return Decision(reason="PLAN_MISMATCH")
    request = evaluation.request
    envelope = request.request_envelope()
    canonical = json.dumps(
        envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    expected_host = urlsplit(f"{request.scheme}://{request.authority}").hostname
    if (
        envelope != approval.action.request_envelope()
        or hashlib.sha256(canonical).hexdigest() != request.request_digest
        or approval.action.request_digest() != request.request_digest
        or expected_host != request.host
        or request.path != request.path_and_query.split("?", 1)[0]
    ):
        return Decision(reason="PLAN_MISMATCH")
    now = clock()
    if now.utcoffset() is None:
        return Decision(reason="CLOCK_UNAVAILABLE")
    if now.astimezone(timezone.utc) >= approval.action.expires_at.astimezone(timezone.utc):
        return Decision(reason="PLAN_EXPIRED")
    return AdmissionAuthority(
        epoch=epoch, nonce=str(approval.action.nonce),
        max_executions=approval.action.max_executions,
        expires_at=approval.action.expires_at,
    )


def create_app(
    *, manifest_dir: Path | None = None, orchestrator_url: str | None = None,
    opa_url: str | None = None, redis_url: str | None = None,
    clock: Callable[[], datetime] | None = None,
    transport: httpx.BaseTransport | None = None,
    time_us: Callable[[], int] | None = None,
    authority_token: str | None = None,
) -> FastAPI:
    utc_now = clock or (lambda: datetime.now(timezone.utc))

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        directory = manifest_dir or Path(os.environ["POLICY_MANIFEST_DIR"])
        token = authority_token if authority_token is not None else os.environ.get("M4_AUDIT_TOKEN")
        authority_headers = {"Authorization": "Bearer " + token} if token else {}
        with (
            httpx.Client(base_url=orchestrator_url or os.environ["ORCHESTRATOR_URL"],
                         transport=transport, trust_env=False, timeout=2,
                         headers=authority_headers) as orchestrator,
            httpx.Client(base_url=opa_url or os.environ["OPA_URL"], trust_env=False, timeout=2) as opa,
            Redis.from_url(redis_url or os.environ["REDIS_URL"], decode_responses=True,
                           socket_connect_timeout=2, socket_timeout=2) as redis,
            # Close/drain the executor before closing its HTTP dependencies.
            ThreadPoolExecutor(max_workers=8, thread_name_prefix="policy-authority") as executor,
        ):
            app.state.directory = directory
            app.state.orchestrator = orchestrator
            app.state.opa = opa
            app.state.accounting = AccountStore(redis, time_us=time_us)
            app.state.decision_cache = DecisionCache()
            app.state.authority = AuthorityChecks(executor, workers=8)
            yield

    app = FastAPI(lifespan=lifespan)
    app.add_middleware(RequestBodyLimitMiddleware)

    @app.exception_handler(StarletteHTTPException)
    async def bad_body(request: Request, exc: StarletteHTTPException) -> Response:
        if exc.status_code == 400 and request.url.path == "/evaluate":
            return JSONResponse(content=Decision(reason="INVALID_REQUEST").model_dump())
        return await http_exception_handler(request, exc)

    @app.exception_handler(RequestValidationError)
    @app.exception_handler(InvalidInput)
    async def invalid(request: Request, exc: Exception) -> JSONResponse:
        if request.url.path == "/settlements":
            return JSONResponse(status_code=422, content={"detail": "INVALID_SETTLEMENT"})
        return JSONResponse(content=Decision(reason="INVALID_REQUEST").model_dump())

    def authenticate_m4(request: Request) -> None:
        token = os.environ.get("M4_AUDIT_TOKEN")
        if not token:
            raise HTTPException(status_code=503, detail="M4_AUTH_UNAVAILABLE")
        supplied = request.headers.getlist("authorization")
        if len(supplied) != 1 or not secrets.compare_digest(
            supplied[0].encode("utf-8"), ("Bearer " + token).encode("utf-8"),
        ):
            raise HTTPException(status_code=401, detail="UNAUTHORIZED")

    @app.post("/settlements", dependencies=[Depends(authenticate_m4), Depends(validate_wire)])
    def settle(batch: SettlementBatch, request: Request) -> SettlementResponse:
        store: AccountStore = request.app.state.accounting
        try:
            results = store.complete_many(batch.engagement_id, batch.completions)
        except ConflictingCompletion as exc:
            raise HTTPException(status_code=409, detail="COMPLETION_CONFLICT") from exc
        except (RedisError, ValueError) as exc:
            raise HTTPException(status_code=503, detail="ACCOUNTING_UNAVAILABLE") from exc
        return SettlementResponse(engagement_id=batch.engagement_id, completions=results)

    @app.post(
        "/evaluate",
        dependencies=[Depends(validate_wire)],
        responses={200: {"headers": {
            "X-Policy-Reservation": {
                "description": "Accounting receipt returned for an allowed evaluation.",
                "schema": {"type": "string", "format": "uuid"},
            },
            "X-Policy-Plan-ID": {
                "description": "The exact active plan checked for this reservation.",
                "schema": {"type": "string", "format": "uuid"},
            },
            "X-Policy-Plan-Hash": {
                "description": "The signed plan-row digest checked for this reservation.",
                "schema": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
        }}},
        dependencies=[Depends(authenticate_m4), Depends(validate_wire)],
        responses={200: {"headers": {"X-Policy-Reservation": {
            "description": "Accounting receipt returned for an allowed evaluation.",
            "schema": {"type": "string", "format": "uuid"},
        }}}},
    )
    def evaluate(evaluation: Evaluation, request: Request, response: Response) -> Decision:
        """Evaluate one request and reserve capacity on allow.

        X-Policy-Reservation identifies the admission for trusted completion accounting.
        """
        services = request.app.state
        try:
            cache: DecisionCache = services.decision_cache
            manifest, document = cache.read_manifest(services.directory, evaluation.manifest_hash)
        except FileNotFoundError:
            return Decision(reason="UNKNOWN_MANIFEST")
        except (OSError, InvalidInput, ValidationError):
            return Decision(reason="INVALID_MANIFEST")
        if manifest.execution_mode == ExecutionMode.AUTONOMOUS_PASSIVE:
            return Decision(reason="PASSIVE_ONLY")

        opa_sample: datetime | None = None

        def judge(runtime: Runtime) -> Decision:
            nonlocal opa_sample
            now = utc_now()
            opa_sample = now
            if now.utcoffset() is None:
                return Decision(reason="CLOCK_UNAVAILABLE")
            if cache.scope_denied(evaluation):
                return Decision(reason="SCOPE_DENIED")
            decision = check_rules(services.opa, document, evaluation.request, now, runtime)
            cache.remember(evaluation, decision)
            return decision

        def recheck_window(runtime: Runtime, allowed: Decision) -> Decision:
            # M2 may finish after the initial OPA result. Reuse that result only
            # where its window truth is unchanged: forward UTC time, same date,
            # still before the contract end minus one microsecond. This only
            # triggers a fresh OPA call, tolerating either parse rounding mode.
            # OPA keeps all actual boundary authority, including original
            # nanoseconds.
            fresh = utc_now()
            if opa_sample is None or fresh.utcoffset() is None or opa_sample.utcoffset() is None:
                return check_rules(services.opa, document, evaluation.request, fresh, runtime)
            current = fresh.astimezone(timezone.utc)
            previous = opa_sample.astimezone(timezone.utc)
            if (current < previous or current.date() != previous.date()
                    or current >= manifest.valid_window.not_after - timedelta(microseconds=1)):
                return check_rules(services.opa, document, evaluation.request, fresh, runtime)
            return allowed

        store: AccountStore = services.accounting
        try:
            decision, reservation, epoch = store.reserve_authorized(
                manifest.engagement_id, manifest.traffic_constraints.max_requests_per_second, judge,
                authority=services.authority,
                state_check=lambda: check_state(
                    services.orchestrator, manifest.engagement_id, evaluation.manifest_hash,
                state_check=lambda: check_plan(
                    services.orchestrator, manifest.engagement_id, evaluation.request,
                state_check=lambda: check_state(
                    services.orchestrator, manifest.engagement_id, evaluation.manifest_hash,
                    services.orchestrator, manifest.engagement_id, evaluation, utc_now,
                ),
                allow_recheck=recheck_window,
                plan_clock=utc_now,
            )
        except (RedisError, ValueError):
            return Decision(reason="ACCOUNTING_UNAVAILABLE")
        if reservation is not None:
            assert epoch is not None
            response.headers["X-Policy-Reservation"] = reservation
            response.headers[POLICY_EPOCH_HEADER] = str(epoch)
            response.headers["X-Policy-Plan-ID"] = evaluation.approved_plan_id
            response.headers["X-Policy-Plan-Hash"] = evaluation.approved_plan_hash
        return decision

    return app


app = create_app()
