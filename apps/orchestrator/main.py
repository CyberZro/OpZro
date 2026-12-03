"""Governed engagement progression, audit journal, and emergency stop API."""

import asyncio
import json
import os
import secrets
import sqlite3
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager, nullcontext
from decimal import Decimal, InvalidOperation
from typing import Annotated, Literal
from uuid import UUID

from contracts.events import ActorType, AuditEvent, EngagementState, Sha256Hex, TransitionEvent
from contracts.ledger import LedgerRecord
from contracts.plans import ActivePlan
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg import Error as PostgresError
from psycopg_pool import ConnectionPool, PoolTimeout, TooManyRequests
from pydantic import BaseModel, Field
from redis import Redis
from redis.exceptions import RedisError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from audit_delivery import AuditDelivery, AuditOutbox, QueuedAudit, audit_receipt, lock_engagement
from deps import Services, services
from engagements import router as engagements_router
from finding_promotions import router as finding_promotions_router
from ledger import (
    AuditReplayConflict, EngagementNotFound, get_authority, get_control_authority,
    get_killswitch_control, halt_engagement, read_ledger, record_audit_event,
    record_review_transition,
)
from signatures import load_operator_public_keys
from state_machine import Reason, TransitionDenied, require_engagement_id, require_review_transition
from transition_auth import (
    TransitionCaller, identify_transition_caller, load_transition_callers,
    validate_transition_callers,
)

Resources = Annotated[Services, Depends(services)]


class StateResponse(BaseModel):
    state: EngagementState
    approval: ActivePlan | None = Field(default=None, exclude_if=lambda value: value is None)


class AuthorityResponse(BaseModel):
    state: EngagementState
    roe_manifest_hash: Sha256Hex | None


class TransitionError(BaseModel):
    reason: Reason


class ReviewResponse(BaseModel):
    status: Literal["applied"] = "applied"
    next_state: EngagementState
    ledger_hash: str


class StopResponse(BaseModel):
    status: Literal["halted"] = "halted"
    next_state: Literal[EngagementState.HALTED_KILLSWITCH] = EngagementState.HALTED_KILLSWITCH
    ledger_hash: str | None
    notification_published: bool


KILLSWITCH_CHANNEL = "redops:killswitch"
KILLSWITCH_EPOCH_HEADER = "X-Killswitch-Epoch"
KILLSWITCH_CONTROL_SCRIPT = """
local current = redis.call('GET', KEYS[1])
local incoming_epoch = ARGV[1]
if current then
    local separator = string.find(current, ':', 1, true)
    if not separator then return redis.error_reply('invalid killswitch control') end
    local current_epoch = string.sub(current, 1, separator - 1)
    if #current_epoch > #incoming_epoch
       or (#current_epoch == #incoming_epoch and current_epoch > incoming_epoch) then
        return 0
    end
    if current_epoch == incoming_epoch and current ~= ARGV[2] then
        return redis.error_reply('conflicting killswitch control')
    end
end
redis.call('SET', KEYS[1], ARGV[2])
if ARGV[3] == '1' then redis.call('PUBLISH', ARGV[4], ARGV[5]) end
return 1
"""


def publish_killswitch_control(
    publisher: Redis, engagement_id: UUID, state: EngagementState, epoch: int,
) -> bool:
    """Monotonically mirror one durable ledger control point into Redis."""
    halted = state == EngagementState.HALTED_KILLSWITCH
    token = f"{epoch}:{int(halted)}"
    payload = json.dumps({
        "engagement_id": str(engagement_id), "state": state, "epoch": epoch,
    })
    result: object = publisher.eval(
        KILLSWITCH_CONTROL_SCRIPT, 1, f"redops:killswitch:v1:{engagement_id}",
        str(epoch), token, str(int(halted)), KILLSWITCH_CHANNEL, payload,
    )
    return isinstance(result, int) and result == 1


# The largest RoE manifest document the scoped proxy loads (transport.rs MAX_MANIFEST).
# Every other request body this API accepts is a few kilobytes.
MAX_REQUEST_BODY_BYTES = 1024 * 1024
REQUEST_BODY_TIMEOUT_SECONDS = 10


class RequestBodyRejected(HTTPException):
    """Abort body intake. FastAPI re-raises HTTPException from body parsing unchanged."""


class RequestBodyLimitMiddleware:
    """Bound HTTP request bodies before Starlette can accumulate or decode them.

    Routes parse JSON bodies before any handler-level authentication runs, so the
    bound applies to every request ahead of routing.
    """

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
                raise RequestBodyRejected(408, "REQUEST_BODY_TIMEOUT")
            try:
                async with asyncio.timeout(remaining):
                    message = await receive()
            except TimeoutError:
                raise RequestBodyRejected(408, "REQUEST_BODY_TIMEOUT") from None
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if len(chunk) > self.max_bytes - received:
                    raise RequestBodyRejected(413, "REQUEST_BODY_TOO_LARGE")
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
        except RequestBodyRejected as exc:
            if response_started:
                raise
            await JSONResponse(
                status_code=exc.status_code, content={"detail": exc.detail},
            )(scope, receive, send)


async def validate_audit_wire(request: Request) -> None:
    """Keep loss of numeric precision or duplicate fields out of the immutable journal."""
    def distinct_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(pairs) != len(result):
            raise ValueError("duplicate JSON field")
        return result

    def check_number(token: str) -> None:
        original = Decimal(token)
        if not original.is_finite() or original != Decimal(str(float(token))):
            raise ValueError("numeric value exceeds the JSON model's precision")

    try:
        json.loads(await request.body(), object_pairs_hook=distinct_pairs,
                   parse_float=check_number, parse_constant=check_number)
    except (ValueError, InvalidOperation, RecursionError) as exc:
        raise HTTPException(422, "Invalid audit JSON") from exc


def create_app(
    *, database_url: str | None = None, redis_url: str | None = None,
    trusted_public_keys: Mapping[str, Ed25519PublicKey] | None = None,
    m4_audit_token: str | None = None, audit_outbox_path: str | None = None,
    transition_callers: tuple[TransitionCaller, ...] | None = None,
    m4_killswitch_token: str | None = None, operator_killswitch_token: str | None = None,
    operator_roe_draft_token: str | None = None,
) -> FastAPI:
    keys = dict(trusted_public_keys) if trusted_public_keys is not None else load_operator_public_keys()
    audit_token = m4_audit_token if m4_audit_token is not None else os.getenv("M4_AUDIT_TOKEN")
    stop_tokens = tuple(
        token.encode()
        for token in (
            m4_killswitch_token if m4_killswitch_token is not None else os.getenv("M4_KILLSWITCH_TOKEN"),
            (operator_killswitch_token if operator_killswitch_token is not None
             else os.getenv("OPERATOR_KILLSWITCH_TOKEN")),
        )
        if token
    )
    draft_token = (operator_roe_draft_token if operator_roe_draft_token is not None
                   else os.getenv("OPERATOR_ROE_DRAFT_TOKEN"))
    outbox_path = audit_outbox_path or os.getenv("ORCHESTRATOR_AUDIT_OUTBOX")
    callers = validate_transition_callers(
        transition_callers if transition_callers is not None else load_transition_callers()
    )
    bearer_scheme = HTTPBearer(auto_error=False)

    async def authenticate_m4(
        request: Request,
        bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    ) -> None:
        if (
            not audit_token or bearer is None or len(request.headers.getlist("authorization")) != 1
            or not secrets.compare_digest(bearer.credentials.encode(), audit_token.encode())
        ):
            raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})

    def authenticate_killswitch(
        request: Request,
        bearer: HTTPAuthorizationCredentials | None,
    ) -> None:
        matches = () if bearer is None else tuple(
            secrets.compare_digest(bearer.credentials.encode(), token) for token in stop_tokens
        )
        if len(request.headers.getlist("authorization")) != 1 or not any(matches):
            raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        with (
            ConnectionPool(
                database_url or os.environ["DATABASE_URL"],
                open=False, min_size=1, max_size=16, kwargs={"autocommit": True},
            ) as pool,
            Redis.from_url(redis_url or os.environ["REDIS_URL"],
                           socket_connect_timeout=0.25, socket_timeout=0.25) as publisher,
            (ConnectionPool(
                database_url or os.environ["DATABASE_URL"],
                open=False, min_size=1, max_size=4, max_waiting=8, timeout=0.25,
                kwargs={"autocommit": True},
            ) if outbox_path else nullcontext(None)) as audit_pool,
        ):
            app.state.services = Services(pool, publisher, keys)
            # Audit acceptance can wait on the engagement row lock and durable
            # SQLite commit. Keep those waits out of the state/transition/stop
            # pool, including the worker and receipt polling. Default mode opens
            # only the original pool.
            audit_database = audit_pool if audit_pool is not None else pool
            app.state.audit_database = audit_database
            outbox = AuditOutbox(outbox_path) if outbox_path else None
            delivery = AuditDelivery(outbox, audit_database) if outbox is not None else None
            app.state.audit_outbox = outbox
            app.state.audit_delivery = delivery
            if delivery is not None:
                delivery.start()
            try:
                yield
            finally:
                try:
                    if delivery is not None:
                        delivery.stop()
                finally:
                    if outbox is not None:
                        outbox.close()

    app = FastAPI(lifespan=lifespan)
    # Read by engagements.authenticate_draft_writer; None rejects every draft replacement.
    app.state.roe_draft_token = draft_token.encode() if draft_token else None
    app.add_middleware(RequestBodyLimitMiddleware)
    app.include_router(engagements_router)
    app.include_router(finding_promotions_router)

    @app.exception_handler(EngagementNotFound)
    async def missing_engagement(request: Request, exc: EngagementNotFound) -> JSONResponse:
        return JSONResponse(status_code=404, content={"reason": Reason.ENGAGEMENT_NOT_FOUND})

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        route_name = getattr(request.scope.get("route"), "name", None)
        if route_name in ("create_engagement", "update_roe"):
            return JSONResponse(status_code=422, content={"reason": Reason.INVALID_MANIFEST})
        if route_name in ("transition", "append_audit", "promote_finding"):
            return JSONResponse(status_code=422, content={"reason": Reason.INVALID_EVENT})
        return await request_validation_exception_handler(request, exc)

    @app.exception_handler(TransitionDenied)
    async def denied_transition(request: Request, exc: TransitionDenied) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"reason": exc.reason})

    @app.get("/engagements/{id}/state")
    def state(id: UUID, resources: Resources, response: Response) -> StateResponse:
        with resources.database.connection() as conn:
            current, epoch, approval = get_control_authority(conn, id)
        response.headers[KILLSWITCH_EPOCH_HEADER] = str(epoch)
        # The immutable transition row is replayable authority. A read repairs
        # a missed publication, while Redis failure leaves the DB response valid
        # so M3/M4 can still deny from the authoritative state and epoch.
        try:
            publish_killswitch_control(resources.notifications, id, current, epoch)
        except RedisError:
            pass
        return StateResponse(state=current, approval=approval)

    @app.get("/engagements/{id}/validation-admission", status_code=423)
    def validation_admission(id: UUID) -> JSONResponse:
        """No stored approval binds both the exact request and the locked RoE."""
        return JSONResponse(
            status_code=423, content={"reason": "ACTIVE_VALIDATION_PAUSED"},
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/engagements/{id}/authority", dependencies=[Depends(authenticate_m4)])
    def authority(id: UUID, resources: Resources) -> AuthorityResponse:
        with resources.database.connection() as conn:
            state, manifest_hash = get_authority(conn, id)
        return AuthorityResponse(state=state, roe_manifest_hash=manifest_hash)

    @app.get("/engagements/{id}/ledger", response_model_by_alias=False)
    def ledger(id: UUID, resources: Resources,
               since: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0) -> list[LedgerRecord]:
        with resources.database.connection() as conn:
            return read_ledger(conn, id, since)

    @app.post(
        "/engagements/{id}/audit-events", status_code=201, response_model_by_alias=False,
        dependencies=[Depends(authenticate_m4), Depends(validate_audit_wire)],
        responses={
            200: {"model": LedgerRecord, "description": "Idempotent replay"},
            202: {"model": QueuedAudit, "description": "Durably queued with Prefer: respond-async"},
            401: {"description": "Invalid service credential"},
            403: {"description": "Actor does not match the authenticated service"},
            404: {"description": "Unknown engagement"},
            409: {"description": "Conflicting use of an Idempotency-Key"},
        },
    )
    def append_audit(
        id: UUID, event: AuditEvent, resources: Resources, response: Response, request: Request,
        prefer: Annotated[str | None, Header()] = None,
        idempotency_keys: Annotated[list[UUID] | None, Header(alias="Idempotency-Key")] = None,
    ) -> LedgerRecord | QueuedAudit:
        if event.actor_kind != ActorType.SYSTEM or event.actor_id != "scoped-proxy":
            raise HTTPException(403, "Actor identity does not match the authenticated service")
        if idempotency_keys is not None and len(idempotency_keys) != 1:
            raise HTTPException(422, "Expected a single Idempotency-Key")
        asynchronous = prefer is not None and any(
            part.strip().lower() == "respond-async" for part in prefer.split(",")
        )
        key = idempotency_keys[0] if idempotency_keys else None
        if asynchronous and key is None:
            raise HTTPException(422, "Asynchronous audit delivery requires an Idempotency-Key")
        outbox: AuditOutbox | None = request.app.state.audit_outbox
        if asynchronous and outbox is None:
            raise HTTPException(503, "Asynchronous audit delivery is not configured")
        audit_database: ConnectionPool = request.app.state.audit_database
        try:
            with audit_database.connection() as conn:
                try:
                    if outbox is None:
                        receipt, created = record_audit_event(conn, id, event, key)
                    else:
                        with conn.transaction():
                            # Serialize reservation versus synchronous append across processes.
                            # Transition append and signature/guard logic remain in ledger.py.
                            lock_engagement(conn, id)
                            if key is not None:
                                outbox.check(id, key, event)
                            if asynchronous:
                                assert key is not None
                                prior = audit_receipt(conn, id, key, event)
                                if prior is not None:
                                    response.status_code = 200
                                    return prior
                                outbox.enqueue(id, key, event)
                                response.status_code = 202
                                return QueuedAudit(engagement_id=id, event_id=key)
                            receipt, created = record_audit_event(conn, id, event, key)
                except AuditReplayConflict as exc:
                    raise HTTPException(409, "Idempotency-Key was used for a different event") from exc
                except (sqlite3.Error, OSError) as exc:
                    raise HTTPException(503, "Durable audit delivery unavailable") from exc
        except (PoolTimeout, TooManyRequests) as exc:
            if outbox is None:
                raise  # Preserve the original synchronous pool and timeout behavior.
            raise HTTPException(503, "Audit delivery capacity unavailable") from exc
        response.status_code = 201 if created else 200
        return receipt

    @app.get(
        "/engagements/{id}/audit-events/{event_id}", response_model_by_alias=False,
        dependencies=[Depends(authenticate_m4)],
        responses={202: {"model": QueuedAudit}, 404: {"description": "Unknown audit event"}},
    )
    def poll_audit(id: UUID, event_id: UUID, resources: Resources,
                   request: Request, response: Response) -> LedgerRecord | QueuedAudit:
        outbox: AuditOutbox | None = request.app.state.audit_outbox
        local = outbox.lookup(id, event_id) if outbox is not None else None
        if isinstance(local, LedgerRecord):
            return local
        audit_database: ConnectionPool = request.app.state.audit_database
        try:
            with audit_database.connection(timeout=0.25) as conn:
                with conn.transaction():
                    conn.execute("SET LOCAL statement_timeout = '1000ms'")
                    prior = audit_receipt(conn, id, event_id)
        except (PostgresError, PoolTimeout) as exc:
            if local is None:
                raise HTTPException(503, "Audit receipt lookup unavailable") from exc
            prior = None
        if prior is not None:
            return prior
        if local is not None:
            response.status_code = 202
            return local
        raise HTTPException(404, "Unknown audit event")

    def stop_engagement(id: UUID, resources: Services) -> StopResponse:
        with resources.database.connection() as conn:
            digest = halt_engagement(conn, id)
            current, epoch = get_killswitch_control(conn, id)
        # The committed ledger row remains a replayable outbox if this immediate
        # monotonic Redis mirror or Pub/Sub delivery fails.
        try:
            published = publish_killswitch_control(resources.notifications, id, current, epoch)
        except RedisError:
            return StopResponse(ledger_hash=digest, notification_published=False)
        return StopResponse(ledger_hash=digest, notification_published=published)

    @app.post(
        "/engagements/{id}/killswitch",
        responses={401: {"description": "Invalid emergency-stop credential"}},
    )
    def killswitch(
        id: UUID, resources: Resources, request: Request,
        bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    ) -> StopResponse:
        authenticate_killswitch(request, bearer)
        return stop_engagement(id, resources)

    @app.post(
        "/engagements/{id}/transition",
        responses={
            401: {"description": "A non-human caller credential is missing or invalid."},
            403: {
                "model": TransitionError,
                "description": (
                    "The authenticated caller scope, a required transition signature, "
                    "or a stored plan approval signature is missing or invalid, or "
                    "active validation is paused."
                ),
            },
            404: {"model": TransitionError, "description": "Unknown engagement, RoE manifest, or approved plan."},
            409: {"model": TransitionError, "description": "Illegal edge, stale state, stale plan or RoE manifest hash, or reused event ID."},
            422: {"model": TransitionError, "description": "Invalid event or stored manifest, mismatched engagement ID, missing plan or RoE binding, or missing exact action."},
        },
    )
    def transition(
        id: UUID, event: TransitionEvent, resources: Resources, request: Request,
        bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    ) -> ReviewResponse | StopResponse:
        """Apply an allowed transition and append its audit record atomically.

        Every human-attributed event requires its trusted operator signature.
        AI_AGENT and SYSTEM events require a bearer identity scoped to the exact
        actor, engagement, and edge. Entry to ROE_LOCKED, CONTROLLED_VALIDATION,
        and COMPLETED_ARCHIVED remains human-only, including reset after a halt.
        Entry to CONTROLLED_VALIDATION remains fail-closed with
        TRANSITION_UNAVAILABLE while active validation is paused (ADR-0021).
        Entry to ROE_LOCKED also binds the exact stored RoE manifest digest.
        Entry to CONTROLLED_VALIDATION also binds the approval to the stored
        plan in this engagement via approved_plan_id and approved_plan_hash.
        Applied transition event IDs cannot be reused within an engagement.
        Emergency stops use the idempotent killswitch handler regardless of the
        submitted source state.
        """
        if event.actor_type != ActorType.HUMAN_OPERATOR:
            if bearer is None or len(request.headers.getlist("authorization")) != 1:
                raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})
            caller = identify_transition_caller(bearer.credentials, callers)
            if caller is None:
                raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})
            bound_event = caller.bind(id, event)
            if bound_event is None:
                raise TransitionDenied(Reason.CALLER_NOT_AUTHORIZED, 403)
            event = bound_event
        if event.to_state == EngagementState.HALTED_KILLSWITCH:
            if event.actor_type == ActorType.HUMAN_OPERATOR:
                require_review_transition(event, keys)
                authenticate_killswitch(request, bearer)
            require_engagement_id(id, event)
            return stop_engagement(id, resources)
        with resources.database.connection() as conn:
            digest = record_review_transition(conn, id, event, keys)
            if event.from_state == EngagementState.HALTED_KILLSWITCH:
                current, epoch = get_killswitch_control(conn, id)
            else:
                current = None
                epoch = 0
        # A signed reset advances the same durable control epoch. Until this
        # mirror succeeds, stale Redis stop state continues to fail closed.
        if current is not None:
            try:
                publish_killswitch_control(resources.notifications, id, current, epoch)
            except RedisError:
                pass
        return ReviewResponse(next_state=event.to_state, ledger_hash=digest)

    return app


app = create_app()
