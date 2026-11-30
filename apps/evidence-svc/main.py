"""Internal artifact storage and durable evidence receipts for guarded promotion."""

import asyncio
import os
import sqlite3
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from typing import Annotated, cast
from uuid import UUID

import psycopg
from contracts.roe import Sha256Hex
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ledger_link import AmbiguousFinding, LinkIndex, MissingEvidence
from store import ArtifactCapacityExceeded, ArtifactStore, ArtifactTooLarge

DEFAULT_MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_STORE_BYTES = 8 * 1024 * 1024 * 1024
DEFAULT_MIN_FREE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_CONCURRENT_UPLOADS = 8
DEFAULT_UPLOADS_PER_MINUTE = 600
DEFAULT_UPLOAD_TIMEOUT_SECONDS = 10


class UploadAdmissionRejected(RuntimeError):
    """The bounded upload admission policy rejected this request."""


class UploadGate:
    def __init__(self, max_concurrent: int, uploads_per_minute: int, timeout_seconds: int) -> None:
        if max_concurrent <= 0 or uploads_per_minute <= 0 or timeout_seconds <= 0:
            raise ValueError("invalid upload admission limits")
        self.max_concurrent = max_concurrent
        self.uploads_per_minute = uploads_per_minute
        self.timeout_seconds = timeout_seconds
        self._active = 0
        self._accepted: deque[float] = deque()
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def admit(self) -> AsyncIterator[None]:
        async with self._lock:
            now = monotonic()
            while self._accepted and self._accepted[0] <= now - 60:
                self._accepted.popleft()
            if self._active >= self.max_concurrent or len(self._accepted) >= self.uploads_per_minute:
                raise UploadAdmissionRejected("upload admission limit reached")
            self._active += 1
            self._accepted.append(now)
        try:
            yield
        finally:
            async with self._lock:
                self._active -= 1


def valid_finding_id(value: str) -> str:
    if "\x00" in value:
        raise ValueError("finding_id must contain valid PostgreSQL text")
    value.encode("utf-8")
    return value


FindingId = Annotated[str, Field(strict=True), AfterValidator(valid_finding_id)]


class Artifact(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    sha256: Sha256Hex
    url: str


class Link(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    finding_id: FindingId
    sha256: Sha256Hex
    record_hash: Sha256Hex
    engagement_id: UUID | None = None


class EvidenceCheck(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    ok: bool


@dataclass(frozen=True)
class Services:
    store: ArtifactStore
    links: LinkIndex
    uploads: UploadGate


async def services(request: Request) -> Services:
    return cast(Services, request.app.state.services)


Resources = Annotated[Services, Depends(services)]


def artifact(digest: str, engagement_id: UUID | None = None) -> Artifact:
    prefix = f"/engagements/{engagement_id}" if engagement_id is not None else ""
    return Artifact(sha256=digest, url=f"{prefix}/artifacts/{digest}")


def create_app(
    *, root: Path | None = None, database_url: str | None = None,
    max_artifact_bytes: int | None = None, max_store_bytes: int | None = None,
    min_free_bytes: int | None = None, max_concurrent_uploads: int | None = None,
    uploads_per_minute: int | None = None, upload_timeout_seconds: int | None = None,
) -> FastAPI:
    def limit(name: str, supplied: int | None, default: int) -> int:
        return supplied if supplied is not None else int(os.getenv(name, str(default)))

    artifact_limit = limit(
        "EVIDENCE_MAX_ARTIFACT_BYTES", max_artifact_bytes, DEFAULT_MAX_ARTIFACT_BYTES,
    )
    store_limit = limit("EVIDENCE_MAX_STORE_BYTES", max_store_bytes, DEFAULT_MAX_STORE_BYTES)
    free_reserve = limit("EVIDENCE_MIN_FREE_BYTES", min_free_bytes, DEFAULT_MIN_FREE_BYTES)
    concurrent_limit = limit(
        "EVIDENCE_MAX_CONCURRENT_UPLOADS", max_concurrent_uploads, DEFAULT_MAX_CONCURRENT_UPLOADS,
    )
    rate_limit = limit("EVIDENCE_UPLOADS_PER_MINUTE", uploads_per_minute, DEFAULT_UPLOADS_PER_MINUTE)
    timeout_limit = limit(
        "EVIDENCE_UPLOAD_TIMEOUT_SECONDS", upload_timeout_seconds, DEFAULT_UPLOAD_TIMEOUT_SECONDS,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        directory = root if root is not None else Path(os.environ["EVIDENCE_ROOT"])
        store = ArtifactStore(directory)
        links = LinkIndex(database_url or os.environ["DATABASE_URL"], store)
        app.state.services = Services(store, links)
        store = ArtifactStore(
            directory, max_artifact_bytes=artifact_limit, max_store_bytes=store_limit,
            min_free_bytes=free_reserve,
        )
        links = LinkIndex(directory, database_url or os.environ["DATABASE_URL"], store)
        uploads = UploadGate(concurrent_limit, rate_limit, timeout_limit)
        app.state.services = Services(store, links, uploads)
        yield

    app = FastAPI(title="RedOps evidence service", lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": "Invalid evidence request"})

    @app.exception_handler(MissingEvidence)
    async def missing(request: Request, exc: MissingEvidence) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(AmbiguousFinding)
    async def ambiguous(request: Request, exc: AmbiguousFinding) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(OSError)
    @app.exception_handler(psycopg.Error)
    async def unavailable(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": "Evidence storage unavailable"})

    @app.put(
        "/artifacts", status_code=201, responses={200: {"model": Artifact, "description": "Already stored"}},
        openapi_extra={"requestBody": {"content": {"application/octet-stream": {
            "schema": {"type": "string", "format": "binary"},
        }}}},
    )
    async def upload(request: Request, response: Response, resources: Resources) -> Artifact:
        """Store the exact request bytes. Return the same URL on a duplicate PUT."""
        lengths = request.headers.getlist("content-length")
        if len(lengths) > 1:
            raise HTTPException(400, "Invalid Content-Length")
        if lengths:
            try:
                declared = int(lengths[0], 10)
            except ValueError:
                raise HTTPException(400, "Invalid Content-Length") from None
            if declared < 0:
                raise HTTPException(400, "Invalid Content-Length")
            if declared > resources.store.max_artifact_bytes:
                raise HTTPException(413, "Artifact exceeds receiver byte limit")
        try:
            async with resources.uploads.admit():
                async with asyncio.timeout(resources.uploads.timeout_seconds):
                    digest, created = await resources.store.put(request.stream())
        except ArtifactTooLarge:
            raise HTTPException(413, "Artifact exceeds receiver byte limit") from None
        except ArtifactCapacityExceeded:
            raise HTTPException(507, "Artifact storage capacity reached") from None
        except UploadAdmissionRejected:
            raise HTTPException(429, "Upload admission limit reached", headers={"Retry-After": "1"}) from None
        except TimeoutError:
            raise HTTPException(408, "Artifact upload deadline exceeded") from None
        response.status_code = 201 if created else 200
        return artifact(digest)

    @app.get("/engagements/{engagement_id}/artifacts/{sha256}", response_class=FileResponse)
    def download(engagement_id: UUID, sha256: Sha256Hex, resources: Resources) -> FileResponse:
        if not resources.links.has_live_artifact_link(engagement_id, sha256) or not resources.store.exists(sha256):
            raise HTTPException(404, "Artifact not found")
        if not resources.store.verified(sha256):
            raise HTTPException(503, "Stored artifact failed integrity verification")
        return FileResponse(
            resources.store.path_for(sha256), media_type="application/octet-stream",
            filename=sha256, headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.post("/link")
    def link(body: Link, resources: Resources) -> Artifact:
        """Project an authorized FINDING_EVIDENCE_LINKED ledger association into M7."""
        owner = resources.links.link(body.finding_id, body.sha256, body.record_hash, body.engagement_id)
        return artifact(body.sha256, owner)

    @app.get("/findings/{id:path}/evidence")
    def finding_evidence(id: FindingId, resources: Resources, engagement_id: UUID) -> list[Artifact]:
        owner, digests = resources.links.artifacts_with_owner(id, engagement_id)
        return [] if owner is None else [artifact(digest, owner) for digest in digests]

    @app.post("/findings/{id:path}/verify-evidence")
    def verify_evidence(id: FindingId, resources: Resources, engagement_id: UUID | None = None) -> EvidenceCheck:
        """Check the live artifact behind the durable promotion receipt."""
    def verify_evidence(id: FindingId, resources: Resources, engagement_id: UUID) -> EvidenceCheck:
        """Check the evidence prerequisite without changing the finding's status."""
        return EvidenceCheck(ok=resources.links.has_linked_evidence(id, engagement_id))

    return app


app = create_app()
