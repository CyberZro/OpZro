"""Request bodies are bounded before FastAPI buffers or JSON-decodes them."""

import asyncio
import builtins
import io
import os
import socket
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, Request, Response

from main import MAX_REQUEST_BODY_BYTES, RequestBodyLimitMiddleware, create_app

WORKSPACE = Path(__file__).resolve().parents[3]
BASE_URL = "http://127.0.0.1"


@pytest.fixture(autouse=True)
def no_network_or_outside_files(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Every request here must be refused in-process: no connect, lookup, or outside file."""
    violations: list[str] = []

    def refuse(name: str) -> Callable[..., Any]:
        def stub(*args: object, **kwargs: object) -> None:
            violations.append(name)
            raise AssertionError(f"unexpected {name} during a refused request")
        return stub

    for name in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, refuse(f"socket.{name}"))
    monkeypatch.setattr(socket, "getaddrinfo", refuse("getaddrinfo"))
    monkeypatch.setattr(socket, "create_connection", refuse("create_connection"))

    real_open = builtins.open

    def guarded_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if not isinstance(file, int):
            target = Path(os.fsdecode(file)).resolve()
            if not target.is_relative_to(WORKSPACE):
                violations.append(f"open {target}")
                raise AssertionError(f"unexpected open outside the workspace: {target}")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
    monkeypatch.setattr(io, "open", guarded_open)
    yield violations
    assert violations == []


def limited_echo(max_bytes: int, timeout_seconds: float, consumed: list[bytes]) -> FastAPI:
    app = FastAPI()

    @app.post("/")
    async def consume(request: Request) -> Response:
        body = await request.body()
        consumed.append(body)
        return Response(content=body)

    app.add_middleware(RequestBodyLimitMiddleware, max_bytes=max_bytes, timeout_seconds=timeout_seconds)
    return app


def client_for(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL, trust_env=False)


def test_rejects_declared_chunked_and_underreported_bodies_over_the_limit() -> None:
    async def check() -> None:
        consumed: list[bytes] = []

        async def chunks(*parts: bytes) -> AsyncIterator[bytes]:
            for part in parts:
                yield part

        async with client_for(limited_echo(8, 1, consumed)) as client:
            declared = await client.post("/", content=b"", headers={"content-length": "9"})
            chunked = await client.post("/", content=chunks(b"1234", b"56789"))
            underreported = await client.post(
                "/", content=chunks(b"1234", b"56789"), headers={"content-length": "1"},
            )
            accepted = await client.post("/", content=chunks(b"1234", b"5678"))

        assert [declared.status_code, chunked.status_code, underreported.status_code] == [413, 413, 413]
        assert declared.json() == chunked.json() == underreported.json() == {
            "detail": "REQUEST_BODY_TOO_LARGE",
        }
        assert accepted.status_code == 200 and accepted.content == b"12345678"
        assert consumed == [b"12345678"]

    asyncio.run(check())


def test_times_out_a_stalled_body_before_dispatch() -> None:
    async def check() -> None:
        consumed: list[bytes] = []

        async def stalled() -> AsyncIterator[bytes]:
            yield b"1234"
            await asyncio.Event().wait()

        async with client_for(limited_echo(8, 0.01, consumed)) as client:
            response = await client.post("/", content=stalled())

        assert response.status_code == 408
        assert response.json() == {"detail": "REQUEST_BODY_TIMEOUT"}
        assert consumed == []

    asyncio.run(check())


def test_rejects_invalid_limits() -> None:
    with pytest.raises(ValueError):
        RequestBodyLimitMiddleware(FastAPI(), max_bytes=0)
    with pytest.raises(ValueError):
        RequestBodyLimitMiddleware(FastAPI(), timeout_seconds=0)


@pytest.mark.parametrize("method,path", [
    ("POST", "/engagements/{id}/transition"),
    ("POST", "/engagements"),
    ("PUT", "/engagements/{id}/roe"),
    ("POST", "/engagements/{id}/finding-promotions"),
    ("POST", "/engagements/{id}/audit-events"),
])
def test_orchestrator_refuses_oversized_bodies_before_parsing(method: str, path: str) -> None:
    """The lifespan never runs, so reaching a handler or dependency would fail loudly."""
    app = create_app(
        database_url="postgresql://127.0.0.1:9/unused", redis_url="redis://127.0.0.1:9/0",
        trusted_public_keys={}, transition_callers=(), m4_audit_token="test-m4-service",
        m4_killswitch_token="test-m4-killswitch", operator_killswitch_token="test-operator-killswitch",
    )
    url = path.format(id=uuid4())
    headers = {"Authorization": "Bearer test-m4-service", "content-type": "application/json"}
    chunk = b" " * (64 * 1024)
    produced = 0

    async def oversized() -> AsyncIterator[bytes]:
        nonlocal produced
        while True:
            produced += 1
            yield chunk

    async def check() -> None:
        async with client_for(app) as client:
            declared = await client.request(
                method, url, content=b"{}",
                headers={**headers, "content-length": str(MAX_REQUEST_BODY_BYTES + 1)},
            )
            streamed = await client.request(method, url, content=oversized(), headers=headers)
        for response in (declared, streamed):
            assert response.status_code == 413
            assert response.json() == {"detail": "REQUEST_BODY_TOO_LARGE"}

    asyncio.run(check())
    # Intake stopped at the first chunk that crossed the limit.
    assert produced == MAX_REQUEST_BODY_BYTES // len(chunk) + 1
