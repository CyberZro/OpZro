"""Process-scoped database pool and emergency-stop publisher."""

from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import Request
from psycopg_pool import ConnectionPool
from redis import Redis


@dataclass(frozen=True)
class Services:
    database: ConnectionPool
    notifications: Redis
    trusted_public_keys: Mapping[str, Ed25519PublicKey]


async def services(request: Request) -> Services:
    resources: Services = request.app.state.services
    return resources
