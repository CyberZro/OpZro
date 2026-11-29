"""Synthetic RoE drafts for transition-binding tests."""

import json
from hashlib import sha256
from pathlib import Path
from uuid import UUID

from contracts.roe import RoeManifest
from psycopg import Connection

FIXTURE = Path(__file__).resolve().parents[3] / "tests/fixtures/roe_sample.json"


def seed_manifest(connection: Connection, engagement_id: UUID) -> str:
    document = json.loads(FIXTURE.read_bytes())
    document["engagement_id"] = str(engagement_id)
    document["traffic_constraints"]["required_attribution_header"] = (
        f"X-Security-Assessment-ID: {engagement_id}"
    )
    manifest = RoeManifest.model_validate(document)
    serialized = manifest.model_dump_json()
    connection.execute(
        "UPDATE engagements SET roe_manifest = %s::jsonb WHERE id = %s",
        (serialized, engagement_id),
    )
    return sha256(serialized.encode("utf-8")).hexdigest()
