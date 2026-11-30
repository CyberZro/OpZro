import asyncio
import hashlib
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID

import psycopg
import pytest
from fastapi.testclient import TestClient

from main import UploadAdmissionRejected, UploadGate, create_app
from test_ledger_link import migrated_database, seed_ledger


HAR = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "har_sample.har"
OCTETS = {"Content-Type": "application/octet-stream"}


@pytest.fixture
def client(tmp_path: Path, migrated_database: str) -> Iterator[TestClient]:
    with TestClient(create_app(root=tmp_path, database_url=migrated_database)) as service:
        yield service


def artifact_reference(data: bytes) -> dict[str, str]:
    digest = hashlib.sha256(data).hexdigest()
    return {"sha256": digest, "url": f"/artifacts/{digest}"}


def scoped_artifact_reference(data: bytes, engagement_id: UUID) -> dict[str, str]:
    digest = hashlib.sha256(data).hexdigest()
    return {"sha256": digest, "url": f"/engagements/{engagement_id}/artifacts/{digest}"}


def status(database: str, engagement_id: UUID, finding_id: str) -> str:
    with psycopg.connect(database) as conn:
        result = conn.execute(
            "SELECT status::text FROM findings WHERE engagement_id = %s AND id = %s",
            (engagement_id, finding_id),
        ).fetchone()
        assert result is not None
        return str(result[0])


def test_rust_consumer_put_does_not_publish_unlinked_bytes(client: TestClient) -> None:
    raw = HAR.read_bytes()
    reference = artifact_reference(raw)
    # EvidenceClient sends raw bytes, with Content-Type as its only application header.
    for expected_status in (201, 200):
        upload = client.put("/artifacts", content=raw, headers=OCTETS, follow_redirects=False)
        assert upload.status_code == expected_status, upload.text
        assert upload.json() == reference
    missing = artifact_reference(b"never uploaded")
    assert client.get(reference["url"]).status_code == 404
    assert client.get(missing["url"]).status_code == 404


def test_concurrent_duplicate_puts_publish_one_new_object(client: TestClient) -> None:
    raw = b"\xff\x00\r\nopaque fixture bytes"
    reference = artifact_reference(raw)

    def upload(_: int) -> int:
        response = client.put("/artifacts", content=raw, headers=OCTETS)
        assert response.json() == reference
        return int(response.status_code)

    with ThreadPoolExecutor(max_workers=4) as workers:
        statuses = sorted(workers.map(upload, range(8)))
    assert statuses == [200] * 7 + [201]
    assert client.get(reference["url"]).status_code == 404


def test_declared_and_streamed_oversized_uploads_are_rejected(
    tmp_path: Path, migrated_database: str,
) -> None:
    app = create_app(
        root=tmp_path, database_url=migrated_database, max_artifact_bytes=4,
        max_store_bytes=16, min_free_bytes=0,
    )
    with TestClient(app) as bounded:
        declared = bounded.put("/artifacts", content=b"12345", headers=OCTETS)
        streamed = bounded.put("/artifacts", content=iter((b"123", b"45")), headers=OCTETS)
    assert declared.status_code == 413
    assert streamed.status_code == 413
    assert list((tmp_path / "objects").iterdir()) == []


def test_upload_gate_caps_concurrency_and_rate() -> None:
    gate = UploadGate(max_concurrent=1, uploads_per_minute=2, timeout_seconds=10)

    async def exercise() -> None:
        async with gate.admit():
            with pytest.raises(UploadAdmissionRejected):
                async with gate.admit():
                    pytest.fail("concurrent upload was admitted")
        async with gate.admit():
            pass
        with pytest.raises(UploadAdmissionRejected):
            async with gate.admit():
                pytest.fail("rate-limited upload was admitted")

    asyncio.run(exercise())


def test_invalid_link_values_return_422_without_echoing_input(client: TestClient) -> None:
    for finding_json in (br'"private-marker-\ud800"', b"NaN"):
        body = (b'{"finding_id":' + finding_json + b',"sha256":"' + b"1" * 64
                + b'","record_hash":"' + b"2" * 64 + b'"}')
        response = client.post("/link", content=body, headers={"Content-Type": "application/json"})
        assert response.status_code == 422
        assert response.json() == {"detail": "Invalid evidence request"}


def test_link_and_verify_never_promote_finding(
    client: TestClient, migrated_database: str, tmp_path: Path
) -> None:
    raw = HAR.read_bytes()
    reference = artifact_reference(raw)
    seed = seed_ledger(migrated_database, evidence_sha256=reference["sha256"])
    finding_url = f"/findings/{seed.finding_id}"
    scope = {"engagement_id": str(seed.engagement_id)}
    original = status(migrated_database, seed.engagement_id, seed.finding_id)
    assert original == "HYPOTHESIS"
    listing = client.get(f"{finding_url}/evidence", params=scope)
    assert listing.status_code == 200 and listing.json() == []
    before = client.post(f"{finding_url}/verify-evidence", params=scope)
    assert before.status_code == 200 and before.json() == {"ok": False}
    assert status(migrated_database, seed.engagement_id, seed.finding_id) == original

    scoped_reference = scoped_artifact_reference(raw, seed.engagement_id)
    assert client.put("/artifacts", content=raw, headers=OCTETS).status_code == 201
    link = {"finding_id": seed.finding_id, "sha256": reference["sha256"],
            "record_hash": seed.audit_hash}
    for _ in range(2):
        response = client.post("/link", json=link)
        assert response.status_code == 200, response.text
        assert response.json() == scoped_reference
        assert status(migrated_database, seed.engagement_id, seed.finding_id) == original

    # A fresh application using the same storage must see the committed evidence.
    with TestClient(create_app(root=tmp_path, database_url=migrated_database)) as reopened:
        listing = reopened.get(f"{finding_url}/evidence", params=scope)
        assert listing.status_code == 200 and listing.json() == [scoped_reference]
        assert reopened.get(scoped_reference["url"]).content == raw
        assert reopened.get(reference["url"]).status_code == 404
        verified = reopened.post(f"{finding_url}/verify-evidence", params=scope)
        assert verified.status_code == 200 and verified.json() == {"ok": True}
    assert status(migrated_database, seed.engagement_id, seed.finding_id) == original


def test_unknown_and_cross_engagement_references_create_no_link(
    client: TestClient, migrated_database: str,
) -> None:
    raw = HAR.read_bytes()
    digest = artifact_reference(raw)["sha256"]
    seed = seed_ledger(migrated_database, "F-local", evidence_sha256=digest)
    foreign = seed_ledger(migrated_database, "F-other", evidence_sha256=digest)
    assert client.put("/artifacts", content=raw, headers=OCTETS).status_code == 201
    valid = {"finding_id": seed.finding_id, "engagement_id": str(seed.engagement_id),
             "sha256": digest, "record_hash": seed.audit_hash}
    for change in (
        {"finding_id": "unknown"}, {"sha256": "0" * 64}, {"record_hash": "f" * 64},
        {"record_hash": foreign.audit_hash}, {"engagement_id": str(foreign.engagement_id)},
    ):
        response = client.post("/link", json=valid | change)
        assert response.status_code == 404, (change, response.text)
    for item in (seed, foreign):
        url = f"/findings/{item.finding_id}"
        scope = {"engagement_id": str(item.engagement_id)}
        assert client.get(f"{url}/evidence", params=scope).json() == []
        assert client.post(f"{url}/verify-evidence", params=scope).json() == {"ok": False}
        assert status(migrated_database, item.engagement_id, item.finding_id) == "HYPOTHESIS"


def test_record_hash_scopes_link_and_ambiguous_finding_reads_require_scope(
    client: TestClient, migrated_database: str,
) -> None:
    raw = HAR.read_bytes()
    reference = artifact_reference(raw)
    first = seed_ledger(migrated_database, "F-shared", evidence_sha256=reference["sha256"])
    second = seed_ledger(migrated_database, "F-shared")
    assert client.put("/artifacts", content=raw, headers=OCTETS).status_code == 201
    link = {"finding_id": first.finding_id, "sha256": reference["sha256"],
            "record_hash": first.audit_hash}
    url = f"/findings/{first.finding_id}"
    assert client.get(f"{url}/evidence").status_code == 422
    assert client.post(f"{url}/verify-evidence").status_code == 422
    inferred = client.post("/link", json=link)
    assert inferred.status_code == 200, inferred.text
    first_reference = scoped_artifact_reference(raw, first.engagement_id)
    assert inferred.json() == first_reference
    accepted = client.post("/link", json=link | {"engagement_id": str(first.engagement_id)})
    assert accepted.status_code == 200, accepted.text
    assert accepted.json() == first_reference
    for seed, expected in ((first, [first_reference]), (second, [])):
        scope = {"engagement_id": str(seed.engagement_id)}
        listing = client.get(f"{url}/evidence", params=scope)
        assert listing.status_code == 200 and listing.json() == expected
        verification = client.post(f"{url}/verify-evidence", params=scope)
        assert verification.status_code == 200 and verification.json() == {"ok": bool(expected)}
        assert status(migrated_database, seed.engagement_id, seed.finding_id) == "HYPOTHESIS"
    assert client.get(first_reference["url"]).content == raw
    foreign_path = f"/engagements/{second.engagement_id}/artifacts/{reference['sha256']}"
    assert client.get(foreign_path).status_code == 404
    assert client.get(reference["url"]).status_code == 404
