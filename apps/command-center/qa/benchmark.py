"""Synthetic SQLite contention and paging benchmark. All data is temporary."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import secrets
import sqlite3
import statistics
import sys
import tempfile
from threading import Barrier
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import domain
import exchange
import server


def metrics(samples):
    ordered = sorted(samples)
    return {"p50_ms": round(statistics.median(ordered), 3),
            "p95_ms": round(ordered[math.ceil(len(ordered) * .95) - 1], 3),
            "max_ms": round(ordered[-1], 3)}


def seed(db, records, attachments, size):
    password = secrets.token_urlsafe(24)
    with server.transaction(db, write=True):
        user = server.add_user(db, "benchmark.operator", password, "admin")
        case_id = domain.create_case(db, user, {"title": "Synthetic timing fixture"})["id"]
        for index in range(records):
            record = domain.save_record(db, user, case_id, {
                "kind": "task", "team": "BlueZro", "title": f"Retention review {index:04d}",
                "details": "Review the synthetic delivery receipt. " * 6})
        expected = {}
        for index in range(attachments):
            content = bytes([index % 256]) * size
            item = domain.add_evidence(db, user, case_id, {"name": f"fixture-{index:03d}.bin",
                "content_base64": base64.b64encode(content).decode("ascii"), "record_id": record["id"]})
            expected[item["id"]] = hashlib.sha256(content).hexdigest()
    token, _, _ = server.login(db, {"username": user["username"], "password": password})
    return user, case_id, record["id"], server.token_hash(token), expected


def measure_page(db, read_fn, reps):
    samples = []
    for _ in range(reps):
        start = perf_counter_ns()
        with server.transaction(db):
            content = json.dumps(read_fn(), ensure_ascii=False, separators=(",", ":")).encode()
        samples.append((perf_counter_ns() - start) / 1e6)
    return {"bytes": len(content), **metrics(samples)}


def run_tier(path, records, evidence, size, reps):
    server.initialize(path)
    with closing(server.connect(path)) as writer, ThreadPoolExecutor(max_workers=1) as pool:
        user, cid, rid, digest, expected = seed(writer, records, evidence, size)
        def all_rows(table):
            return [dict(row) for row in writer.execute(f"SELECT * FROM {table} WHERE case_id=?", (cid,))]

        paging = {
            "unbounded_comparator": measure_page(writer, lambda: {"records": all_rows("records"),
                "audit": all_rows("audit")}, reps),
            "overview": measure_page(writer, lambda: domain.snapshot(writer, user, cid), reps),
            "audit_page_25": measure_page(writer, lambda: domain.audit_page(writer, user, cid, {"limit": "25"}), reps),
            "records_page_25": measure_page(writer, lambda: domain.list_records(writer, user, cid, {"limit": "25"}), reps),
        }
        def render(mode, sync):
            with closing(server.connect(path)) as reader:
                def authorize_release():
                    operator, _ = server.identity(reader, digest)
                    domain.require_access(reader, operator, cid)
                    domain.log(reader, operator, cid, "export.download", "manifest")
                with server.transaction(reader, write=mode == "wide"):
                    operator, _ = server.identity(reader, digest)
                    domain.require_access(reader, operator, cid)
                    sync.wait(timeout=15)
                    _, _, output = exchange.export_case(reader, operator, cid, "manifest")
                    if mode == "wide":
                        authorize_release()
                if mode == "split":
                    with server.transaction(reader, write=True):
                        authorize_release()
                return output

        modes = {"alone": [], "wide": [], "split": []}
        revision = 1
        manifest_checks = 0
        for cycle in range(reps):
            order = list(modes)
            for mode in order[cycle % 3:] + order[:cycle % 3]:
                job = None
                if mode != "alone":
                    sync = Barrier(2)
                    job = pool.submit(render, mode, sync)
                    sync.wait(timeout=15)
                start = perf_counter_ns()
                with server.transaction(writer, write=True):
                    saved = domain.save_record(writer, user, cid, {"revision": revision,
                        "details": f"Synthetic receipt review {revision}"}, rid)
                modes[mode].append((perf_counter_ns() - start) / 1e6)
                revision += 1
                if saved["revision"] != revision:
                    raise AssertionError("Lost or duplicated revision")
                if job:
                    raw = json.loads(job.result(timeout=30))
                    returned = raw["evidence"]
                    if {item["id"]: item["sha256"] for item in returned} != expected or len(returned) != len(expected):
                        raise AssertionError("Inconsistent manifest")
                    manifest_checks += 1
        if writer.execute("SELECT revision FROM records WHERE id=?", (rid,)).fetchone()[0] != 1 + 3 * reps:
            raise AssertionError("Persisted revision mismatch")
        return {"records": records, "evidence_files": evidence, "bytes_per_file": size,
                "journal_mode": writer.execute("PRAGMA journal_mode").fetchone()[0],
                "reps_per_mode": reps, "clients_under_contention": 2, "successful_edits": 3 * reps,
                "verified_manifests": manifest_checks, "errors": 0,
                "write_latency": {k: metrics(v) for k, v in modes.items()}, "read_payloads": paging}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=24, choices=range(4, 101), metavar="4..100")
    args = parser.parse_args()
    tiers = [(100, 8, 16384), (1000, 8, 16384), (1000, 64, 16384), (1000, 64, 524288)]
    cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), platform.machine())
    result = {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
              "platform": platform.platform(), "cpu": cpu, "affinity_cpus": len(os.sched_getaffinity(0)), "tiers": []}
    for tier in tiers:
        with tempfile.TemporaryDirectory(prefix="opzro-bench-") as directory:
            result["tiers"].append(run_tier(Path(directory) / server.DB_NAME, *tier, args.samples))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
