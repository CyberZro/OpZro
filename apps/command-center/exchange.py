"""Private case interchange. The HTTP caller owns transaction and release boundaries."""

import csv
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import domain
from domain import DomainError

MAX_IMPORT = 1024 * 1024
MAX_ROWS = 500
RECEIPT_TTL = 1800
BRIEF_FIELDS = {"contact_name": 160, "callback": 250, "organization": 160, "notes": 2000}


def init_schema(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS import_receipts(
            token_hash TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
            user_id INTEGER NOT NULL REFERENCES users(id), format TEXT NOT NULL,
            source TEXT NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS import_expiry ON import_receipts(expires);
        CREATE TABLE IF NOT EXISTS import_keys(
            case_id TEXT NOT NULL REFERENCES cases(id), format TEXT NOT NULL,
            source TEXT NOT NULL, fingerprint TEXT NOT NULL, record_id TEXT NOT NULL REFERENCES records(id),
            PRIMARY KEY(case_id,format,source,fingerprint));
        CREATE TABLE IF NOT EXISTS briefs(
            case_id TEXT PRIMARY KEY REFERENCES cases(id), revision INTEGER NOT NULL,
            contact_name TEXT NOT NULL, callback TEXT NOT NULL, organization TEXT NOT NULL,
            notes TEXT NOT NULL, contact_editor INTEGER REFERENCES users(id),
            verified_by TEXT, verified_at TEXT);
    """)


def _text(value, name, limit, required=False):
    if not isinstance(value, str):
        raise DomainError(400, f"{name} must be text.")
    value = value.strip()
    if required and not value:
        raise DomainError(400, f"{name} is required.")
    if len(value) > limit or "\x00" in value or any(0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise DomainError(400, f"Invalid {name} or maximum length exceeded ({limit}).")
    return value


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON property.")
        result[key] = value
    return result


def _object(value, name):
    if not isinstance(value, dict):
        raise DomainError(400, f"{name} must be a JSON object.")
    return value


def _array(value, name):
    if not isinstance(value, list):
        raise DomainError(400, f"{name} must be a JSON array.")
    return value


def _sarif(payload):
    if payload.get("version") != "2.1.0":
        raise DomainError(400, "Expected SARIF version 2.1.0.")
    for run in _array(payload.get("runs"), "runs"):
        run = _object(run, "run")
        driver = _object(_object(run.get("tool"), "tool").get("driver"), "driver")
        tool = _text(driver.get("name"), "tool name", 160, True)
        for raw in _array(run.get("results", []), "results"):
            item = _object(raw, "result")
            message = _object(item.get("message"), "message")
            observation = _text(message.get("text", message.get("markdown")), "message", 4000, True)
            rule = _text(item.get("ruleId", ""), "ruleId", 200)
            locations = []
            for location in _array(item.get("locations", []), "locations"):
                physical = _object(_object(location, "location").get("physicalLocation", {}), "physicalLocation")
                artifact = _object(physical.get("artifactLocation", {}), "artifactLocation")
                uri = _text(artifact.get("uri", ""), "artifact URI", 500)
                line = _object(physical.get("region", {}), "region").get("startLine")
                if line is not None and (type(line) is not int or line < 1):
                    raise DomainError(400, "Invalid SARIF startLine.")
                if uri:
                    locations.append(f"{uri}:{line}" if line else uri)
            level = item.get("level", "warning")
            if not isinstance(level, str) or level not in ("error", "warning", "note", "none"):
                raise DomainError(400, "Invalid SARIF level.")
            details = "\n".join([f"{tool} · {rule}" if rule else tool, observation, *locations]).strip()
            yield dict(key=_canonical([tool, rule, observation, locations, level]), kind="finding",
                       title=(rule + " · " + observation if rule else observation)[:140],
                       details=_text(details, "result details", 4000), team="RedZro",
                       severity={"error": "high", "warning": "medium", "note": "low", "none": "info"}[level],
                       source=tool)


STIX_TYPES = {
    "indicator", "observed-data", "vulnerability", "report", "attack-pattern", "campaign",
    "course-of-action", "identity", "infrastructure", "intrusion-set", "malware",
    "malware-analysis", "threat-actor", "tool", "note", "grouping", "incident",
}
STIX_ID = re.compile(r"^[a-z0-9-]+--[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


def _stix(payload):
    if payload.get("type") != "bundle":
        raise DomainError(400, "Expected a STIX bundle.")
    for raw in _array(payload.get("objects"), "objects"):
        item = _object(raw, "STIX object")
        kind = _text(item.get("type"), "object type", 80, True)
        if kind not in STIX_TYPES:
            continue  # Relationships and cyber-observable dictionaries are not case records.
        ident = _text(item.get("id"), "STIX id", 160, True)
        if not STIX_ID.fullmatch(ident) or not ident.startswith(kind + "--"):
            raise DomainError(400, "Invalid STIX object ID.")
        title = _text(item.get("name", item.get("abstract", ident)), "object name", 300, True)
        description = _text(item.get("description", item.get("content", "")), "description", 4000)
        if kind == "indicator":
            pattern = _text(item.get("pattern", ""), "indicator pattern", 2000)
            description = "\n".join(filter(None, [description, pattern]))
        yield dict(key=_canonical([ident, item.get("modified"), title, description]), kind="intel",
                   title=title[:140], details=_text(description or ident, "details", 4000),
                   team="BlueZro", severity="info", source=ident)


def _tickets(payload):
    """Import a narrow, operator-exported ticket manifest as untrusted observations."""
    if payload.get("schema") != "opzro.ticket-observations.v1":
        raise DomainError(400,"Expected an OpZro ticket observations manifest.")
    for unknown in _array(payload.get("tickets"),"tickets"):
        ticket = _object(unknown,"ticket")
        key = _text(ticket.get("id"),"ticket ID",120,True)
        title = _text(ticket.get("title"),"ticket title",200,True)
        description = _text(ticket.get("description",""),"ticket description",4000)
        version = _text(ticket.get("version",""),"ticket version",120)
        yield dict(key=_canonical([key,version]),kind="task",title=title,details=description or title,
                   team="BlueZro",severity="info",source=f"External ticket {key}")


def _parse_import(data):
    data = _object(data, "Import")
    fmt = _text(data.get("format"), "format", 16, True)
    source = _text(data.get("source"), "source", 160, True)
    payload = data.get("payload")
    try:
        if isinstance(payload, str):
            if len(payload.encode()) > MAX_IMPORT:
                raise DomainError(413, "Import exceeds 1 MiB.")
            payload = json.loads(payload, object_pairs_hook=_unique)
        _object(payload, "payload")
        canonical = _canonical(payload)
        if len(canonical.encode()) > MAX_IMPORT:
            raise DomainError(413, "Import exceeds 1 MiB.")
        digest = _digest(canonical)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DomainError(400, "Invalid import JSON.") from exc
    if fmt == "opzro":
        from snapshot_import import parse_cockpit
        try:
            stream = parse_cockpit(payload)
        except ValueError as exc:
            raise DomainError(400, "Invalid OpZro review snapshot.") from exc
    elif fmt in ("sarif","stix","tickets"):
        parser = {"sarif":_sarif,"stix":_stix,"tickets":_tickets}[fmt]
        stream = parser(payload)
    else:
        raise DomainError(400, "Unknown import format.")
    rows = []
    limit = 512 if fmt == "opzro" else MAX_ROWS
    for row in stream:
        if len(rows) >= limit:
            raise DomainError(413, f"Import exceeds {limit} records.")
        # Newly imported records carry local open status. External fields never
        # grant validation, membership, identity, or permission to take action.
        row = dict(row)
        identity = row.pop("key")
        key = _digest(_canonical([identity, row]))
        row["source"] = _text(f"{source} · {row['source']}", "record source", domain.TEXT_LIMITS["source"])
        rows.append((key, row))
    if not rows:
        raise DomainError(400, "No supported case records in this document.")
    return fmt, source, digest, rows


def preview_import(conn, user, case_id, data):
    domain.require_access(conn, user, case_id, write=True)
    fmt, source, digest, rows = _parse_import(data)
    now = int(time.time())
    token = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM import_receipts WHERE expires<=?", (now,))
    conn.execute("INSERT INTO import_receipts VALUES(?,?,?,?,?,?,?)",
                 (_digest(token), case_id, user["id"], fmt, source, digest, now + RECEIPT_TTL))
    domain.log(conn, user, case_id, "import.preview", f"{fmt} · {len(rows)} records")
    return dict(receipt=token, format=fmt, source=source, count=len(rows),
                items=[row for _, row in rows], expires_at=now + RECEIPT_TTL)


def commit_import(conn, user, case_id, data):
    domain.require_access(conn, user, case_id, write=True)
    fmt, source, digest, rows = _parse_import(data)
    receipt = _text(data.get("receipt"), "receipt", 128, True)
    valid = conn.execute("""SELECT 1 FROM import_receipts WHERE token_hash=? AND case_id=? AND user_id=?
                          AND format=? AND source=? AND digest=? AND expires>?""",
                         (_digest(receipt), case_id, user["id"], fmt, source, digest, int(time.time()))).fetchone()
    if not valid:
        raise DomainError(409, "Preview expired or changed. Preview this import again.")
    created = 0
    for fingerprint, row in rows:
        binding = (case_id, fmt, source, fingerprint)
        if conn.execute("""SELECT 1 FROM import_keys WHERE case_id=? AND format=? AND source=?
                         AND fingerprint=?""", binding).fetchone():
            continue
        record = domain.save_record(conn, user, case_id, row)
        conn.execute("INSERT INTO import_keys VALUES(?,?,?,?,?)", (*binding, record["id"]))
        created += 1
    domain.log(conn, user, case_id, "import.commit", f"{fmt} · {created} added · {len(rows)-created} duplicates")
    return dict(count=len(rows), created=created, duplicates=len(rows)-created)


def get_brief(conn, user, case_id):
    domain.require_access(conn, user, case_id)
    owner = conn.execute("SELECT owner_id FROM cases WHERE id=?", (case_id,)).fetchone()[0]
    row = conn.execute("SELECT * FROM briefs WHERE case_id=?", (case_id,)).fetchone()
    result = dict(row) if row else dict(revision=0, verified_by=None, verified_at=None, contact_editor=None,
                                       **{name: "" for name in BRIEF_FIELDS})
    editor = result.pop("contact_editor")
    result.pop("case_id", None)
    result["can_edit"] = user["role"] != "viewer" and (user["role"] == "admin" or user["id"] == owner)
    result["can_verify"] = bool(result["callback"]) and user["role"] != "viewer" and user["id"] != editor
    return result


def _revision(data, current):
    if type(data.get("revision")) is not int or data["revision"] < 0:
        raise DomainError(400, "Provide the current revision.")
    if data["revision"] != current["revision"]:
        raise DomainError(409, "Contact changed. Reload before continuing.")


def save_brief(conn, user, case_id, data):
    current = get_brief(conn, user, case_id)
    if not current["can_edit"]:
        raise DomainError(403, "Only the case owner or an administrator can edit the contact.")
    data = _object(data, "Contact")
    _revision(data, current)
    fields = {key: _text(data.get(key, current[key]), key, limit) for key, limit in BRIEF_FIELDS.items()}
    if bool(fields["contact_name"]) != bool(fields["callback"]):
        raise DomainError(400, "Set both contact name and callback, or clear both.")
    if all(fields[k] == current[k] for k in BRIEF_FIELDS):
        return current
    contact_changed = any(fields[k] != current[k] for k in ("contact_name", "callback", "organization"))
    conn.execute("""INSERT INTO briefs(case_id,revision,contact_name,callback,organization,notes,contact_editor)
                 VALUES(?,?,?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET revision=excluded.revision,
                 contact_name=excluded.contact_name,callback=excluded.callback,organization=excluded.organization,
                 notes=excluded.notes,contact_editor=CASE WHEN ? THEN excluded.contact_editor ELSE contact_editor END,
                 verified_at=CASE WHEN ? THEN NULL ELSE verified_at END,
                 verified_by=CASE WHEN ? THEN NULL ELSE verified_by END""",
                 (case_id, current["revision"]+1, fields["contact_name"], fields["callback"],
                  fields["organization"], fields["notes"], user["id"], contact_changed, contact_changed, contact_changed))
    domain.log(conn, user, case_id, "contact.update", "Private contact brief revised")
    return get_brief(conn, user, case_id)


def verify_brief(conn, user, case_id, data):
    current = get_brief(conn, user, case_id)
    if not current["can_verify"]:
        raise DomainError(403, "An independent case analyst must verify a populated callback.")
    _revision(_object(data, "Verification"), current)
    conn.execute("UPDATE briefs SET revision=revision+1,verified_by=?,verified_at=? WHERE case_id=?",
                 (user["username"], datetime.now(timezone.utc).isoformat(timespec="seconds"), case_id))
    domain.log(conn, user, case_id, "contact.verify", "Callback independently attested")
    return get_brief(conn, user, case_id)


def _rows(conn, query, case_id):
    return [dict(row) for row in conn.execute(query, (case_id,))]


def _json(data):
    return (json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def _plain(value):
    # Literal indented block in Markdown. Each input line stays inside it.
    lines = str(value or "—").splitlines() or ["—"]
    return "\n".join("    " + line for line in lines) + "\n"


def _csv_cell(value):
    if not isinstance(value, str):
        return value
    # Spreadsheet formula interpreters commonly trim whitespace and control characters.
    stripped = value.lstrip().lstrip("\ufeff").lstrip()
    if value.startswith(("\t", "\r", "\n")) or stripped.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _evidence_manifest(conn, case_id):
    domain.verify_evidence_inventory(conn, case_id)

    def entries():
        # Use incremental blob reads to keep RAM independent of total evidence bytes.
        for row in conn.execute(f"""SELECT rowid AS blob_id,{domain.PUBLIC_EVIDENCE} FROM evidence
                               WHERE case_id=? ORDER BY id""", (case_id,)):
            entry = dict(row)
            _verify_blob(conn, entry.pop("blob_id"), entry["size"], entry["sha256"])
            yield entry
    return list(entries())


def _verify_blob(conn, rowid, size, expected):
    digest = hashlib.sha256()
    with conn.blobopen("evidence", "content", rowid, readonly=True) as blob:
        if len(blob) != size or size > domain.MAX_EVIDENCE:
            raise DomainError(409, "Evidence size check failed.")
        while part := blob.read(64 * 1024):
            digest.update(part)
    if digest.hexdigest() != expected:
        raise DomainError(409, "Evidence digest check failed.")


def export_case(conn, user, case_id, fmt, record_id=None):
    case = domain.require_access(conn, user, case_id)
    stem = "OpZro-" + case_id
    formats = {"json", "csv", "markdown", "handoff", "manifest", "audit", "summary","redacted"}
    if fmt not in formats:
        raise DomainError(404, "Unknown report format.")
    if fmt == "handoff":
        if not record_id:
            raise DomainError(400, "Select the incident for this handoff.")
        record = conn.execute("SELECT * FROM records WHERE id=? AND case_id=? AND kind='incident'",
                              (record_id, case_id)).fetchone()
        if not record:
            raise DomainError(404, "Incident unavailable.")
        from operations import record_meta
        metadata = record_meta(conn,case_id,record_id)
        parts = ["# OpZro incident handoff\n", _plain(record["id"]), _plain(record["title"])]
        if metadata["observation_at"]:
            parts.extend(["## Observation recorded\n",_plain(metadata["observation_at"])])
        if metadata["assignee"]:
            parts.extend(["## Assigned operator\n",_plain(metadata["assignee"])])
        if metadata["due_at"]:
            parts.extend(["## Follow-up deadline\n",_plain(metadata["due_at"])])
        for label, field in (("Impact", "impact"), ("Last verified observation", "observation"),
                             ("Unknowns", "unknowns"), ("Decision owner", "owner"),
                             ("Next update", "next_update"), ("Status", "status"),
                             ("Severity", "severity"), ("Updated", "updated_at"), ("Notes", "details")):
            parts.extend(["## " + label + "\n", _plain(record[field])])
        return f"{stem}-{record_id}-handoff.md", "text/markdown; charset=utf-8", "\n".join(parts).encode()
    if record_id:
        raise DomainError(400, "The incident filter is available only for a handoff.")
    if fmt == "manifest":
        report = {"schema": "opzro.manifest.v1", "case_id": case_id, "algorithm": "sha256",
                  "evidence": _evidence_manifest(conn, case_id)}
        return stem + "-manifest.json", "application/json", _json(report)
    if fmt == "audit":
        events = _rows(conn, "SELECT * FROM audit WHERE case_id=? ORDER BY id", case_id)
        return stem + "-audit.json", "application/json", _json({"case_id": case_id, "events": events})
    if fmt == "redacted":
        counts = domain.snapshot(conn,user,case_id)["counts"]
        # Allowlist aggregate counters. Omit all identifiers and operator-supplied values.
        data = {key:counts[key] for key in ("records","open_incidents","open_findings","open_tasks","evidence")}
        return "OpZro-redacted-summary.json","application/json",_json({"schema":"opzro.redacted.v1","counts":data})
    if fmt == "summary":
        counts = domain.snapshot(conn, user, case_id)["counts"]
        lines = ["# OpZro engagement summary\n", _plain(case["title"]), _plain(case["summary"]),
                 "## Case totals\n"]
        for label, value in (("Records", "records"), ("Open incidents", "open_incidents"),
                             ("Open findings", "open_findings"), ("Open tasks", "open_tasks"),
                             ("Evidence files", "evidence")):
            lines.append(f"- {label}: {counts[value]}")
        return stem + "-summary.md", "text/markdown; charset=utf-8", ("\n".join(lines) + "\n").encode()
    records = _rows(conn, "SELECT * FROM records WHERE case_id=? ORDER BY created_at,id", case_id)
    if fmt == "json":
        operations = _rows(conn,"SELECT * FROM record_operations WHERE case_id=? ORDER BY record_id",case_id)
        for operation in operations:
            operation["checklist"] = json.loads(operation["checklist"])
        report = {"schema": "opzro.case.v1", "case": case, "records": records, "operations":operations,
                  "reviews": _rows(conn, "SELECT * FROM reviews WHERE case_id=? ORDER BY id", case_id),
                  "evidence": _rows(conn, f"SELECT {domain.PUBLIC_EVIDENCE} FROM evidence WHERE case_id=? ORDER BY id", case_id),
                  "events": _rows(conn, "SELECT * FROM audit WHERE case_id=? ORDER BY id", case_id)}
        return stem + ".json", "application/json", _json(report)
    fields = ("id", "kind", "title", "team", "severity", "status", "owner", "details", "impact",
              "observation", "unknowns", "next_update", "source", "linked_id", "revision", "updated_at")
    if fmt == "csv":
        stream = io.StringIO(newline="")
        writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
        writer.writerow(fields)
        writer.writerows([_csv_cell(row[key]) for key in fields] for row in records)
        return stem + ".csv", "text/csv; charset=utf-8", stream.getvalue().encode()
    lines = ["# OpZro case register\n", _plain(case["title"]), _plain(case["summary"])]
    for row in records:
        lines.extend(["## Case record\n", _plain(row["id"]), _plain(row["title"])])
        for key in fields:
            if key not in ("id", "title") and row[key] not in (None, ""):
                lines.extend([key.replace("_", " ").capitalize() + "\n", _plain(row[key])])
    return stem + ".md", "text/markdown; charset=utf-8", "\n".join(lines).encode()


def _schema(conn):
    # Include application triggers and indexes. Ignore SQLite-generated autoindexes.
    return set(tuple(row) for row in conn.execute("""
        SELECT type,name,tbl_name,sql FROM main.sqlite_schema
        WHERE sql IS NOT NULL ORDER BY type,name
    """))


def _verify_database(conn, *, legacy=False):
    from server import init_accounts
    oracle = sqlite3.connect(":memory:")
    try:
        init_accounts(oracle)
        domain.init_schema(oracle,legacy=legacy)
        init_schema(oracle)
        if _schema(conn) != _schema(oracle):
            raise DomainError(409, "Database schema does not match this OpZro release.")
    finally:
        oracle.close()
    if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise DomainError(409, "Database integrity check failed.")
    if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise DomainError(409, "Database contains broken references.")
    if conn.execute("SELECT length(value) FROM domain_settings WHERE name='cursor_key'").fetchone() != (32,):
        raise DomainError(409, "Case paging metadata is corrupt.")
    domain.verify_evidence_inventory(conn)
    for row in conn.execute("SELECT rowid,size,sha256 FROM evidence ORDER BY rowid"):
        _verify_blob(conn, *row)


def _copy_private(source_file, destination_file, *, restoring):
    source = Path(source_file)
    dest = Path(destination_file)
    if source.is_symlink() or not source.is_file():
        raise DomainError(400, "Source must be an existing regular database file.")
    if not dest.parent.is_dir() or dest.parent.is_symlink():
        raise DomainError(400, "Destination parent must be a directory.")
    if os.path.lexists(dest) or any(os.path.lexists(str(dest) + ext) for ext in ("-wal", "-shm", "-journal")):
        raise DomainError(409, "Destination already exists.")
    if restoring and (dest.parent.stat().st_mode & 0o077 or any(dest.parent.iterdir())):
        raise DomainError(409, "Restore requires an empty private directory.")
    handle, tempname = tempfile.mkstemp(dir=dest.parent, prefix=".opzro-copy-")
    os.close(handle)
    try:
        source_conn = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
        try:
            copy = sqlite3.connect(tempname)
            try:
                source_conn.execute("PRAGMA trusted_schema=OFF")
                source_conn.backup(copy, pages=256)
                copy.execute("PRAGMA trusted_schema=OFF")
                if restoring and not copy.execute("SELECT 1 FROM sqlite_schema WHERE name='record_operations'").fetchone():
                    _verify_database(copy,legacy=True)
                    from operations import SCHEMA
                    copy.executescript(SCHEMA)
                _verify_database(copy)
                copy.execute("PRAGMA journal_mode=DELETE")
                copy.execute("PRAGMA secure_delete=ON")
                with copy:
                    copy.execute("DELETE FROM sessions")
                    copy.execute("DELETE FROM login_limits")
                    copy.execute("DELETE FROM import_receipts")
                copy.execute("VACUUM")
                if restoring:
                    mode = copy.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                    if mode != "wal":
                        raise DomainError(409, "Restore could not enable WAL.")
            finally:
                copy.close()
        finally:
            source_conn.close()
        with open(tempname, "rb") as file:
            os.fsync(file.fileno())
        # link() is atomic and exclusive even if a competing copy finishes first.
        os.link(tempname, dest)
        directory = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except sqlite3.DatabaseError as exc:
        raise DomainError(409, "Invalid, corrupt, or unreadable SQLite database.") from exc
    except FileExistsError as exc:
        raise DomainError(409, "Destination already exists.") from exc
    finally:
        for path in (tempname, tempname + "-wal", tempname + "-shm", tempname + "-journal"):
            Path(path).unlink(missing_ok=True)


def backup(source_file, destination_file):
    _copy_private(source_file, destination_file, restoring=False)


def restore(backup_file, destination_file):
    _copy_private(backup_file, destination_file, restoring=True)
