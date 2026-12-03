"""Case-scoped SQLite operations. Callers own the transaction and the connection."""
import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone

KINDS = ("finding", "incident", "task", "intel", "rule", "handoff")
TEAMS = ("RedZro", "BlueZro", "PurpleZro")
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("open", "in_progress", "in_review", "resolved", "closed", "blocked")
PREFIX = dict(zip(KINDS, ("FND", "INC", "TSK", "INT", "RUL", "HOF")))
CLOSED = ("closed", "resolved")
PUBLIC_EVIDENCE = "id,case_id,record_id,name,size,sha256,created_at,actor"
MAX_EVIDENCE = 8 * 1024 * 1024
TEXT_LIMITS = {"title": 200, "owner": 160, "details": 16000, "impact": 4000,
               "observation": 4000, "unknowns": 4000, "next_update": 200, "source": 900}
PRIORITY = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
OPEN_SQL = "status NOT IN ('closed','resolved')"


class DomainError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _id(prefix):
    return prefix + "-" + secrets.token_hex(8)


def _text(value, limit, label, required=False):
    if not isinstance(value, str) or len(value) > limit or "\x00" in value:
        raise DomainError(400, f"Invalid {label} (maximum {limit} characters).")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DomainError(400, f"Invalid Unicode in {label}.") from exc
    value = value.strip()
    if required and not value:
        raise DomainError(400, f"{label.capitalize()} is required.")
    return value


def _enum(value, allowed, label):
    if value not in allowed:
        raise DomainError(400, f"Choose a supported {label}.")
    return value


def _body(value):
    if not isinstance(value, dict):
        raise DomainError(400, "An object is required.")


def init_schema(conn, *, legacy=False):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS domain_settings(name TEXT PRIMARY KEY, value BLOB NOT NULL);
    INSERT OR IGNORE INTO domain_settings VALUES('cursor_key',randomblob(32));
    CREATE TABLE IF NOT EXISTS cases(
      id TEXT PRIMARY KEY, title TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
      owner_id INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS members(case_id TEXT NOT NULL REFERENCES cases(id),
      user_id INTEGER NOT NULL REFERENCES users(id), PRIMARY KEY(case_id,user_id));
    CREATE INDEX IF NOT EXISTS members_user ON members(user_id,case_id);
    CREATE TABLE IF NOT EXISTS records(
      id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), kind TEXT NOT NULL,
      title TEXT NOT NULL, team TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL,
      owner TEXT NOT NULL, details TEXT NOT NULL, impact TEXT NOT NULL, observation TEXT NOT NULL,
      unknowns TEXT NOT NULL, next_update TEXT NOT NULL, linked_id TEXT, source TEXT NOT NULL,
      revision INTEGER NOT NULL CHECK(revision>=1), created_by INTEGER NOT NULL REFERENCES users(id),
      updated_by INTEGER NOT NULL REFERENCES users(id), created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      validated_revision INTEGER, UNIQUE(case_id,id),
      FOREIGN KEY(case_id,linked_id) REFERENCES records(case_id,id));
    CREATE INDEX IF NOT EXISTS records_page ON records(case_id,updated_at DESC,id DESC);
    CREATE INDEX IF NOT EXISTS records_link ON records(case_id,linked_id);
    CREATE INDEX IF NOT EXISTS records_kind ON records(case_id,kind,status);
    CREATE TABLE IF NOT EXISTS evidence(
      id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),record_id TEXT,
      name TEXT NOT NULL,size INTEGER NOT NULL CHECK(size>=0),sha256 TEXT NOT NULL,
      content BLOB NOT NULL,created_at TEXT NOT NULL,actor TEXT NOT NULL,
      FOREIGN KEY(case_id,record_id) REFERENCES records(case_id,id));
    CREATE INDEX IF NOT EXISTS evidence_case ON evidence(case_id,created_at DESC,id DESC);
    CREATE INDEX IF NOT EXISTS evidence_record ON evidence(case_id,record_id);
    CREATE TABLE IF NOT EXISTS reviews(
      id INTEGER PRIMARY KEY,case_id TEXT NOT NULL,record_id TEXT NOT NULL,
      revision INTEGER NOT NULL,reviewer_id INTEGER NOT NULL REFERENCES users(id),reviewer TEXT NOT NULL,
      result TEXT NOT NULL,expected TEXT NOT NULL,observed TEXT NOT NULL DEFAULT '',
      evidence_id TEXT REFERENCES evidence(id),started_at TEXT NOT NULL,finished_at TEXT,
      completion_event INTEGER REFERENCES audit(id),
      FOREIGN KEY(case_id,record_id) REFERENCES records(case_id,id));
    CREATE INDEX IF NOT EXISTS reviews_record ON reviews(case_id,record_id,revision,id DESC);
    CREATE UNIQUE INDEX IF NOT EXISTS review_one_plan ON reviews(case_id,record_id,revision,reviewer_id)
      WHERE result='planned';
    CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),actor TEXT NOT NULL,
      action TEXT NOT NULL,detail TEXT NOT NULL,created_at TEXT NOT NULL,
      evidence_id TEXT,evidence_commitment TEXT,
      CHECK((action='evidence.added')=(evidence_id IS NOT NULL AND evidence_commitment IS NOT NULL)));
    CREATE UNIQUE INDEX IF NOT EXISTS audit_evidence ON audit(case_id,evidence_id)
      WHERE evidence_id IS NOT NULL;
    CREATE INDEX IF NOT EXISTS audit_page ON audit(case_id,id DESC);
    CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
      BEGIN SELECT RAISE(ABORT,'audit history is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
      BEGIN SELECT RAISE(ABORT,'audit history is append-only'); END;
    """)
    if not legacy:
        from operations import SCHEMA
        conn.executescript(SCHEMA)


def log(conn, user, case_id, action, detail, *, evidence=None):
    evidence_id = evidence["id"] if evidence is not None else None
    commitment = _evidence_commitment(evidence) if evidence is not None else None
    return conn.execute("""INSERT INTO audit(case_id,actor,action,detail,created_at,evidence_id,evidence_commitment)
                        VALUES(?,?,?,?,?,?,?)""",
                        (case_id, user["username"], action, detail, _utc(), evidence_id, commitment)).lastrowid


def cases_for(conn, user):
    sql = "SELECT c.* FROM cases c"
    args = ()
    if user["role"] != "admin":
        sql += " JOIN members m ON m.case_id=c.id WHERE m.user_id=?"
        args = (user["id"],)
    return _rows(conn, sql + " ORDER BY c.title COLLATE NOCASE,c.id", args)


def create_case(conn, user, data):
    _body(data)
    if user["role"] not in ("admin", "analyst"):
        raise DomainError(403, "Your account has read-only access.")
    title = _text(data.get("title"), 200, "engagement title", True)
    summary = _text(data.get("summary", ""), 4000, "summary")
    case_id = _id("ENG")
    conn.execute("INSERT INTO cases(id,title,summary,owner_id,created_at) VALUES(?,?,?,?,?)",
                 (case_id, title, summary, user["id"], _utc()))
    conn.execute("INSERT INTO members(case_id,user_id) VALUES(?,?)", (case_id, user["id"]))
    log(conn, user, case_id, "case.created", title)
    return require_access(conn, user, case_id)


def require_access(conn, user, case_id, write=False):
    sql = "SELECT c.* FROM cases c WHERE c.id=?"
    args = [case_id]
    if user["role"] != "admin":
        sql += " AND EXISTS(SELECT 1 FROM members WHERE case_id=c.id AND user_id=?)"
        args.append(user["id"])
    row = conn.execute(sql, args).fetchone()
    if row is None:
        raise DomainError(404, "Engagement unavailable.")
    if write and user["role"] not in ("admin", "analyst"):
        raise DomainError(403, "Your account has read-only access.")
    return dict(row)


def _rows(conn, sql, args=()):
    return [dict(row) for row in conn.execute(sql, args)]


def _record(conn, case_id, record_id):
    row = conn.execute("SELECT * FROM records WHERE case_id=? AND id=?", (case_id, record_id)).fetchone()
    if row is None:
        raise DomainError(404, "Record unavailable.")
    return dict(row)


def _evidence_list(conn, case_id, record_id=None, limit=12):
    clause = "case_id=?"
    args = [case_id]
    if record_id is not None:
        clause += " AND record_id=?"
        args.append(record_id)
    return _rows(conn, f"SELECT {PUBLIC_EVIDENCE} FROM evidence WHERE {clause} ORDER BY created_at DESC,id DESC LIMIT ?",
                 (*args, limit))


def get_record(conn, user, case_id, record_id):
    from operations import record_meta
    case = require_access(conn, user, case_id)
    row = _record(conn, case_id, record_id)
    row["operations"] = record_meta(conn, case_id, record_id)
    row["can_manage_review"] = user["role"] == "admin" or user["role"] == "analyst" and user["id"] == case["owner_id"]
    row["timeline"] = _rows(conn, """SELECT id,actor,action,detail,created_at FROM audit
        WHERE case_id=? AND substr(detail,1,?)=? ORDER BY id DESC LIMIT 30""",
        (case_id,len(record_id)+3,record_id+" · "))
    row["evidence"] = _evidence_list(conn, case_id, record_id, -1)
    row["reviews"] = _rows(conn, "SELECT * FROM reviews WHERE case_id=? AND record_id=? ORDER BY id DESC",
                          (case_id, record_id))
    row["linked_records"] = _rows(conn, """SELECT id,title,kind,status FROM records
        WHERE case_id=? AND (linked_id=? OR id=?) ORDER BY updated_at DESC,id DESC""",
                                  (case_id, record_id, row["linked_id"]))
    return row


def _version(data, record):
    revision = data.get("revision")
    if type(revision) is not int or revision < 1:
        raise DomainError(400, "A positive integer revision is required.")
    if revision != record["revision"]:
        raise DomainError(409, "The record changed. Reload it and review the latest revision.")


def _closure(conn, case_id, record):
    rows = _rows(conn, """SELECT * FROM reviews WHERE case_id=? AND record_id=? AND revision=? AND result!='cancelled'
        ORDER BY completion_event DESC,id DESC""", (case_id, record["id"], record["revision"]))
    if any(row["result"] == "planned" for row in rows):
        raise DomainError(409, "Finish, cancel, or reassign unfinished reviews on this revision before closure.")
    if not rows or rows[0]["result"] != "pass":
        raise DomainError(409, "Closure requires an independent passing review of this revision.")
    latest = rows[0]
    if latest["reviewer_id"] in (record["created_by"], record["updated_by"]):
        raise DomainError(409, "This sign-off requires an independent reviewer.")
    _verified_evidence(conn, case_id, latest["evidence_id"], record["id"])


def save_record(conn, user, case_id, data, record_id=None):
    from operations import prepare_meta, save_meta
    require_access(conn, user, case_id, write=True)
    _body(data)
    old = _record(conn, case_id, record_id) if record_id is not None else None
    if old:
        _version(data, old)
    values = {key: _text(data.get(key, old[key] if old else ""), maximum, key, key == "title")
              for key, maximum in TEXT_LIMITS.items()}
    for key, options, default in (("kind", KINDS, None), ("team", TEAMS, "BlueZro"),
                                  ("status", STATUSES, "open"), ("severity", SEVERITIES, "medium")):
        values[key] = _enum(data.get(key, old[key] if old else default), options, key)
    if old and values["kind"] != old["kind"]:
        raise DomainError(400, "A record's type is fixed at creation.")
    linked = data.get("linked_id", old["linked_id"] if old else None)
    if linked is not None:
        linked = _text(linked, 100, "linked record") or None
    if linked:
        if linked == record_id:
            raise DomainError(400, "A record cannot link to itself.")
        _record(conn, case_id, linked)
    values["linked_id"] = linked
    operation_values, operation_changed = prepare_meta(conn, case_id, record_id, data)
    verified_revision = None
    if values["kind"] == "finding" and values["status"] in CLOSED:
        if not old:
            raise DomainError(409, "New findings require review before closure.")
        if operation_changed or any(values[k] != old[k] for k in values if k != "status"):
            raise DomainError(409, "Reopen the finding and review the revised content before closure.")
        if old["status"] not in CLOSED:
            _closure(conn, case_id, old)
            verified_revision = old["revision"]
        else:
            raise DomainError(409, "Reopen this finding before making changes.")
    now = _utc()
    observation_changed = values["observation"] != (old["observation"] if old else "")
    if observation_changed:
        operation_values["observation_at"] = now if values["observation"] else ""
    values.update(updated_by=user["id"], updated_at=now, validated_revision=verified_revision)
    if old:
        values["revision"] = old["revision"] + 1
        setters = ",".join(k + "=?" for k in values)
        updated = conn.execute(f"UPDATE records SET {setters} WHERE id=? AND case_id=? AND revision=?",
                               (*values.values(), record_id, case_id, old["revision"]))
        if updated.rowcount != 1:
            raise DomainError(409, "The record changed. Reload the latest revision.")
        action = "record.updated"
    else:
        record_id = _id(PREFIX[values["kind"]])
        values.update(id=record_id, case_id=case_id, created_by=user["id"], created_at=now, revision=1)
        columns = ",".join(values)
        slots = ",".join("?" for _ in values)
        conn.execute(f"INSERT INTO records({columns}) VALUES({slots})", tuple(values.values()))
        action = "record.created"
    if operation_changed or observation_changed:
        save_meta(conn,case_id,record_id,operation_values)
    log(conn, user, case_id, action, f"{record_id} · {values['title']} · r{values['revision']}")
    return _record(conn, case_id, record_id)


def add_evidence(conn, user, case_id, data):
    require_access(conn, user, case_id, write=True)
    _body(data)
    name = _text(data.get("name"), 180, "file name", True)
    if any(ord(c) < 32 or ord(c) == 127 for c in name) or any(c in name for c in ('/', '\\')):
        raise DomainError(400, "Supply a file name without path or control characters.")
    raw = data.get("content_base64")
    if not isinstance(raw, str) or len(raw) > 4 * ((MAX_EVIDENCE + 2) // 3):
        raise DomainError(400, "Evidence must be a base64 file of at most 8 MiB.")
    try:
        content = base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise DomainError(400, "Invalid base64 evidence.") from exc
    if len(content) > MAX_EVIDENCE:
        raise DomainError(400, "Evidence exceeds 8 MiB.")
    linked = data.get("record_id")
    if linked is not None:
        linked = _text(linked, 100, "record id") or None
    if linked:
        _record(conn, case_id, linked)
    meta = {"id": _id("EV"), "case_id": case_id, "record_id": linked, "name": name,
            "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
            "created_at": _utc(), "actor": user["username"]}
    conn.execute(f"INSERT INTO evidence({PUBLIC_EVIDENCE},content) VALUES(?,?,?,?,?,?,?,?,?)",
                 (*meta.values(), content))
    log(conn, user, case_id, "evidence.added", f"{meta['id']} · {name} · {meta['sha256']}", evidence=meta)
    return meta


def _evidence_commitment(meta):
    """Bind every public metadata field, including the original size and content digest."""
    try:
        encoded = json.dumps([meta[k] for k in PUBLIC_EVIDENCE.split(",")], ensure_ascii=True,
                             separators=(",", ":"), allow_nan=False).encode("ascii")
    except (ValueError, TypeError) as exc:
        raise DomainError(409, "Evidence metadata is corrupt.") from exc
    return hashlib.sha256(encoded).hexdigest()


def verify_evidence_inventory(conn, case_id=None):
    """Check both directions: every ingest is present and every file matches its ingest."""
    scope = " AND a.case_id=?" if case_id is not None else ""
    args = (case_id,) if case_id is not None else ()
    missing = conn.execute("""SELECT 1 FROM audit a LEFT JOIN evidence e
        ON e.case_id=a.case_id AND e.id=a.evidence_id WHERE a.evidence_id IS NOT NULL
        AND e.id IS NULL""" + scope + " LIMIT 1", args).fetchone()
    if missing:
        raise DomainError(409, "An original evidence file is missing.")
    projection = ",".join("e." + col for col in PUBLIC_EVIDENCE.split(","))
    where = " WHERE e.case_id=?" if case_id is not None else ""
    cursor = conn.execute(f"""SELECT {projection},typeof(e.content) AS storage_type,a.evidence_commitment FROM evidence e LEFT JOIN audit a
        ON a.case_id=e.case_id AND a.evidence_id=e.id""" + where, args)
    # Recovery verifies a defensive copy using a connection with tuple rows.
    columns = [field[0] for field in cursor.description]
    for values in cursor:
        row = dict(zip(columns, values))
        if row["storage_type"] != "blob" or row["evidence_commitment"] != _evidence_commitment(row):
            raise DomainError(409, "Evidence does not match its original ingest receipt.")


def _verified_evidence(conn, case_id, evidence_id, record_id=None):
    row = conn.execute(f"SELECT {PUBLIC_EVIDENCE},content FROM evidence WHERE case_id=? AND id=?",
                       (case_id, evidence_id)).fetchone()
    if row is None or (record_id and row["record_id"] != record_id):
        raise DomainError(404, "Evidence unavailable for this record.")
    meta = dict(row)
    content = meta.pop("content")
    receipt = conn.execute("SELECT evidence_commitment FROM audit WHERE case_id=? AND evidence_id=?",
                           (case_id, evidence_id)).fetchone()
    if receipt is None or receipt[0] != _evidence_commitment(meta):
        raise DomainError(409, "Evidence integrity verification failed against its ingest receipt.")
    if not isinstance(content, bytes) or len(content) != meta["size"] or hashlib.sha256(content).hexdigest() != meta["sha256"]:
        raise DomainError(409, "Evidence integrity verification failed.")
    return meta, content


def evidence_bytes(conn, user, case_id, evidence_id):
    require_access(conn, user, case_id)
    return _verified_evidence(conn, case_id, evidence_id)


def review(conn, user, case_id, record_id, data):
    require_access(conn, user, case_id, write=True)
    _body(data)
    record = _record(conn, case_id, record_id)
    _version(data, record)
    if record["kind"] != "finding" or record["status"] in CLOSED:
        raise DomainError(409, "Select an open finding for validation.")
    if user["id"] in (record["created_by"], record["updated_by"]):
        raise DomainError(403, "Assign this validation to an independent reviewer.")
    result = _enum(data.get("result"), ("planned", "pass", "fail"), "review result")
    revision = record["revision"]
    plan = conn.execute("""SELECT id FROM reviews WHERE case_id=? AND record_id=? AND revision=?
           AND reviewer_id=? AND result='planned'""", (case_id, record_id, revision, user["id"])).fetchone()
    detail = f"{record_id} · {record['title']} · r{revision}"
    if result == "planned":
        if plan:
            raise DomainError(409, "You already have a review open for this revision.")
        expected = _text(data.get("expected", ""), 4000, "expected result", True)
        conn.execute("""INSERT INTO reviews(case_id,record_id,revision,reviewer_id,reviewer,result,expected,started_at)
            VALUES(?,?,?,?,?,?,?,?)""", (case_id, record_id, revision, user["id"], user["username"], result, expected, _utc()))
        log(conn, user, case_id, "review.planned", detail)
    else:
        if not plan:
            raise DomainError(409, "Open a review on the current revision before recording its result.")
        evidence_id = _text(data.get("evidence_id"), 100, "evidence id", True)
        _verified_evidence(conn, case_id, evidence_id, record_id)
        observed = _text(data.get("observed", ""), 4000, "observed result", True)
        completion = log(conn, user, case_id, "review." + result, detail)
        conn.execute("UPDATE reviews SET result=?,observed=?,evidence_id=?,finished_at=?,completion_event=? WHERE id=?",
                     (result, observed, evidence_id, _utc(), completion, plan["id"]))
    return get_record(conn, user, case_id, record_id)


def recover_review(conn, user, case_id, record_id, data):
    from operations import _staff
    case = require_access(conn, user, case_id, write=True)
    record = _record(conn,case_id,record_id)
    _version(data,record)
    if record["kind"] != "finding" or record["status"] in CLOSED:
        raise DomainError(409,"Choose an open finding.")
    review_id = data.get("review_id")
    if type(review_id) is not int or review_id <= 0:
        raise DomainError(400,"Choose a pending review.")
    plan = conn.execute("""SELECT * FROM reviews WHERE case_id=? AND record_id=? AND id=? AND result='planned'""",
                       (case_id,record_id,review_id)).fetchone()
    if plan is None:
        raise DomainError(409,"The plan was already completed or cancelled.")
    action = _enum(data.get("action"),("cancel","reassign"),"review action")
    manages = user["role"] == "admin" or user["id"] == case["owner_id"]
    if not manages and (action == "reassign" or user["id"] != plan["reviewer_id"]):
        raise DomainError(403,"Only the engagement owner or an administrator can manage another operator's plan.")
    reason = _text(data.get("reason"),500,"recovery reason",True)
    target = None
    if action == "reassign":
        target = _staff(conn,case_id,data.get("assignee_id"),mutating=True)
        if target["id"] in (record["created_by"],record["updated_by"],plan["reviewer_id"]):
            raise DomainError(409,"Select a different independent reviewer.")
        if conn.execute("""SELECT 1 FROM reviews WHERE case_id=? AND record_id=? AND revision=?
            AND reviewer_id=? AND result='planned'""",(case_id,record_id,record["revision"],target["id"])).fetchone():
            raise DomainError(409,"This reviewer already has an open plan on this revision.")
    event = log(conn,user,case_id,"review.cancelled",f"{record_id} · {plan['reviewer']} · r{plan['revision']} · {reason}")
    conn.execute("""UPDATE reviews SET result='cancelled',observed=?,finished_at=?,completion_event=? WHERE id=?""",
                 (reason,_utc(),event,review_id))
    if target:
        conn.execute("""INSERT INTO reviews(case_id,record_id,revision,reviewer_id,reviewer,result,expected,started_at)
                        VALUES(?,?,?,?,?,'planned',?,?)""",
                     (case_id,record_id,record["revision"],target["id"],target["username"],plan["expected"],_utc()))
        log(conn,user,case_id,"review.reassigned",f"{record_id} · {target['username']} · r{record['revision']}")
    return get_record(conn,user,case_id,record_id)


def _arg(params, key, default=""):
    value = params.get(key, default)
    if isinstance(value, list):
        if len(value) != 1:
            raise DomainError(400, f"Use one value for {key}.")
        value = value[0]
    return value


def _limit(params):
    value = _arg(params, "limit", "30")
    if type(value) not in (str, int) or not re.fullmatch("[0-9]{1,3}", str(value)):
        raise DomainError(400, "Page limit must be between 1 and 100.")
    limit = int(value)
    if not 1 <= limit <= 100:
        raise DomainError(400, "Page limit must be between 1 and 100.")
    return limit


def _cursor_key(conn):
    return conn.execute("SELECT value FROM domain_settings WHERE name='cursor_key'").fetchone()[0]


def _token(conn, scope, position):
    payload = json.dumps([scope, position], separators=(",", ":")).encode()
    signed = hmac.digest(_cursor_key(conn), payload, "sha256") + payload
    return base64.urlsafe_b64encode(signed).decode().rstrip("=")


def _position(conn, cursor, scope, columns):
    if not isinstance(cursor, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,1200}", cursor):
        raise DomainError(400, "Invalid page cursor.")
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        signature, payload = raw[:32], raw[32:]
        if not hmac.compare_digest(signature, hmac.digest(_cursor_key(conn), payload, "sha256")):
            raise ValueError()
        binding, pos = json.loads(payload)
        if binding != scope or not isinstance(pos, list) or len(pos) != len(columns):
            raise ValueError()
        return pos
    except (ValueError, TypeError, UnicodeError) as exc:
        raise DomainError(400, "Invalid page cursor for the selected engagement and filters.") from exc


def _page(conn, case_id, params, table, projection, order, clauses, values):
    # All SQL identifiers, projections and clauses here originate from fixed constants.
    limit = _limit(params)
    where = "case_id=?" + "".join(" AND " + clause for clause in clauses)
    args = [case_id, *values]
    total = conn.execute(f"SELECT count(*) FROM {table} WHERE {where}", args).fetchone()[0]
    scope = hashlib.sha256(json.dumps([table, order, where, args], ensure_ascii=True).encode()).hexdigest()
    cursor = _arg(params, "cursor")
    before = _arg(params, "before")
    if before and cursor:
        raise DomainError(400,"Use one paging direction.")
    if before or cursor:
        pos = _position(conn, before or cursor, scope, order)
        keys = ",".join(order)
        marks = ",".join("?" for _ in order)
        comparison = ">" if before else "<"
        where += f" AND ({keys}) {comparison} ({marks})"
        args.extend(pos)
    direction = " ASC" if before else " DESC"
    sort = ",".join(k + direction for k in order)
    rows = _rows(conn, f"SELECT {projection} FROM {table} WHERE {where} ORDER BY {sort} LIMIT ?",
                 (*args, limit + 1))
    extra = len(rows) > limit
    if extra:
        rows.pop()
    if before:
        rows.reverse()
    following = _token(conn,scope,[rows[-1][k] for k in order]) if rows and (before or extra) else None
    previous = _token(conn,scope,[rows[0][k] for k in order]) if rows and (cursor or before and extra) else None
    return {"items": rows, "next_cursor": following, "previous_cursor": previous, "total": total}


def _search(params, fields, clauses, args):
    term = _text(_arg(params, "q"), 300, "search")
    if not term:
        return
    # instr treats user text (including % and _) literally.
    clauses.append("(" + " OR ".join(f"instr(lower({field}),lower(?))>0" for field in fields) + ")")
    args.extend([term] * len(fields))


def list_records(conn, user, case_id, params):
    require_access(conn, user, case_id)
    clauses, args = [], []
    active = _arg(params, "active")
    if active:
        if active not in ("0", "1"):
            raise DomainError(400, "Use 1 or 0 for the active filter.")
        if active == "1":
            clauses.append(OPEN_SQL)
    for key, options in (("kind", KINDS), ("team", TEAMS), ("severity", SEVERITIES), ("status", STATUSES)):
        value = _arg(params, key)
        if value:
            clauses.append(key + "=?")
            args.append(_enum(value, options, key))
    _search(params, ("id", "title", "team", "owner", "details", "impact", "observation",
                     "unknowns", "source", "next_update", "linked_id"), clauses, args)
    assigned = _arg(params,"assignee")
    if assigned:
        if assigned == "me":
            assigned = str(user["id"])
        if not isinstance(assigned,str) or not re.fullmatch(r"[1-9][0-9]{0,11}",assigned):
            raise DomainError(400,"Choose a valid assignee filter.")
        clauses.append("id IN (SELECT record_id FROM record_operations WHERE case_id=? AND assignee_id=?)")
        args.extend((case_id,int(assigned)))
    sort = _arg(params,"sort","updated")
    _enum(sort,("updated","title"),"sort order")
    order = ("title","id") if sort == "title" else ("updated_at","id")
    result = _page(conn,case_id,params,"records","*",order,clauses,args)
    if result["items"]:
        ids = [row["id"] for row in result["items"]]
        marks = ",".join("?" for _ in ids)
        operators = _rows(conn,f"""SELECT o.record_id,o.assignee_id,u.username AS assignee,o.due_at,o.blocked_reason
            FROM record_operations o LEFT JOIN users u ON u.id=o.assignee_id
            WHERE o.case_id=? AND o.record_id IN ({marks})""",(case_id,*ids))
        metadata = {op.pop("record_id"):op for op in operators}
        for row in result["items"]:
            row.update(metadata.get(row["id"],{}))
    return result


def audit_page(conn, user, case_id, params):
    require_access(conn, user, case_id)
    clauses, args = [], []
    _search(params, ("actor", "action", "detail"), clauses, args)
    for field in ("actor","action"):
        value = _text(_arg(params,field),100,field)
        if value:
            clauses.append(field+"=? COLLATE NOCASE")
            args.append(value)
    for key,operator in (("since",">="),("until","<")):
        value = _arg(params,key)
        if value:
            if not isinstance(value,str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}",value):
                raise DomainError(400,"Use an audit date in YYYY-MM-DD format.")
            try:
                datetime.strptime(value,"%Y-%m-%d")
            except ValueError as err:
                raise DomainError(400,"Choose a valid audit date.") from err
            clauses.append("created_at"+operator+"?")
            args.append(value+"T00:00:00.000000Z")
    result = _page(conn,case_id,params,"audit","*",("id",),clauses,args)
    for row in result["items"]:
        match = re.match(r"^(?:FND|INC|TSK|INT|RUL|HOF)-[a-f0-9]{16}(?= · )",row["detail"])
        row["record_id"] = match.group() if match and row["action"].startswith(("record.","review.")) else None
    return result


def evidence_page(conn, user, case_id, params):
    require_access(conn, user, case_id)
    clauses, args = [], []
    linked = _arg(params, "record_id")
    if linked:
        _record(conn, case_id, _text(linked, 100, "record id", True))
        clauses.append("record_id=?")
        args.append(linked)
    _search(params, ("id", "record_id", "name", "sha256", "actor"), clauses, args)
    return _page(conn, case_id, params, "evidence", PUBLIC_EVIDENCE, ("created_at", "id"), clauses, args)


def snapshot(conn, user, case_id):
    case = require_access(conn, user, case_id)
    counts = {"records": 0, "open_findings": 0, "open_incidents": 0, "open_tasks": 0,
              "by_kind": dict.fromkeys(KINDS, 0), "by_severity": dict.fromkeys(SEVERITIES, 0),
              "by_team": dict.fromkeys(TEAMS, 0), "by_status": dict.fromkeys(STATUSES, 0)}
    grouped = conn.execute("""SELECT kind,team,severity,status,count(*) AS n FROM records
        WHERE case_id=? GROUP BY kind,team,severity,status""", (case_id,))
    for row in grouped:
        for key in ("kind", "severity", "team", "status"):
            counts["by_" + key][row[key]] += row["n"]
        counts["records"] += row["n"]
        if row["status"] not in CLOSED and row["kind"] in ("finding", "incident", "task"):
            counts["open_" + row["kind"] + "s"] += row["n"]
    counts["evidence"] = conn.execute("SELECT count(*) FROM evidence WHERE case_id=?", (case_id,)).fetchone()[0]
    recent = _rows(conn, "SELECT * FROM records WHERE case_id=? ORDER BY updated_at DESC,id DESC LIMIT 8", (case_id,))
    priority_sql = f"SELECT * FROM records WHERE case_id=? AND {OPEN_SQL}"
    priority_order = f" ORDER BY {PRIORITY},updated_at DESC,id DESC"
    priority = _rows(conn, priority_sql + priority_order + " LIMIT 5", (case_id,))
    incidents = _rows(conn, priority_sql + " AND kind='incident'" + priority_order + " LIMIT 5", (case_id,))
    from operations import record_meta
    for incident in incidents:
        incident["operations"] = record_meta(conn,case_id,incident["id"])
    return {"case": case, "counts": counts, "recent_records": recent, "priority": priority,
            "recent_audit": _rows(conn, "SELECT * FROM audit WHERE case_id=? ORDER BY id DESC LIMIT 8", (case_id,)),
            "evidence": _evidence_list(conn, case_id), "active_incident": incidents[0] if incidents else None,
            "active_incidents": incidents}


def seed_case(conn, user):
    """Create the optional fictional training engagement using normal domain operations."""
    case = create_case(conn, user, {
        "title": "Northline • Identity assurance",
        "summary": "Fictional internal exercise covering privileged access monitoring and identity control assurance."})
    cid = case["id"]
    def record(kind, title, team, severity, **other):
        return save_record(conn, user, cid, {"title": title, "kind": kind, "team": team,
            "severity": severity, **other})

    finding = record("finding", "Privileged role changes bypass alert routing", "RedZro", "high",
                     owner="Mira Chen", status="in_review",
                     observation="A simulated directory role assignment reached the audit stream but missed the duty queue.",
                     source="Synthetic identity audit capture", details="Confirm that changes to privileged roles reach the duty analyst.")
    incident = record("incident", "Privileged sign-in alerts delayed", "BlueZro", "high", owner="Alex Rivera",
                      status="in_progress", linked_id=finding["id"],
                      impact="Duty analysts have delayed visibility into privileged sign-ins in the training tenant.",
                      observation="The identity provider recorded all six synthetic sign-ins. Two alerts arrived late.",
                      unknowns="The team is checking whether the delay affected the fallback notification channel.",
                      next_update="At the next shift change", details="Identity operations owns the routing repair.")
    record("task", "Reconcile identity events with the duty queue", "BlueZro", "high", owner="Sam Okafor",
           linked_id=incident["id"], status="in_progress", details="Compare the six captured event IDs with the delivery receipts.")
    record("task", "Review the revised routing policy", "PurpleZro", "medium", owner="Noor Patel",
           linked_id=finding["id"], details="Independently check that each control event reaches the designated owner.")
    record("rule", "Privileged role assignment signal", "BlueZro", "medium", owner="Alex Rivera",
           status="in_review", linked_id=finding["id"], details="Draft control for alerting on approved training role changes.")
    record("intel", "Identity provider timing advisory", "BlueZro", "info", owner="Mira Chen",
           source="Fictional Northline service bulletin NL-17", details="The training bulletin lists normal delivery windows.")
    record("handoff", "Identity operations shift handoff", "BlueZro", "medium", owner="Alex Rivera",
           linked_id=incident["id"], details="Afternoon shift has the verified event list and outstanding delivery question.")
    record("finding", "Service account owner absent from access register", "RedZro", "medium",
           owner="Eli Morgan", observation="The training inventory has one active account without a named backup owner.")
    record("task", "Document the on-call escalation owner", "BlueZro", "low", owner="Jordan Mills",
           status="resolved", linked_id=incident["id"], details="The on-call rotation owner acknowledged the handoff.")
    sample = json.dumps({"fixture": "synthetic", "control": "privileged-sign-in-routing",
                         "identity_events": 6, "delayed_alerts": 2}, indent=2).encode()
    add_evidence(conn, user, cid, {"name": "identity-audit-sample.json", "record_id": finding["id"],
                                  "content_base64": base64.b64encode(sample).decode()})
    return case
