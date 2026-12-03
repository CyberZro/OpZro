"""OpZro's loopback-only HTTP service and local operator CLI."""
import argparse
from contextlib import closing, contextmanager
from dataclasses import dataclass
import getpass
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import stat
import tempfile
import sys
import threading
import time
from urllib.parse import parse_qs, quote, unquote, urlsplit

import domain
import exchange
import operations


DB_NAME = "opzro.sqlite3"
STATIC = Path(__file__).resolve().parent / "static"
AUTH_COOKIE = "opzro_session"
SESSION_SECONDS = 8 * 3600
BODY_LIMIT = 6 * 1024 * 1024
LOGIN_WINDOW = 300
PASSWORD_WORKERS = threading.BoundedSemaphore(4)
USER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,95}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".ico": "image/x-icon",
    ".png": "image/png", ".woff2": "font/woff2", ".webp": "image/webp",
}

ACCOUNT_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
    password_hash BLOB NOT NULL, salt BLOB NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1))
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS session_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS login_limits (
    bucket TEXT PRIMARY KEY, started_at INTEGER NOT NULL, attempts INTEGER NOT NULL
);
"""


def fail(status, message):
    raise domain.DomainError(status, message)


def connect(path):
    db = sqlite3.connect(path, timeout=8, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


@contextmanager
def transaction(db, write=False):
    db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def init_accounts(db):
    db.executescript(ACCOUNT_SCHEMA)


def initialize(path):
    """Initialize a new database at path. Refuse to overwrite an existing file."""
    path = Path(path)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    try:
        with closing(connect(path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            init_accounts(db)
            domain.init_schema(db)
            exchange.init_schema(db)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def password_hash(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1,
                          dklen=32, maxmem=64 * 1024**2)


def new_verifier(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 512:
        fail(400, "The account password must contain 12–512 characters.")
    salt = secrets.token_bytes(16)
    return password_hash(password, salt), salt


def reset_password(db, username, password):
    verifier, salt = new_verifier(password)
    row = db.execute("UPDATE users SET password_hash=?,salt=?,disabled=0 WHERE username=? RETURNING id",
                     (verifier, salt, username)).fetchone()
    if row is None:
        fail(404, "No such account.")
    db.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))


def disable_user(db, username):
    row = db.execute("SELECT id,role,disabled FROM users WHERE username=?", (username,)).fetchone()
    if row is None:
        fail(404, "No such account.")
    if not row["disabled"] and row["role"] == "admin":
        another = db.execute("SELECT 1 FROM users WHERE role='admin' AND disabled=0 AND id<>? LIMIT 1",
                             (row["id"],)).fetchone()
        if another is None:
            fail(409, "At least one active administrator is required.")
    db.execute("UPDATE users SET disabled=1 WHERE id=?", (row["id"],))
    db.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))


def add_user(db, username, password, role):
    if not isinstance(username, str) or not USER_NAME.fullmatch(username):
        fail(400, "Use 1–96 letters, digits, dots, hyphens, @ or underscores for the account name.")
    if role not in ("admin", "analyst", "viewer"):
        fail(400, "Unknown account role.")
    verifier, salt = new_verifier(password)
    try:
        row = db.execute("INSERT INTO users(username,role,password_hash,salt) VALUES(?,?,?,?) RETURNING id",
                         (username, role, verifier, salt)).fetchone()
    except sqlite3.IntegrityError:
        fail(409, "That account already exists.")
    return {"id": row["id"], "username": username, "role": role}


def stamp():
    return int(time.time())


def reserve_login(db, username):
    now = stamp()
    personal = "user:" + hashlib.sha256(username.lower().encode()).hexdigest()
    with transaction(db, write=True):
        db.execute("DELETE FROM login_limits WHERE started_at<=?", (now - LOGIN_WINDOW,))
        for bucket, limit in [("local", 80), (personal, 10)]:
            row = db.execute("SELECT attempts FROM login_limits WHERE bucket=?", (bucket,)).fetchone()
            if row and row[0] >= limit:
                fail(429, "Too many sign-in attempts. Try again in five minutes.")
            db.execute("""INSERT INTO login_limits VALUES(?,?,1) ON CONFLICT(bucket)
                          DO UPDATE SET attempts=attempts+1""", (bucket, now))
    return personal


def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def login(db, data, previous_token=None):
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not USER_NAME.fullmatch(username) or not isinstance(password, str) or len(password) > 512:
        fail(401, "Invalid account name or password.")
    personal = reserve_login(db, username)
    row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not PASSWORD_WORKERS.acquire(blocking=False):
        fail(429, "Sign-in is busy. Try again shortly.")
    try:
        candidate = password_hash(password, row["salt"] if row else bytes(16))
    finally:
        PASSWORD_WORKERS.release()
    if not hmac.compare_digest(candidate, row["password_hash"] if row else bytes(32)) or not row or row["disabled"]:
        fail(401, "Invalid account name or password.")
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with transaction(db, write=True):
        now = stamp()
        current = db.execute("SELECT password_hash FROM users WHERE id=? AND disabled=0", (row["id"],)).fetchone()
        if not current or not hmac.compare_digest(current[0], candidate):
            fail(401, "Account credentials changed. Sign in again.")
        db.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
        if previous_token:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (previous_token,))
        db.execute("DELETE FROM login_limits WHERE bucket=?", (personal,))
        db.execute("UPDATE login_limits SET attempts=max(0,attempts-1) WHERE bucket='local'")
        db.execute("INSERT INTO sessions VALUES(?,?,?,?)",
                   (token_hash(token), row["id"], csrf, now + SESSION_SECONDS))
    return token, {"id": row["id"], "username": row["username"], "role": row["role"]}, csrf


def identity(db, digest):
    row = db.execute("""SELECT u.id,u.username,u.role,s.csrf FROM sessions s
                        JOIN users u ON u.id=s.user_id WHERE u.disabled=0 AND s.token_hash=? AND s.expires_at>?""",
                     (digest, stamp())).fetchone()
    if not row:
        fail(401, "Sign in to continue.")
    return {k: row[k] for k in ("id", "username", "role")}, row["csrf"]


@dataclass
class Reply:
    value: object
    status: int = 200
    content_type: str = "application/json; charset=utf-8"
    filename: str | None = None
    cookie: str | None = None


def session_cookie(token, seconds):
    return f"{AUTH_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={seconds}"


class Service(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, db_path):
        self.db_path = Path(db_path)
        self.request_slots = threading.BoundedSemaphore(32)
        super().__init__(address, Handler)

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(12)
        return conn, address

    def process_request(self, request, address):
        if not self.request_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.request_slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.request_slots.release()


def make_server(db_path, port=0):
    existing_database(Path(db_path))
    with closing(connect(db_path)) as db:
        if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
            fail(500, "The database filesystem must support SQLite WAL.")
    return Service(("127.0.0.1", port), db_path)


class Handler(BaseHTTPRequestHandler):
    server_version = "OpZro"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Query strings, case identifiers and user-entered values stay out of access logs.
        pass

    def only_header(self, name):
        values = self.headers.get_all(name, [])
        if len(values) > 1:
            fail(400, "Ambiguous request headers.")
        return values[0] if values else ""

    def check_request(self):
        authority = self.only_header("Host")
        port = self.server.server_port
        valid = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            valid.update(("localhost", "127.0.0.1"))
        if authority not in valid:
            fail(403, "Invalid local host.")
        if self.command not in ("GET", "HEAD"):
            if self.only_header("Origin") != f"http://{authority}":
                fail(403, "A matching local origin is required.")

    def digest(self):
        tokens = [part.partition("=")[2] for segment in self.headers.get_all("Cookie", [])
                  for part in (item.strip() for item in segment.split(";"))
                  if part.partition("=")[0] == AUTH_COOKIE]
        if len(tokens) == 1 and TOKEN.fullmatch(tokens[0]):
            return token_hash(tokens[0])
        return None

    def json_body(self, limit=BODY_LIMIT):
        if self.only_header("Transfer-Encoding"):
            fail(400, "Unsupported request framing.")
        length = self.only_header("Content-Length")
        if not re.fullmatch(r"[0-9]{1,12}", length):
            fail(411, "A content length is required.")
        length = int(length)
        if length > limit:
            fail(413, "The request exceeds the size limit.")
        if length == 0:
            return {}
        if self.only_header("Content-Type").partition(";")[0].strip().lower() != "application/json":
            fail(415, "Send a JSON request body.")
        raw = self.rfile.read(length)
        if len(raw) < length:
            fail(400, "Incomplete request body.")
        def object_pairs(pairs):
            result = {}
            for key, item in pairs:
                if key in result:
                    fail(400, "Duplicate JSON object key.")
                result[key] = item
            return result
        try:
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                              parse_constant=lambda _: fail(400, "Invalid JSON number."))
            # SQLite text columns and response encoders require valid Unicode scalars.
            json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (UnicodeError, ValueError, RecursionError):
            fail(400, "The body must contain valid UTF-8 JSON.")
        if not isinstance(data, dict):
            fail(400, "Expected a JSON object.")
        return data

    def dispatch(self):
        self.check_request()
        if not self.path.startswith("/") or self.path.startswith("//") or len(self.path) > 8192:
            fail(400, "Invalid request target.")
        parts = urlsplit(self.path)
        if parts.netloc or parts.scheme or parts.fragment:
            fail(400, "Invalid request target.")
        try:
            path = unquote(parts.path, encoding="utf-8", errors="strict")
            query = parse_qs(parts.query, keep_blank_values=True, max_num_fields=24,
                             errors="strict")
        except (ValueError, UnicodeError):
            fail(400, "Invalid request target.")
        if any(len(v) != 1 for v in query.values()) or any(ord(ch) < 32 for ch in path):
            fail(400, "Invalid request target.")
        params = {k: v[0] for k, v in query.items()}
        if not path.startswith("/api/"):
            return self.static(path)
        method = self.command
        if method == "HEAD":
            fail(405, "Method unavailable.")
        digest = self.digest()
        with closing(connect(self.server.db_path)) as db:
            if path == "/api/health" and method == "GET":
                db.execute("SELECT 1 FROM case_policy LIMIT 1").fetchone()
                return Reply({"status":"ready"})
            if path == "/api/login" and method == "POST":
                token, user, csrf = login(db, self.json_body(limit=4096), digest)
                with transaction(db):
                    result = {"user": user, "csrf": csrf, "cases": domain.cases_for(db, user)}
                return Reply(result, cookie=session_cookie(token, SESSION_SECONDS))
            data = {}
            if method != "GET":
                # Authenticate before reading a potentially large upload. Repeat all
                # checks in the transaction after the client finishes sending bytes.
                _, csrf = identity(db, digest)
                if not hmac.compare_digest(self.only_header("X-CSRF-Token").encode(), csrf.encode()):
                    fail(403, "Invalid request verification token.")
                upload = method == "POST" and re.fullmatch(r"/api/cases/[^/]+/evidence",path)
                data = self.json_body(limit=12 * 1024 * 1024 if upload else BODY_LIMIT)
            route = path.split("/")[2:]
            return self.authenticated(db, digest, route, params, data)

    def static(self, path):
        if self.command not in ("GET", "HEAD"):
            fail(405, "Method unavailable.")
        parts = path[1:].split("/") if path != "/" else ["index.html"]
        if any(not re.fullmatch(r"[A-Za-z0-9][\w.-]*", p, flags=re.ASCII) for p in parts):
            fail(404, "File unavailable.")
        file = STATIC.joinpath(*parts)
        if file.suffix not in CONTENT_TYPES or not file.resolve().is_relative_to(STATIC) or not file.is_file():
            fail(404, "File unavailable.")
        return Reply(file.read_bytes(), content_type=CONTENT_TYPES[file.suffix])

    def authenticated(self, db, digest, route, params, data):
        method = self.command
        writing = method != "GET"
        download = None
        with transaction(db, write=writing):
            user, csrf = identity(db, digest)
            if writing and not hmac.compare_digest(self.only_header("X-CSRF-Token").encode(), csrf.encode()):
                fail(403, "Invalid request verification token.")
            if route == ["session"] and not writing:
                return Reply({"user": user, "csrf": csrf, "cases": domain.cases_for(db, user)})
            if route == ["logout"] and method == "POST":
                db.execute("DELETE FROM sessions WHERE token_hash=?", (digest,))
                return Reply({"ok": True}, cookie=session_cookie("", 0))
            if route == ["cases"]:
                if method == "GET":
                    return Reply(domain.cases_for(db, user))
                if method == "POST":
                    return Reply(domain.create_case(db, user, data), 201)
            if len(route) < 2 or route[0] != "cases" or not route[1]:
                fail(404, "Resource unavailable.")
            cid, sub = route[1], route[2:]
            domain.require_access(db, user, cid, write=writing)
            if method == "GET" and len(sub) == 2 and sub[0] in ("exports", "evidence"):
                operations.require_capability(db,user,cid,"viewer_exports")
                if sub[0] == "exports":
                    name, mime, content = exchange.export_case(db, user, cid, sub[1], params.get("record_id"))
                    description = sub[1] + (f" / {params['record_id']}" if params.get("record_id") else "")
                else:
                    meta, content = domain.evidence_bytes(db, user, cid, sub[1])
                    name, mime, description = meta["name"], "application/octet-stream", sub[1]
                download = Reply(content, content_type=mime, filename=name)
            else:
                return self.case_action(db, user, cid, sub, method, params, data)
        # Rendering and complete byte verification use one stable WAL read snapshot.
        # Authorize release and append its audit atomically after hashing/serialization.
        with transaction(db, write=True):
            user, _ = identity(db, digest)
            operations.require_capability(db,user,cid,"viewer_exports")
            domain.log(db, user, cid, "export.download" if sub[0] == "exports" else "evidence.download", description)
        return download

    def case_action(self, db, user, cid, sub, method, params, data):
        if not sub and method == "GET":
            return Reply(domain.snapshot(db, user, cid))
        if sub == ["review-queue"] and method == "GET":
            mine = params.get("mine") == "1"
            return Reply(domain._rows(db, """SELECT r.id,r.title,p.reviewer,p.started_at,p.revision
                FROM reviews p JOIN records r ON r.case_id=p.case_id AND r.id=p.record_id AND r.revision=p.revision
                WHERE p.case_id=? AND p.result='planned' AND r.status NOT IN ('closed','resolved')
                AND (?=0 OR p.reviewer_id=?) ORDER BY p.started_at,p.id LIMIT 25""",(cid,mine,user["id"])))
        if sub == ["task-board"] and method == "GET":
            filters = {key: params[key] for key in ("team","assignee") if key in params}
            return Reply({status:domain.list_records(db,user,cid,dict(filters,kind="task",status=status,limit="5"))
                          for status in domain.STATUSES})
        if sub == ["staff"] and method == "GET":
            return Reply(operations.staff(db,user,cid))
        if sub == ["settings"]:
            if method == "GET":
                return Reply(operations.settings(db,user,cid,params.get("q","")))
            if method == "PATCH":
                return Reply(operations.manage(db,user,cid,data))
        if sub == ["records"]:
            if method == "GET":
                return Reply(domain.list_records(db, user, cid, params))
            if method == "POST":
                return Reply(domain.save_record(db, user, cid, data), 201)
        if len(sub) >= 2 and sub[0] == "records":
            rid = sub[1]
            if len(sub) == 2:
                if method == "GET":
                    return Reply(domain.get_record(db, user, cid, rid))
                if method == "PATCH":
                    return Reply(domain.save_record(db, user, cid, data, rid))
            if sub[2:] == ["review", "recovery"] and method == "POST":
                return Reply(domain.recover_review(db,user,cid,rid,data))
            if sub[2:] == ["review"] and method == "POST":
                return Reply(domain.review(db, user, cid, rid, data))
        if sub == ["evidence"] and method == "GET":
            return Reply(domain.evidence_page(db, user, cid, params))
        if sub == ["evidence"] and method == "POST":
            if "data" in data:
                if "content_base64" in data:
                    fail(400, "Specify evidence bytes once.")
                data["content_base64"] = data.pop("data")
            return Reply(domain.add_evidence(db, user, cid, data), 201)
        if sub == ["audit"] and method == "GET":
            return Reply(domain.audit_page(db, user, cid, params))
        if sub == ["imports", "preview"] and method == "POST":
            return Reply(exchange.preview_import(db, user, cid, data))
        if sub == ["imports", "commit"] and method == "POST":
            return Reply(exchange.commit_import(db, user, cid, data))
        if sub == ["brief"]:
            if method == "GET":
                operations.require_capability(db,user,cid,"viewer_brief")
                return Reply(exchange.get_brief(db, user, cid))
            if method == "PUT":
                return Reply(exchange.save_brief(db, user, cid, data))
        if sub == ["brief", "verify"] and method == "POST":
            return Reply(exchange.verify_brief(db, user, cid, data))
        fail(404, "Resource unavailable.")

    def run_request(self):
        try:
            try:
                result = self.dispatch()
                content = result.value if isinstance(result.value, bytes) else json.dumps(
                    result.value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
            except domain.DomainError as err:
                result = Reply(None, err.status)
                content = json.dumps({"error": err.message}).encode()
            except (TimeoutError, ConnectionError):
                return
            except Exception as err:
                # Preserve a diagnostic without logging credentials or case material.
                print(f"OpZro request error ({type(err).__name__})", file=sys.stderr)
                result = Reply(None, 500)
                content = b'{"error":"The request could not be completed."}'
            self.send_response(result.status)
            self.send_header("Content-Type", result.content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; "
                             "style-src 'self'; img-src 'self'; connect-src 'self'; "
                             "frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            if result.filename:
                self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" +
                                 quote(str(result.filename), safe=""))
            if result.cookie:
                self.send_header("Set-Cookie", result.cookie)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(content)
        except (BrokenPipeError, ConnectionError, TimeoutError):
            pass

    do_GET = do_HEAD = do_POST = do_PATCH = do_PUT = do_DELETE = run_request


def directory(path, create=False):
    path = Path(path).expanduser().absolute()
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        fail(400, "The data directory must be a private directory owned by the current OS user (mode 0700).")
    return path


def existing_database(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        fail(400, "The database must be a private regular file owned by the current OS user (mode 0600).")
    return path


def read_password(args):
    if args.password_stdin:
        password = sys.stdin.readline(4096).rstrip("\r\n")
    else:
        password = getpass.getpass("New account password: ")
        if password != getpass.getpass("Confirm new account password: "):
            fail(400, "Passwords must match.")
    return password


def new_install(path, username, password):
    if any(os.path.lexists(str(path) + ext) for ext in ("", "-wal", "-shm", "-journal")):
        fail(409, "Database files already exist at this location.")
    # Publish only a fully initialized database, even on interruption or competing init.
    with tempfile.TemporaryDirectory(prefix=".opzro-init-", dir=path.parent) as tmp:
        working = Path(tmp) / DB_NAME
        initialize(working)
        with closing(connect(working)) as db, transaction(db, write=True):
            add_user(db, username, password, "admin")
        os.link(working, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def change_membership(db, cid, user, grant):
    case = db.execute("SELECT owner_id FROM cases WHERE id=?", (cid,)).fetchone()
    if case is None:
        fail(404, "No such engagement.")
    if not grant and case["owner_id"] == user["id"]:
        fail(409, "The engagement owner's membership is required.")
    if user["role"] == "admin":
        fail(409, "An administrator already has access to every engagement.")
    if grant:
        cursor = db.execute("INSERT OR IGNORE INTO members(case_id,user_id) VALUES(?,?)", (cid, user["id"]))
    else:
        cursor = db.execute("DELETE FROM members WHERE case_id=? AND user_id=?", (cid, user["id"]))
    if cursor.rowcount:
        actor = {"username": f"local-os/uid-{os.getuid()}"}
        domain.log(db, actor, cid, "membership.granted" if grant else "membership.revoked", user["username"])
    return bool(cursor.rowcount)


def parser():
    cli = argparse.ArgumentParser(description="OpZro private CyberZro command center")
    cli.add_argument("--data-dir", required=True, type=Path, help="Private directory containing the local database")
    subs = cli.add_subparsers(dest="command", required=True)
    for name in ("init", "add-user", "reset-password"):
        sub = subs.add_parser(name)
        sub.add_argument("--username", required=True)
        sub.add_argument("--password-stdin", action="store_true",
                         help="Read the account password from one line on standard input")
        if name == "add-user":
            sub.add_argument("--role", required=True, choices=["admin", "analyst", "viewer"])
    subs.add_parser("disable-user").add_argument("--username", required=True)
    for name in ("grant", "revoke"):
        sub = subs.add_parser(name)
        sub.add_argument("--case", dest="case_id", required=True)
        sub.add_argument("--username", required=True)
    demo = subs.add_parser("seed-demo")
    demo.add_argument("--username", required=True, help="Owner of the synthetic engagement")
    serve = subs.add_parser("serve")
    serve.add_argument("--port", type=int, default=8765)
    backup = subs.add_parser("backup")
    backup.add_argument("file",type=Path)
    backup.add_argument("--encrypt-to",metavar="KEY_FINGERPRINT")
    restore = subs.add_parser("restore")
    restore.add_argument("file",type=Path)
    restore.add_argument("--encrypted",action="store_true")
    checkpoint = subs.add_parser("audit-checkpoint")
    checkpoint.add_argument("--case",dest="case_id",required=True)
    checkpoint.add_argument("--through",type=int,metavar="EVENT_ID")
    check = subs.add_parser("check")
    check.add_argument("--min-free-mib", type=int, default=128)
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    try:
        root = directory(args.data_dir, create=args.command in ("init", "restore"))
        path = root / DB_NAME
        if args.command == "init":
            if path.exists():
                fail(409, "A database already exists at this location.")
            new_install(path, args.username, read_password(args))
            print("Initialized OpZro.")
        elif args.command == "restore":
            if any(root.iterdir()):
                fail(409, "Restore requires an empty private destination directory.")
            if args.encrypted:
                from backup_crypto import decrypt_and_restore
                decrypt_and_restore(args.file,path)
            else:
                exchange.restore(args.file, path)
            print(f"Restored {path}")
        else:
            existing_database(path)
            if args.command == "serve":
                with closing(connect(path)) as db:
                    if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='record_operations'").fetchone():
                        fail(409,"This database needs a verified backup and restore into a fresh directory.")
                if not 0 <= args.port <= 65535:
                    fail(400, "Port must be between 0 and 65535.")
                with make_server(path, args.port) as service:
                    print(f"OpZro listening at http://127.0.0.1:{service.server_port}", flush=True)
                    try:
                        service.serve_forever()
                    except KeyboardInterrupt:
                        pass
            elif args.command in ("check","audit-checkpoint"):
                with closing(connect(path)) as db, transaction(db):
                    if args.command == "audit-checkpoint":
                        print(json.dumps(operations.checkpoint(db,args.case_id,args.through),sort_keys=True))
                    else:
                        if args.min_free_mib < 0:
                            fail(400,"Minimum free space cannot be negative.")
                        db.execute("SELECT 1 FROM record_operations LIMIT 1").fetchone()
                        mode = db.execute("PRAGMA journal_mode").fetchone()[0]
                        free = shutil.disk_usage(root).free // (1024*1024)
                        if mode != "wal" or free < args.min_free_mib:
                            fail(503,"Storage health check failed (journal mode or available space).")
                        print(json.dumps({"status":"ready","free_mib":free,"journal_mode":mode}))
            elif args.command == "backup":
                if args.encrypt_to:
                    from backup_crypto import encrypt
                    encrypt(path,args.file,args.encrypt_to)
                else:
                    exchange.backup(path,args.file)
                print(f"Created {args.file}")
            elif args.command in ("add-user", "reset-password"):
                pwd = read_password(args)
                with closing(connect(path)) as db, transaction(db, write=True):
                    if args.command == "reset-password":
                        reset_password(db, args.username, pwd)
                    else:
                        add_user(db, args.username, pwd, args.role)
                print("Account updated.")
            elif args.command == "disable-user":
                with closing(connect(path)) as db, transaction(db, write=True):
                    disable_user(db, args.username)
                print("Account disabled and sessions revoked.")
            else:
                with closing(connect(path)) as db, transaction(db, write=True):
                    row = db.execute("SELECT id,username,role,disabled FROM users WHERE username=?", (args.username,)).fetchone()
                    if row is None:
                        fail(404, "No such account.")
                    if row["disabled"] and args.command != "revoke":
                        fail(409, "Choose an active account.")
                    if args.command == "seed-demo":
                        print(domain.seed_case(db, dict(row))["id"])
                    else:
                        changed = change_membership(db, args.case_id, dict(row), args.command == "grant")
                        print("Membership updated." if changed else "Membership already in requested state.")
    except (domain.DomainError, OSError, sqlite3.Error, ValueError) as err:
        print(f"OpZro: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
