"""Case administration and structured operations metadata."""

from datetime import datetime, timezone
import hashlib
import json

import domain


SCHEMA = """
CREATE TABLE IF NOT EXISTS case_policy(
 case_id TEXT PRIMARY KEY REFERENCES cases(id),
 viewer_exports INTEGER NOT NULL CHECK(viewer_exports IN (0,1)),
 viewer_brief INTEGER NOT NULL CHECK(viewer_brief IN (0,1))
);
CREATE TABLE IF NOT EXISTS record_operations(
 case_id TEXT NOT NULL, record_id TEXT PRIMARY KEY,
 assignee_id INTEGER REFERENCES users(id),
 due_at TEXT NOT NULL, blocked_reason TEXT NOT NULL, checklist TEXT NOT NULL, observation_at TEXT NOT NULL,
 FOREIGN KEY(case_id,record_id) REFERENCES records(case_id,id)
);
CREATE INDEX IF NOT EXISTS operations_assignee ON record_operations(case_id,assignee_id);
"""
DEFAULTS = {"assignee_id": None, "due_at": "", "blocked_reason": "", "checklist": []}


def _manager(db, user, case_id, write=False):
    case = domain.require_access(db, user, case_id, write=write)
    if user["role"] != "admin" and (user["role"] != "analyst" or user["id"] != case["owner_id"]):
        raise domain.DomainError(403, "Only the case owner or an administrator can manage this engagement.")
    return case


def policy(db, case_id):
    row = db.execute(
        "SELECT viewer_exports,viewer_brief FROM case_policy WHERE case_id=?", (case_id,)
    ).fetchone()
    # Existing installations keep their former permissions until an authorized owner opts in.
    return dict(row) if row else {"viewer_exports": 1, "viewer_brief": 1}


def require_capability(db, user, case_id, capability):
    domain.require_access(db, user, case_id)
    if user["role"] == "viewer" and not policy(db, case_id)[capability]:
        raise domain.DomainError(403, "Your viewer role does not have this permission for the engagement.")


def _staff(db, case_id, user_id, *, mutating=False):
    if type(user_id) is not int or user_id <= 0:
        raise domain.DomainError(400, "Select a named case operator.")
    row = db.execute(
        """SELECT id,username,role FROM users u WHERE id=? AND disabled=0
                         AND (role='admin' OR EXISTS(SELECT 1 FROM members m WHERE m.case_id=? AND m.user_id=u.id))""",
        (user_id, case_id),
    ).fetchone()
    if not row or mutating and row["role"] not in ("admin", "analyst"):
        raise domain.DomainError(400, "Choose an active analyst or administrator assigned to the engagement.")
    return row


def staff(db, user, case_id):
    domain.require_access(db, user, case_id)
    return domain._rows(
        db,
        """SELECT id,username,role FROM users u WHERE disabled=0
        AND role IN ('admin','analyst') AND
        ((u.id=? AND role='admin') OR EXISTS(SELECT 1 FROM members m WHERE m.case_id=? AND m.user_id=u.id))
        ORDER BY username COLLATE NOCASE,id""",
        (user["id"], case_id),
    )


def settings(db, user, case_id, query=""):
    case = _manager(db, user, case_id)
    term = domain._text(query, 96, "account search")
    members = domain._rows(
        db,
        """SELECT id,username,role,disabled FROM users u
        WHERE EXISTS(SELECT 1 FROM members m WHERE m.case_id=? AND m.user_id=u.id)
        ORDER BY username COLLATE NOCASE,id""",
        (case_id,),
    )
    # The case owner can grant an exact known account. Only global admins can search the directory.
    candidates = []
    if term and user["role"] == "admin":
        candidates = domain._rows(
            db,
            """SELECT id,username,role FROM users
            WHERE disabled=0 AND instr(lower(username),lower(?))>0 ORDER BY username LIMIT 25""",
            (term,),
        )
    history = domain._rows(
        db,
        """SELECT actor,action,detail,created_at FROM audit WHERE case_id=?
        AND (action LIKE 'membership.%' OR action IN ('case.owner','case.policy'))
        ORDER BY id DESC LIMIT 20""",
        (case_id,),
    )
    return {
        "owner_id": case["owner_id"],
        "policy": policy(db, case_id),
        "members": members,
        "candidates": candidates,
        "history": history,
        "staff": staff(db, user, case_id),
    }


def manage(db, user, case_id, data):
    case = _manager(db, user, case_id, write=True)
    action = data.get("action")
    if action == "policy":
        fields = ("viewer_exports", "viewer_brief")
        if any(type(data.get(key)) is not bool for key in fields):
            raise domain.DomainError(400, "Select both viewer permission settings.")
        db.execute(
            """INSERT INTO case_policy VALUES(?,?,?) ON CONFLICT(case_id) DO UPDATE SET
                   viewer_exports=excluded.viewer_exports,viewer_brief=excluded.viewer_brief""",
            (case_id, *(data[key] for key in fields)),
        )
        domain.log(
            db,
            user,
            case_id,
            "case.policy",
            f"Viewer exports: {data['viewer_exports']}; contact brief: {data['viewer_brief']}",
        )
    elif action == "transfer":
        target = _staff(db, case_id, data.get("id"), mutating=True)
        if target["id"] != case["owner_id"]:
            db.execute("INSERT OR IGNORE INTO members VALUES(?,?)", (case_id, target["id"]))
            db.execute("UPDATE cases SET owner_id=? WHERE id=?", (target["id"], case_id))
            domain.log(db, user, case_id, "case.owner", target["username"])
    elif action in ("grant", "revoke"):
        name = domain._text(data.get("username"), 96, "account name", True)
        target = db.execute("SELECT id,username,role,disabled FROM users WHERE username=?", (name,)).fetchone()
        if target is None or target["role"] == "admin" or action == "grant" and target["disabled"]:
            raise domain.DomainError(
                400, "Choose an active non-administrator account to grant, or an assigned account to revoke."
            )
        if action == "grant":
            changed = db.execute("INSERT OR IGNORE INTO members VALUES(?,?)", (case_id, target["id"])).rowcount
        else:
            if case["owner_id"] == target["id"]:
                raise domain.DomainError(409, "Transfer ownership before revoking this operator.")
            changed = db.execute(
                "DELETE FROM members WHERE case_id=? AND user_id=?", (case_id, target["id"])
            ).rowcount
        if changed:
            domain.log(
                db,
                user,
                case_id,
                "membership.granted" if action == "grant" else "membership.revoked",
                target["username"],
            )
    else:
        raise domain.DomainError(400, "Unknown case administration action.")
    return {"ok": True}


def _deadline(value):
    value = domain._text(value, 60, "deadline")
    if not value:
        return ""
    try:
        at = datetime.fromisoformat(value)
        if at.utcoffset() is None:
            raise ValueError()
        return at.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError) as err:
        raise domain.DomainError(400, "Use a deadline with an explicit time zone.") from err


def record_meta(db, case_id, record_id):
    row = db.execute(
        """SELECT o.assignee_id,u.username AS assignee,o.due_at,o.blocked_reason,o.checklist,o.observation_at,
                         CASE WHEN o.assignee_id IS NULL THEN NULL
                              WHEN u.disabled=0 AND (u.role='admin' OR m.user_id IS NOT NULL) THEN 1 ELSE 0 END AS assignee_active
                         FROM record_operations o LEFT JOIN users u ON u.id=o.assignee_id
                         LEFT JOIN members m ON m.case_id=o.case_id AND m.user_id=o.assignee_id
                         WHERE o.case_id=? AND o.record_id=?""",
        (case_id, record_id),
    ).fetchone()
    if not row:
        return dict(DEFAULTS, assignee=None, assignee_active=None, observation_at="")
    result = dict(row)
    result["checklist"] = json.loads(result["checklist"])
    return result


def prepare_meta(db, case_id, record_id, data):
    old = record_meta(db, case_id, record_id) if record_id else DEFAULTS
    values = {key: data.get(key, old[key]) for key in DEFAULTS}
    user_id = values["assignee_id"]
    if (
        "assignee_id" in data
        and user_id is not None
        and (type(user_id) is not int or user_id != old["assignee_id"])
    ):
        _staff(db, case_id, user_id, mutating=True)
    values["due_at"] = _deadline(values["due_at"])
    values["blocked_reason"] = domain._text(values["blocked_reason"], 500, "blocked reason")
    checks = values["checklist"]
    if not isinstance(checks, list) or len(checks) > 25:
        raise domain.DomainError(400, "A playbook can contain up to 25 checks.")
    parsed = []
    for check in checks:
        if not isinstance(check, dict) or type(check.get("done")) is not bool:
            raise domain.DomainError(400, "Every playbook check needs a label and a completion state.")
        parsed.append(
            {"label": domain._text(check.get("label"), 240, "playbook check", True), "done": check["done"]}
        )
    values["checklist"] = parsed
    return dict(values, observation_at=old.get("observation_at", "")), any(
        values[k] != old[k] for k in DEFAULTS
    )


def save_meta(db, case_id, record_id, values):
    db.execute(
        """INSERT INTO record_operations VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(record_id) DO UPDATE SET assignee_id=excluded.assignee_id,due_at=excluded.due_at,
          blocked_reason=excluded.blocked_reason,checklist=excluded.checklist""",
        (
            case_id,
            record_id,
            values["assignee_id"],
            values["due_at"],
            values["blocked_reason"],
            json.dumps(values["checklist"]),
            values["observation_at"],
        ),
    )


def checkpoint(db, case_id, through=None):
    """Commit to the current ordered JSON audit prefix for independent custody."""
    if not db.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
        raise domain.DomainError(404, "Engagement unavailable.")
    digest = hashlib.sha256()
    last = count = 0
    if through is not None and through < 0:
        raise domain.DomainError(400, "Audit boundary cannot be negative.")
    query = "SELECT * FROM audit WHERE case_id=?"
    values = (case_id,)
    if through is not None:
        query += " AND id<=?"
        values += (through,)
    for event in db.execute(query + " ORDER BY id", values):
        last = event["id"]
        count += 1
        encoded = json.dumps(dict(event), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        digest.update(encoded + b"\n")
    return {
        "algorithm": "sha256",
        "format": "canonical-json-lines-v1",
        "case_id": case_id,
        "events": count,
        "last_event": last,
        "sha256": digest.hexdigest(),
    }
