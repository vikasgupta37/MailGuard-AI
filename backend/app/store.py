import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4

from .config import ROOT
from .models import Assessment


class Problem(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message


@contextmanager
def database(write=False):
    url = os.getenv("DATABASE_URL", "sqlite:///./mailguard.db")
    if not url.startswith("sqlite:///"):
        raise RuntimeError("Only local SQLite is supported")
    con = sqlite3.connect(url.removeprefix("sqlite:///"), timeout=5)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA foreign_keys=ON")
        if write:
            con.execute("BEGIN IMMEDIATE")
        yield con
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


def initialize():
    with database(True) as con:
        version = con.execute("PRAGMA user_version").fetchone()[0]
        if version > 2:
            raise RuntimeError("Database schema requires a newer MailGuard version")
        con.executescript("""
        CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, owner TEXT NOT NULL, analyst INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS analyses (id TEXT PRIMARY KEY, owner TEXT NOT NULL, report TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS owner_analyses ON analyses(owner);
        CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, analysis TEXT REFERENCES analyses(id), revision INTEGER, actor TEXT, action TEXT, time TEXT);
        CREATE TABLE IF NOT EXISTS receipts (analysis TEXT REFERENCES analyses(id), revision INTEGER, receipt TEXT, PRIMARY KEY(analysis,revision));
        CREATE TABLE IF NOT EXISTS evaluations (analysis TEXT REFERENCES analyses(id), scenario TEXT, expected TEXT, actual TEXT);
        CREATE TABLE IF NOT EXISTS drafts (analysis TEXT REFERENCES analyses(id), revision INTEGER, user_notice TEXT NOT NULL, soc_note TEXT NOT NULL, PRIMARY KEY(analysis,revision));
        """)
        if version < 2:
            con.execute("""INSERT OR IGNORE INTO drafts SELECT id, json_extract(report,'$.revision'),
                json_extract(report,'$.user_notice'),json_extract(report,'$.soc_note') FROM analyses""")
            con.execute("PRAGMA user_version=2")
    path = ROOT / ".local/analyst-code"
    path.parent.mkdir(exist_ok=True)
    if not path.exists():
        try:
            with path.open("x") as f:
                f.write(secrets.token_urlsafe(24))
        except FileExistsError:
            pass


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def session(analyst_code=None):
    if analyst_code is not None:
        verify_code(analyst_code)
    token = secrets.token_urlsafe(32)
    with database(True) as con:
        con.execute(
            "INSERT INTO sessions(digest,owner,analyst) VALUES(?,?,?)",
            (digest(token), uuid4().hex, int(analyst_code is not None)),
        )
    return token


def actor(token):
    with database() as con:
        row = con.execute(
            "SELECT * FROM sessions WHERE digest=?", (digest(token),)
        ).fetchone()
    if not row:
        raise Problem(401, "Open a local demo session")
    return dict(row)


def verify_code(code):
    if not secrets.compare_digest(
        (ROOT / ".local/analyst-code").read_bytes(), code.encode()
    ):
        raise Problem(403, "Invalid local analyst code")


def promote(user, code):
    verify_code(code)
    with database(True) as con:
        con.execute("UPDATE sessions SET analyst=1 WHERE digest=?", (user["digest"],))


def sign_out(user):
    with database(True) as con:
        con.execute("DELETE FROM sessions WHERE digest=?", (user["digest"],))


def event(con, report, user, action):
    con.execute(
        "INSERT INTO events(analysis,revision,actor,action,time) VALUES(?,?,?,?,?)",
        (
            report.analysis_id,
            report.revision,
            ("analyst/" if user["analyst"] else "reporter/") + user["owner"][:8],
            action,
            datetime.now(timezone.utc).isoformat(),
        ),
    )


def save(report, user, scenario=None, expected=None):
    with database(True) as con:
        con.execute(
            "INSERT INTO analyses VALUES(?,?,?)",
            (report.analysis_id, user["owner"], report.model_dump_json()),
        )
        record_draft(con, report)
        event(con, report, user, "analysed")
        if scenario:
            con.execute(
                "INSERT INTO evaluations VALUES(?,?,?,?)",
                (report.analysis_id, scenario, expected, report.verdict),
            )


def owned(con, key, user):
    row = con.execute(
        "SELECT report FROM analyses WHERE id=? AND owner=?", (key, user["owner"])
    ).fetchone()
    if not row:
        raise Problem(404, "Assessment unavailable in this workspace")
    return Assessment.model_validate_json(row[0])


def history(user):
    with database() as con:
        rows = con.execute(
            "SELECT report FROM analyses WHERE owner=? ORDER BY rowid DESC",
            (user["owner"],),
        )
        return [
            {
                k: r[k]
                for k in (
                    "analysis_id",
                    "created_at",
                    "verdict",
                    "approval_status",
                    "summary",
                    "confidence",
                )
            }
            for (value,) in rows
            for r in [json.loads(value)]
        ]


def detail(key, user):
    with database() as con:
        report = owned(con, key, user)
        events = [
            dict(r)
            for r in con.execute(
                "SELECT revision,actor,action,time FROM events WHERE analysis=? ORDER BY id",
                (key,),
            )
        ]
        receipt = con.execute(
            "SELECT receipt FROM receipts WHERE analysis=? AND revision=?",
            (key, report.revision),
        ).fetchone()
    return dict(report=report, events=events, receipt=receipt[0] if receipt else None)


def record_draft(con, report):
    con.execute(
        "INSERT INTO drafts VALUES(?,?,?,?)",
        (report.analysis_id, report.revision, report.user_notice, report.soc_note),
    )


def send_notice(con, report):
    decision = con.execute(
        "SELECT action FROM events WHERE analysis=? AND revision=? AND action IN ('approved','rejected') ORDER BY id DESC LIMIT 1",
        (report.analysis_id, report.revision),
    ).fetchone()
    if (
        report.approval_status != "approved"
        or not decision
        or decision[0] != "approved"
    ):
        raise Problem(409, "This notice revision needs analyst approval")
    draft = con.execute(
        "SELECT user_notice,soc_note FROM drafts WHERE analysis=? AND revision=?",
        (report.analysis_id, report.revision),
    ).fetchone()
    if not draft or tuple(draft) != (report.user_notice, report.soc_note):
        raise Problem(409, "The approved draft does not match this notice")
    receipt = "MOCK-" + uuid4().hex[:12].upper()
    con.execute(
        "INSERT INTO receipts VALUES(?,?,?)",
        (report.analysis_id, report.revision, receipt),
    )
    report.approval_status = "mock_sent"


def transition(key, user, request):
    if not user["analyst"]:
        raise Problem(403, "A simulated SOC analyst must authorize this operation")
    with database(True) as con:
        report = owned(con, key, user)
        if request.revision != report.revision:
            raise Problem(409, "Stale notice revision; reopen the report")
        action = request.action
        state = report.approval_status
        if action == "edit":
            if not request.notice or not request.notice.strip():
                raise Problem(422, "Enter a revised notice")
            report.revision += 1
            report.user_notice = request.notice.strip()
            report.approval_status = "pending_review"
            record_draft(con, report)
        elif action == "send":
            if state == "mock_sent":
                return
            send_notice(con, report)
        else:
            target = "approved" if action == "approve" else "rejected"
            if state == target or (action == "approve" and state == "mock_sent"):
                return
            if state != "pending_review":
                raise Problem(409, "This revision already has a final decision")
            report.approval_status = target
        event(
            con, report, user, report.approval_status if action != "edit" else "revised"
        )
        con.execute(
            "UPDATE analyses SET report=? WHERE id=?", (report.model_dump_json(), key)
        )
