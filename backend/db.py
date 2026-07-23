"""
Conversation memory — a thin sqlite3 repository (stdlib, zero extra deps).

One job == one conversation session over one uploaded .evtx set:
  jobs      one row per upload set / session
  messages  the chat transcript (user + assistant turns)
  scans     each Hayabusa run within a job, with its params + result summary

Kept deliberately behind small functions so it can be swapped for Postgres later
without touching callers. All access is connection-per-call (short-lived), which
is fine for the current single-process demo.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any, Optional

from backend import config

_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    job_id      TEXT PRIMARY KEY,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    evtx_count  INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL DEFAULT 'pending'
);

CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id      TEXT NOT NULL REFERENCES jobs(job_id),
    role        TEXT NOT NULL,              -- 'user' | 'assistant'
    content     TEXT NOT NULL,
    meta_json   TEXT,                       -- optional structured payload
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id        TEXT NOT NULL REFERENCES jobs(job_id),
    command       TEXT NOT NULL,
    params_json   TEXT NOT NULL,
    csv_path      TEXT,
    report_path   TEXT,
    summary_json  TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_messages_job ON messages(job_id, id);
CREATE INDEX IF NOT EXISTS idx_scans_job    ON scans(job_id, id);
"""


def _connect() -> sqlite3.Connection:
    config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.executescript(_SCHEMA)


# ── jobs ──────────────────────────────────────────────────────────────────────

def create_job(job_id: str, evtx_count: int, status: str = "pending") -> None:
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO jobs (job_id, evtx_count, status) VALUES (?, ?, ?)",
            (job_id, evtx_count, status),
        )


def set_job_status(job_id: str, status: str) -> None:
    with _connect() as conn:
        conn.execute("UPDATE jobs SET status = ? WHERE job_id = ?", (status, job_id))


def job_exists(job_id: str) -> bool:
    with _connect() as conn:
        row = conn.execute("SELECT 1 FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        return row is not None


# ── messages ──────────────────────────────────────────────────────────────────

def add_message(
    job_id: str, role: str, content: str, meta: Optional[dict] = None
) -> int:
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO messages (job_id, role, content, meta_json) VALUES (?, ?, ?, ?)",
            (job_id, role, content, json.dumps(meta) if meta is not None else None),
        )
        return int(cur.lastrowid)


def get_messages(job_id: str, limit: Optional[int] = None) -> list[dict[str, Any]]:
    q = "SELECT role, content, meta_json, created_at FROM messages WHERE job_id = ? ORDER BY id"
    params: tuple = (job_id,)
    if limit is not None:
        q += " DESC LIMIT ?"
        params = (job_id, limit)
    with _connect() as conn:
        rows = [dict(r) for r in conn.execute(q, params).fetchall()]
    if limit is not None:
        rows.reverse()  # oldest-first
    for r in rows:
        r["meta"] = json.loads(r.pop("meta_json")) if r["meta_json"] else None
    return rows


# ── scans ─────────────────────────────────────────────────────────────────────

def add_scan(
    job_id: str,
    command: str,
    params: dict,
    csv_path: Optional[str],
    report_path: Optional[str],
    summary: Optional[dict],
) -> int:
    with _connect() as conn:
        cur = conn.execute(
            """INSERT INTO scans (job_id, command, params_json, csv_path, report_path, summary_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                job_id,
                command,
                json.dumps(params),
                csv_path,
                report_path,
                json.dumps(summary) if summary is not None else None,
            ),
        )
        return int(cur.lastrowid)


def list_jobs() -> list[dict[str, Any]]:
    """All sessions, newest first, with a title derived from the first user message."""
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT j.job_id, j.created_at, j.evtx_count, j.status,
                   (SELECT content FROM messages m
                      WHERE m.job_id = j.job_id AND m.role = 'user'
                      ORDER BY m.id LIMIT 1) AS first_user_msg,
                   (SELECT COUNT(*) FROM messages m WHERE m.job_id = j.job_id) AS msg_count
            FROM jobs j
            ORDER BY j.rowid DESC
            """
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        title = (d.pop("first_user_msg") or "").strip()
        if not title:
            title = f"{d['evtx_count']} file(s) — new session"
        d["title"] = title[:60]
        out.append(d)
    return out


def _hydrate_scan(row) -> Optional[dict[str, Any]]:
    if row is None:
        return None
    scan = dict(row)
    scan["params"] = json.loads(scan.pop("params_json"))
    scan["summary"] = json.loads(scan["summary_json"]) if scan["summary_json"] else None
    scan.pop("summary_json", None)
    return scan


def latest_scan(job_id: str) -> Optional[dict[str, Any]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE job_id = ? ORDER BY id DESC LIMIT 1", (job_id,)
        ).fetchone()
    return _hydrate_scan(row)


def latest_timeline_scan(job_id: str) -> Optional[dict[str, Any]]:
    """Most recent csv-timeline scan (may be severity/host filtered). Used for the report."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE job_id = ? AND command = 'csv-timeline' ORDER BY id DESC LIMIT 1",
            (job_id,),
        ).fetchone()
    return _hydrate_scan(row)


def full_timeline_scan(job_id: str) -> Optional[dict[str, Any]]:
    """Most recent UNFILTERED csv-timeline (no min_level / host / date filter). Questions
    reason over this so a query never misses events that a prior filtered scan excluded."""
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM scans WHERE job_id = ? AND command = 'csv-timeline' ORDER BY id DESC",
            (job_id,),
        ).fetchall()
    for row in rows:
        scan = _hydrate_scan(row)
        p = scan.get("params") or {}
        if not p.get("min_level") and not p.get("include_computer") \
                and not p.get("timeline_start") and not p.get("timeline_end"):
            return scan
    return None
