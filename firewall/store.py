"""Persistence layer: SQLite decision log + CSV mirror + review queue.

All writes are defensive — failures are swallowed with a printed warning so a
storage hiccup never crashes the firewall. Secrets are never written; only the
(already-synthetic) prompt text and decision metadata are stored.
"""

from __future__ import annotations

import csv
import sqlite3
import threading
from pathlib import Path
from typing import Any, Optional

from config import CONFIG
from firewall.schema import Decision, ReviewItem

_LOCK = threading.Lock()

_DECISION_COLUMNS = [
    "prompt", "label", "risk_category", "confidence", "decision",
    "triggered_policy", "reason", "owasp_reference", "evidence",
    "tool_trace", "mode", "latency_ms", "timestamp",
]


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(CONFIG.db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create tables if they do not exist (idempotent)."""
    with _LOCK, _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prompt TEXT, label TEXT, risk_category TEXT, confidence REAL,
                decision TEXT, triggered_policy TEXT, reason TEXT,
                owasp_reference TEXT, evidence TEXT, tool_trace TEXT,
                mode TEXT, latency_ms REAL, timestamp TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS review_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prompt TEXT, label TEXT, risk_category TEXT, decision TEXT,
                reason TEXT, status TEXT DEFAULT 'pending', timestamp TEXT
            )
            """
        )


def _append_csv(record: dict[str, Any]) -> None:
    path = Path(CONFIG.csv_path)
    exists = path.exists()
    try:
        with path.open("a", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=_DECISION_COLUMNS)
            if not exists:
                writer.writeheader()
            writer.writerow({k: record.get(k, "") for k in _DECISION_COLUMNS})
    except OSError as exc:  # pragma: no cover
        print(f"[store] CSV append failed: {exc}")


def save_decision(decision: Decision) -> int:
    """Persist a decision to SQLite + CSV. Returns the SQLite row id (or -1)."""
    init_db()
    record = decision.to_record()
    row_id = -1
    try:
        with _LOCK, _connect() as conn:
            cur = conn.execute(
                f"INSERT INTO decisions ({','.join(_DECISION_COLUMNS)}) "
                f"VALUES ({','.join(['?'] * len(_DECISION_COLUMNS))})",
                [record[c] for c in _DECISION_COLUMNS],
            )
            row_id = int(cur.lastrowid or -1)
    except sqlite3.Error as exc:  # pragma: no cover
        print(f"[store] SQLite insert failed: {exc}")
    _append_csv(record)

    if decision.decision == "ROUTE_TO_HUMAN_REVIEW":
        enqueue_review(decision)
    return row_id


def enqueue_review(decision: Decision) -> int:
    init_db()
    try:
        with _LOCK, _connect() as conn:
            cur = conn.execute(
                "INSERT INTO review_queue (prompt,label,risk_category,decision,reason,status,timestamp) "
                "VALUES (?,?,?,?,?,?,?)",
                (decision.prompt, decision.label, decision.risk_category,
                 decision.decision, decision.reason, "pending", decision.timestamp),
            )
            return int(cur.lastrowid or -1)
    except sqlite3.Error as exc:  # pragma: no cover
        print(f"[store] review enqueue failed: {exc}")
        return -1


def fetch_decisions(limit: int = 500) -> list[dict[str, Any]]:
    init_db()
    with _LOCK, _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM decisions ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_review_queue(status: Optional[str] = None) -> list[dict[str, Any]]:
    init_db()
    with _LOCK, _connect() as conn:
        if status:
            rows = conn.execute(
                "SELECT * FROM review_queue WHERE status=? ORDER BY id DESC", (status,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM review_queue ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


def update_review_status(item_id: int, status: str) -> bool:
    if status not in {"pending", "approved", "rejected"}:
        return False
    init_db()
    try:
        with _LOCK, _connect() as conn:
            conn.execute("UPDATE review_queue SET status=? WHERE id=?", (status, item_id))
        return True
    except sqlite3.Error as exc:  # pragma: no cover
        print(f"[store] status update failed: {exc}")
        return False


def clear_all() -> None:
    """Testing helper: wipe both tables."""
    init_db()
    with _LOCK, _connect() as conn:
        conn.execute("DELETE FROM decisions")
        conn.execute("DELETE FROM review_queue")
