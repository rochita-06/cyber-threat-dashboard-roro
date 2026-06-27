"""Thin SQLite layer — no ORM, just a connection helper + schema bootstrap.

Tables:
  logs        raw ingested log records (JSON blob + extracted fields)
  threats     detected threat events (one row per correlation/pattern finding)
  iocs        distinct indicators of compromise seen across logs
  enrichment  cached enrichment results per IOC (avoids hammering free APIs)
  feed_items  IOCs pulled from external OSINT feeds (abuse.ch etc.)
"""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from config import settings

_DB_PATH = Path(__file__).parent / settings.database_path


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = _connect()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    type        TEXT,
    user        TEXT,
    ip          TEXT,
    status      TEXT,
    domain      TEXT,
    url         TEXT,
    file_hash   TEXT,
    file_name   TEXT,
    timestamp   TEXT,
    raw         TEXT,
    ingested_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS threats (
    id               TEXT PRIMARY KEY,
    severity         TEXT,
    title            TEXT,
    description      TEXT,
    category         TEXT,
    detection_method TEXT,
    threat_score     REAL,
    timestamp        TEXT,
    iocs             TEXT,   -- json array
    affected_assets  TEXT,   -- json array
    recommended      TEXT,   -- json array
    source_ip        TEXT,
    created_at       TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS iocs (
    value     TEXT PRIMARY KEY,
    type      TEXT,
    first_seen TEXT DEFAULT (datetime('now')),
    hits      INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS enrichment (
    ioc        TEXT PRIMARY KEY,
    type       TEXT,
    payload    TEXT,   -- json
    fetched_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS feed_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    feed        TEXT,
    ioc         TEXT,
    ioc_type    TEXT,
    threat      TEXT,
    confidence  INTEGER,
    first_seen  TEXT,
    fetched_at  TEXT DEFAULT (datetime('now')),
    UNIQUE(feed, ioc)
);
"""


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)


def to_json(value: Any) -> str:
    return json.dumps(value, default=str)


def from_json(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return default
