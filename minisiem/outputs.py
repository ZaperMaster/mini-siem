"""Salidas de alertas (consola, JSONL) y almacenamiento en SQLite."""

from __future__ import annotations

import logging
import sqlite3
import sys
import time
from datetime import timezone
from pathlib import Path

from .event import dumps, to_jsonable

log = logging.getLogger(__name__)

COLORS = {"informational": "\033[37m", "low": "\033[36m", "medium": "\033[33m",
          "high": "\033[31m", "critical": "\033[1;41;97m"}
RESET = "\033[0m"


class ConsoleSink:
    def __init__(self, stream=None, color: bool | None = None):
        self.stream = stream or sys.stdout
        self.color = self.stream.isatty() if color is None else color

    def emit(self, alert: dict) -> None:
        level = alert["rule"]["level"]
        ts = to_jsonable(alert["@timestamp"])[:19].replace("T", " ")
        tag = f"[{level.upper():>8}]"
        if self.color:
            tag = COLORS.get(level, "") + tag + RESET
        print(f"{ts} {tag} {alert['summary']}", file=self.stream, flush=True)


class JsonlSink:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, alert: dict) -> None:
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(dumps(alert) + "\n")


def _utc(ts) -> str:
    """En la base de datos todo va en UTC para que ordenar y filtrar por texto funcione."""
    return ts.astimezone(timezone.utc).isoformat(timespec="seconds")


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts TEXT, host TEXT, product TEXT, category TEXT,
    action TEXT, outcome TEXT, user TEXT, src_ip TEXT, message TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, ts TEXT, rule_id TEXT, title TEXT, level TEXT,
    host TEXT, summary TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
"""


def init_db(db: sqlite3.Connection) -> None:
    from .cases import ensure_schema
    db.executescript(SCHEMA)
    ensure_schema(db)
    db.commit()


class SQLiteStore:
    """Guarda eventos y alertas (los eventos se confirman por lotes), agrupa las
    alertas en incidentes y avisa a los `listeners(alert, update)`."""

    def __init__(self, path: str | Path, store_events: bool = True, incidents=None,
                 listeners=()):
        from .cases import IncidentPolicy
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False, timeout=10)
        self.db.execute("PRAGMA journal_mode=WAL")  # el panel web lee mientras se escribe
        init_db(self.db)
        self.incidents = incidents if incidents is not None else IncidentPolicy()
        self.listeners = list(listeners)
        self.store_events = store_events
        self.pending = 0
        self.last_commit = time.monotonic()

    def add_event(self, ev: dict) -> None:
        if not self.store_events:
            return
        self.db.execute(
            "INSERT INTO events (ts, host, product, category, action, outcome, user, src_ip,"
            " message, data) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (_utc(ev["@timestamp"]), ev.get("host.name"), ev.get("log.product"),
             ev.get("event.category"), ev.get("event.action"), ev.get("event.outcome"),
             ev.get("user.name"), ev.get("source.ip"), ev.get("message"), dumps(ev)))
        self.pending += 1
        if self.pending >= 500 or time.monotonic() - self.last_commit > 2:
            self.flush()

    def emit(self, alert: dict) -> dict | None:
        from .cases import attach
        r = alert["rule"]
        cur = self.db.execute(
            "INSERT INTO alerts (ts, rule_id, title, level, host, summary, data, status)"
            " VALUES (?,?,?,?,?,?,?, 'new')",
            (_utc(alert["@timestamp"]), r["id"], r["title"], r["level"],
             alert.get("host.name"), alert["summary"], dumps(alert)))
        alert["id"] = cur.lastrowid
        update = attach(self.db, cur.lastrowid, alert, self.incidents) if self.incidents else None
        self.flush()
        for listener in self.listeners:
            try:
                listener(alert, update)
            except Exception:
                log.exception("error avisando de la alerta")
        return update

    def flush(self) -> None:
        self.db.commit()
        self.pending = 0
        self.last_commit = time.monotonic()

    def recent_alerts(self, limit: int = 20, min_level: str | None = None) -> list[tuple]:
        from .rules import LEVELS
        levels = LEVELS[LEVELS.index(min_level):] if min_level else LEVELS
        q = ("SELECT ts, level, summary FROM alerts WHERE level IN (%s) ORDER BY id DESC LIMIT ?"
             % ",".join("?" * len(levels)))
        return self.db.execute(q, (*levels, limit)).fetchall()

    def close(self) -> None:
        self.flush()
        self.db.close()
