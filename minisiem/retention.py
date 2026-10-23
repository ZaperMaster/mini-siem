"""Retención: borra lo antiguo para que la base de datos no crezca sin límite.

    retention:
      events: 30d       # eventos (por la hora del log)
      alerts: 180d      # solo alertas CERRADAS o falsos positivos
      incidents: 365d   # solo incidentes cerrados o falsos positivos (con sus alertas)
      every: 1h         # con `run`, cada cuánto se purga

Las alertas e incidentes abiertos no se borran nunca, por antiguos que sean.
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .rules import parse_timespan

log = logging.getLogger(__name__)
BATCH = 5000
CLOSED = "('closed','false_positive')"


@dataclass
class RetentionPolicy:
    events: float | None = 30 * 86400
    alerts: float | None = 180 * 86400
    incidents: float | None = 365 * 86400
    every: float = 3600

    @classmethod
    def from_config(cls, cfg: dict | None) -> "RetentionPolicy":
        p = cls()
        for key in ("events", "alerts", "incidents", "every"):
            if cfg and key in cfg:
                v = cfg[key]
                # null / 0 / "never" = no borrar nunca
                setattr(p, key, None if v in (None, 0, "0", "never", "nunca") and key != "every"
                        else parse_timespan(v))
        return p

    def describe(self) -> dict:
        def fmt(s):
            return "nunca" if s is None else (f"{int(s // 86400)}d" if s >= 86400 else f"{int(s // 3600)}h")
        return {"events": fmt(self.events), "alerts": fmt(self.alerts),
                "incidents": fmt(self.incidents)}


def _cutoff(now: datetime, seconds: float | None) -> str | None:
    if seconds is None:
        return None
    return (now - timedelta(seconds=seconds)).astimezone(timezone.utc).isoformat(timespec="seconds")


def _batched_delete(db: sqlite3.Connection, table: str, where: str, params) -> int:
    """Borra por lotes para no bloquear la base de datos mucho rato."""
    total = 0
    while True:
        cur = db.execute(f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table}"
                         f" WHERE {where} LIMIT {BATCH})", params)
        db.commit()
        total += cur.rowcount
        if cur.rowcount < BATCH:
            return total


def plan(db: sqlite3.Connection, policy: RetentionPolicy, now: datetime | None = None) -> dict:
    """Cuánto se borraría (sin borrar nada)."""
    now = now or datetime.now(timezone.utc)
    out = {"events": 0, "alerts": 0, "incidents": 0}
    if (c := _cutoff(now, policy.events)):
        out["events"] = db.execute("SELECT count(*) FROM events WHERE ts < ?", (c,)).fetchone()[0]
    if (c := _cutoff(now, policy.incidents)):
        out["incidents"] = db.execute(f"SELECT count(*) FROM incidents WHERE status IN {CLOSED}"
                                      " AND last_ts < ?", (c,)).fetchone()[0]
    if (c := _cutoff(now, policy.alerts)):
        out["alerts"] = db.execute(f"SELECT count(*) FROM alerts WHERE status IN {CLOSED}"
                                   " AND ts < ?", (c,)).fetchone()[0]
    return out


def purge(db: sqlite3.Connection, policy: RetentionPolicy, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    out = {"events": 0, "alerts": 0, "incidents": 0, "notes": 0}
    if (c := _cutoff(now, policy.incidents)):
        ids = [r[0] for r in db.execute(f"SELECT id FROM incidents WHERE status IN {CLOSED}"
                                        " AND last_ts < ?", (c,))]
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            alert_ids = [r[0] for r in db.execute(
                f"SELECT id FROM alerts WHERE incident_id IN ({marks})", chunk)]
            # las alertas de un incidente cerrado se van con él, salvo las que alguien reabrió
            for j in range(0, len(alert_ids), 500):
                a = alert_ids[j:j + 500]
                am = ",".join("?" * len(a))
                out["notes"] += db.execute(f"DELETE FROM notes WHERE target='alert' AND target_id IN ({am})"
                                           f" AND target_id IN (SELECT id FROM alerts WHERE status IN {CLOSED})",
                                           a).rowcount
                out["alerts"] += db.execute(f"DELETE FROM alerts WHERE id IN ({am}) AND status IN {CLOSED}",
                                            a).rowcount
            db.execute(f"UPDATE alerts SET incident_id = NULL WHERE incident_id IN ({marks})", chunk)
            out["notes"] += db.execute(f"DELETE FROM notes WHERE target='incident' AND target_id IN ({marks})",
                                       chunk).rowcount
            out["incidents"] += db.execute(f"DELETE FROM incidents WHERE id IN ({marks})", chunk).rowcount
        db.commit()
    if (c := _cutoff(now, policy.alerts)):
        out["notes"] += db.execute(
            f"DELETE FROM notes WHERE target='alert' AND target_id IN (SELECT id FROM alerts"
            f" WHERE status IN {CLOSED} AND ts < ?)", (c,)).rowcount
        out["alerts"] += _batched_delete(db, "alerts", f"status IN {CLOSED} AND ts < ?", (c,))
    if (c := _cutoff(now, policy.events)):
        out["events"] = _batched_delete(db, "events", "ts < ?", (c,))
    db.commit()
    return out


def vacuum(db: sqlite3.Connection) -> None:
    """Devuelve al disco el espacio liberado (bloquea la base de datos mientras dura)."""
    db.commit()
    db.execute("VACUUM")
