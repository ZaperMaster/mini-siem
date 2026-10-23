"""Gestión de alertas: estados, comentarios e incidentes.

Un incidente agrupa alertas que comparten una entidad (por defecto el equipo o la
IP de origen) y llegan cerca en el tiempo. Mientras está abierto (nuevo o en
investigación), las alertas nuevas que encajan se añaden a él y su nivel sube al
de la alerta más grave.

Tablas:
    incidents  id, title, level, status, first_ts, last_ts, alert_count, entities, rules
    notes      comentarios, cambios de estado y avisos del sistema de alertas e incidentes
    alerts     + status, incident_id, updated_at
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .rules import LEVELS

STATUSES = ("new", "investigating", "closed", "false_positive")
OPEN = ("new", "investigating")
TARGETS = ("alert", "incident")

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY, title TEXT, level TEXT, status TEXT NOT NULL DEFAULT 'new',
    first_ts TEXT, last_ts TEXT, alert_count INTEGER NOT NULL DEFAULT 0,
    entities TEXT, rules TEXT, created_at TEXT, updated_at TEXT);
CREATE INDEX IF NOT EXISTS incidents_status ON incidents(status, last_ts);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY, ts TEXT, target TEXT, target_id INTEGER,
    author TEXT, kind TEXT, text TEXT);
CREATE INDEX IF NOT EXISTS notes_target ON notes(target, target_id);
"""
ALERT_COLUMNS = {"status": "TEXT NOT NULL DEFAULT 'new'", "incident_id": "INTEGER",
                 "updated_at": "TEXT"}


def ensure_schema(db: sqlite3.Connection) -> None:
    """Crea las tablas nuevas y añade columnas a `alerts` en bases antiguas."""
    db.executescript(SCHEMA)
    have = {r[1] for r in db.execute("PRAGMA table_info(alerts)")}
    for col, decl in ALERT_COLUMNS.items():
        if col not in have:
            db.execute(f"ALTER TABLE alerts ADD COLUMN {col} {decl}")
    db.execute("CREATE INDEX IF NOT EXISTS alerts_incident ON alerts(incident_id)")
    db.execute("CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status)")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


# --- agrupación ----------------------------------------------------------------------

@dataclass
class IncidentPolicy:
    window: float = 3600            # una alerta se une si el incidente tuvo actividad en este plazo
    max_age: float = 86400          # ... y si el incidente no es más antiguo que esto
    group_by: list = field(default_factory=lambda: ["host.name", "source.ip"])
    min_level: str = "low"          # alertas por debajo no abren ni se suman a incidentes

    @classmethod
    def from_config(cls, cfg: dict | None) -> "IncidentPolicy":
        from .rules import parse_timespan
        cfg = cfg or {}
        p = cls()
        if cfg.get("window"):
            p.window = parse_timespan(cfg["window"])
        if cfg.get("max_age"):
            p.max_age = parse_timespan(cfg["max_age"])
        if cfg.get("group_by"):
            p.group_by = list(cfg["group_by"])
        if cfg.get("min_level"):
            if cfg["min_level"] not in LEVELS:
                raise ValueError(f"incidents.min_level no válido: {cfg['min_level']}")
            p.min_level = cfg["min_level"]
        return p


def alert_entities(alert: dict, fields: list[str]) -> list[str]:
    """'campo=valor' de la alerta: campos del group-by y de los eventos de evidencia."""
    out = []
    sources = [alert.get("group") or {}, *(alert.get("events") or [])[-1:], *(alert.get("events") or [])[:1]]
    for f in fields:
        for src in sources:
            v = src.get(f)
            if v not in (None, "", "-") and "," not in str(v):  # value_count junta valores con comas
                ent = f"{f}={v}"
                if ent not in out:
                    out.append(ent)
                break
    return out


def attach(db: sqlite3.Connection, alert_id: int, alert: dict, policy: IncidentPolicy) -> dict | None:
    """Une la alerta a un incidente abierto que comparta entidad o crea uno nuevo.
    Devuelve {"incident", "created", "escalated", "previous_level"} o None."""
    level = alert["rule"]["level"]
    join_only = bool(alert.get("join_only"))  # p. ej. "equipo vuelve a enviar logs"
    if LEVELS.index(level) < LEVELS.index(policy.min_level) and not join_only:
        return None
    ts = alert["@timestamp"]
    ents = alert_entities(alert, policy.group_by)
    db.row_factory = sqlite3.Row
    try:
        target = None
        if ents:
            rows = db.execute(
                "SELECT * FROM incidents WHERE status IN ('new','investigating')"
                " AND last_ts >= ? AND first_ts >= ? ORDER BY last_ts DESC",
                (_ts(ts - timedelta(seconds=policy.window)),
                 _ts(ts - timedelta(seconds=policy.max_age)))).fetchall()
            for r in rows:
                if set(json.loads(r["entities"] or "[]")) & set(ents):
                    target = dict(r)
                    break

        rule_title = alert["rule"]["title"]
        if target is None and join_only:
            return None
        if target is None:
            where = next((e.split("=", 1)[1] for e in ents if e.startswith("host.name=")),
                         ents[0].split("=", 1)[1] if ents else None)
            title = f"{rule_title} en {where}" if where else rule_title
            cur = db.execute(
                "INSERT INTO incidents (title, level, status, first_ts, last_ts, alert_count,"
                " entities, rules, created_at, updated_at) VALUES (?,?,?,?,?,1,?,?,?,?)",
                (title, level, "new", _ts(ts), _ts(ts), json.dumps(ents),
                 json.dumps([rule_title]), _now(), _now()))
            inc_id = cur.lastrowid
            db.execute("UPDATE alerts SET incident_id = ? WHERE id = ?", (inc_id, alert_id))
            add_note(db, "incident", inc_id, "sistema", "system", f"Incidente creado por: {rule_title}")
            return {"incident": get_incident_row(db, inc_id), "created": True,
                    "escalated": False, "previous_level": None}

        prev = target["level"]
        new_level = max(prev, level, key=LEVELS.index)
        merged = list(dict.fromkeys(json.loads(target["entities"] or "[]") + ents))
        rules = list(dict.fromkeys(json.loads(target["rules"] or "[]") + [rule_title]))
        db.execute(
            "UPDATE incidents SET level=?, last_ts=max(last_ts, ?), alert_count=alert_count+1,"
            " entities=?, rules=?, updated_at=? WHERE id=?",
            (new_level, _ts(ts), json.dumps(merged), json.dumps(rules), _now(), target["id"]))
        db.execute("UPDATE alerts SET incident_id = ? WHERE id = ?", (target["id"], alert_id))
        escalated = new_level != prev
        if escalated:
            add_note(db, "incident", target["id"], "sistema", "system",
                     f"Nivel elevado de {LEVEL_ES[prev]} a {LEVEL_ES[new_level]} por: {rule_title}")
        return {"incident": get_incident_row(db, target["id"]), "created": False,
                "escalated": escalated, "previous_level": prev}
    finally:
        db.row_factory = None


# --- estados y notas ------------------------------------------------------------------------

def add_note(db, target: str, target_id: int, author: str, kind: str, text: str) -> int:
    if target not in TARGETS:
        raise ValueError("target no válido")
    return db.execute("INSERT INTO notes (ts, target, target_id, author, kind, text)"
                      " VALUES (?,?,?,?,?,?)", (_now(), target, target_id, author, kind, text)).lastrowid


def set_status(db, target: str, target_id: int, status: str, author: str,
               comment: str | None = None, cascade: bool = True) -> int:
    """Cambia el estado. En incidentes, `cascade` lo aplica también a sus alertas
    abiertas. Devuelve cuántas alertas se tocaron (además del objetivo)."""
    if status not in STATUSES:
        raise ValueError(f"estado no válido: {status}")
    table = {"alert": "alerts", "incident": "incidents"}[target]
    row = db.execute(f"SELECT status FROM {table} WHERE id = ?", (target_id,)).fetchone()
    if row is None:
        raise LookupError(f"{target} {target_id} no existe")
    touched = 0
    if row[0] != status:
        db.execute(f"UPDATE {table} SET status = ?, updated_at = ? WHERE id = ?",
                   (status, _now(), target_id))
        add_note(db, target, target_id, author, "status", f"{row[0]} → {status}")
    if target == "incident" and cascade:
        cur = db.execute("UPDATE alerts SET status = ?, updated_at = ? WHERE incident_id = ?"
                         " AND status != ?", (status, _now(), target_id, status))
        touched = cur.rowcount
    if comment and comment.strip():
        add_note(db, target, target_id, author, "comment", comment.strip())
    return touched


def notes_for(db, target: str, target_id: int) -> list[dict]:
    db.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in db.execute(
            "SELECT id, ts, author, kind, text FROM notes WHERE target = ? AND target_id = ?"
            " ORDER BY id", (target, target_id))]
    finally:
        db.row_factory = None


def get_incident_row(db, inc_id: int) -> dict | None:
    prev = db.row_factory
    db.row_factory = sqlite3.Row
    try:
        r = db.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
    finally:
        db.row_factory = prev
    if r is None:
        return None
    d = dict(r)
    d["entities"] = json.loads(d["entities"] or "[]")
    d["rules"] = json.loads(d["rules"] or "[]")
    return d


# --- borrador de excepción para falsos positivos ---------------------------------------------

IDENTITY_FIELDS = ("source.ip", "user.name", "user.target.name", "group.name")
DETAIL_FIELDS = ("url.path", "process.command_line", "process.executable")
LEVEL_ES = {"critical": "crítico", "high": "alto", "medium": "medio", "low": "bajo",
            "informational": "info"}


def exception_draft(alert: dict, alert_id: int, reason: str | None = None) -> str:
    """Fragmento YAML de excepción para una alerta, listo para revisar en el editor.
    Prefiere campos de identidad (IP, usuario): un detalle como la URL solo se usa si
    no hay otra cosa, porque haría la excepción demasiado estrecha."""
    rule = alert["rule"]
    if alert.get("group"):
        match = {k: v for k, v in alert["group"].items() if v not in (None, "") and "," not in str(v)}
    else:
        ev = (alert.get("events") or [{}])[0]
        match = {k: ev[k] for k in IDENTITY_FIELDS if ev.get(k) not in (None, "")}
        match = dict(list(match.items())[:2])
        if not match:
            match = {k: ev[k] for k in DETAIL_FIELDS if ev.get(k) not in (None, "")}
            match = dict(list(match.items())[:1])
        if ev.get("host.name"):
            match["host.name"] = ev["host.name"]
    when = str(alert.get("@timestamp", ""))[:16].replace("T", " ")
    lines = [f"\n# Falso positivo marcado desde la alerta #{alert_id} ({when} UTC)",
             f"- rule: {json.dumps(rule['id'])}    # {rule['title']}",
             f"  reason: {json.dumps(reason or 'Falso positivo')}",
             "  match:"]
    if match:
        lines += [f"      {k}: {json.dumps(v)}" for k, v in match.items()]
    else:
        lines.append("      host.name: \"CAMBIA-ESTO\"   # no había campos que identificaran el caso")
    expires = (datetime.now(timezone.utc) + timedelta(days=90)).date().isoformat()
    lines.append(f"  # expires: {expires}       # opcional: que caduque y se revise")
    return "\n".join(lines) + "\n"
