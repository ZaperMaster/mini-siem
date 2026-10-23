"""Respuesta: bloquear IPs desde una alerta o un incidente, con confirmación.

    response:
      block_ip:
        enabled: true
        mode: list                 # list: solo mantiene la lista | command: además ejecuta un comando
        list_file: intel/bloqueadas.txt
        default_duration: 24h
        max_duration: 30d
        allow: [203.0.113.10]      # IPs o redes que nunca se bloquean
        # command: ["ssh", "router", "ipset add siem {ip} timeout {seconds}"]
        # unblock_command: ["ssh", "router", "ipset del siem {ip}"]
        # list_token: cambia-esto  # para que el firewall descargue /api/blocklist.txt?token=...

Modo `list`: el SIEM no toca ningún firewall. Mantiene `list_file` y la sirve en
/api/blocklist.txt para que el router/firewall la descargue (alias de URL en
pfSense/OPNsense, un cron con ipset en Linux...).

Modo `command`: además ejecuta el comando que tú definas, SIN shell, sustituyendo
{ip} (ya validada), {seconds} y {duration}.

Nunca se bloquean IPs privadas, de loopback o reservadas, las de `allow` ni las de
equipos del inventario. Todo bloqueo caduca.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import sqlite3
import subprocess
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .enrich import IPSet, ip_type
from .rules import parse_timespan

log = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY, ip TEXT NOT NULL, created TEXT, expires TEXT, author TEXT,
    reason TEXT, alert_id INTEGER, incident_id INTEGER, status TEXT NOT NULL DEFAULT 'active',
    removed TEXT, removed_by TEXT, output TEXT);
CREATE INDEX IF NOT EXISTS blocks_status ON blocks(status, expires);
"""


class ResponseError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


class Responder:
    def __init__(self, cfg: dict, db_path: str, enricher_getter=None, clock=_now):
        c = ((cfg.get("response") or {}).get("block_ip") or {})
        self.enabled = bool(c.get("enabled", True))
        self.mode = c.get("mode", "list")
        if self.mode not in ("list", "command"):
            raise ValueError("response.block_ip.mode debe ser list o command")
        base = Path(cfg.get("intel_dir") or "intel")
        lf = c.get("list_file") or "bloqueadas.txt"
        self.list_file = Path(lf) if Path(lf).is_absolute() else base / Path(lf).name
        self.default_duration = parse_timespan(c.get("default_duration", "24h"))
        self.max_duration = parse_timespan(c.get("max_duration", "30d"))
        self.command = c.get("command")
        self.unblock_command = c.get("unblock_command")
        if self.mode == "command" and not (isinstance(self.command, list) and self.command):
            raise ValueError("response.block_ip.command debe ser una lista: [programa, arg1, ...]")
        self.list_token = c.get("list_token")
        self.allow = IPSet()
        for a in c.get("allow") or []:
            if not self.allow.add(str(a)):
                raise ValueError(f"response.block_ip.allow: IP o red no válida: {a}")
        self.enricher_getter = enricher_getter
        self.clock = clock
        self.db_path = str(db_path)
        with self._db() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self):
        """Conexión que confirma al salir y se cierra siempre."""
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        finally:
            db.close()

    # --- comprobaciones ---
    def check(self, ip: str) -> str:
        """Devuelve la IP normalizada o lanza ResponseError con el motivo."""
        if not self.enabled:
            raise ResponseError("la respuesta de bloqueo está desactivada (response.block_ip.enabled)")
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            raise ResponseError(f"no es una IP válida: {ip!r}")
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        norm = str(addr)
        kind = ip_type(norm)
        if kind != "public":
            raise ResponseError(f"{norm} es una IP {kind}: solo se bloquean IPs públicas")
        if norm in self.allow:
            raise ResponseError(f"{norm} está en response.block_ip.allow")
        enricher = self.enricher_getter() if self.enricher_getter else None
        if enricher is not None:
            asset = enricher.asset_for_ip(norm)
            if asset is not None:
                raise ResponseError(f"{norm} es del equipo inventariado {asset.name}")
        if self.active_for(norm):
            raise ResponseError(f"{norm} ya está bloqueada")
        return norm

    def active_for(self, ip: str):
        with self._db() as db:
            return db.execute("SELECT * FROM blocks WHERE ip = ? AND status = 'active'", (ip,)).fetchone()

    # --- acciones ---
    def block(self, ip: str, duration: str | None, reason: str, author: str,
              alert_id: int | None = None, incident_id: int | None = None) -> dict:
        ip = self.check(ip)
        seconds = parse_timespan(duration) if duration else self.default_duration
        if seconds > self.max_duration:
            raise ResponseError(f"la duración máxima es {int(self.max_duration // 86400)} días")
        if not (reason or "").strip():
            raise ResponseError("indica el motivo del bloqueo")
        now = self.clock()
        output = self._run(self.command, ip, seconds) if self.mode == "command" else ""
        with self._db() as db:
            cur = db.execute(
                "INSERT INTO blocks (ip, created, expires, author, reason, alert_id, incident_id, output)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (ip, _iso(now), _iso(now + timedelta(seconds=seconds)), author, reason.strip()[:500],
                 alert_id, incident_id, output[:2000]))
            block_id = cur.lastrowid
            self._note(db, alert_id, incident_id, author,
                       f"IP {ip} bloqueada {_fmt(seconds)}: {reason.strip()[:200]}")
        self.write_list()
        log.warning("respuesta: %s bloqueó %s durante %s (%s)", author, ip, _fmt(seconds), reason)
        return {"id": block_id, "ip": ip, "expires": _iso(now + timedelta(seconds=seconds)), "output": output}

    def unblock(self, block_id: int, author: str, why: str = "desbloqueo manual") -> dict:
        with self._db() as db:
            row = db.execute("SELECT * FROM blocks WHERE id = ?", (block_id,)).fetchone()
            if row is None:
                raise LookupError(f"bloqueo {block_id} no existe")
            if row["status"] != "active":
                raise ResponseError(f"el bloqueo de {row['ip']} ya no está activo")
            output = self._run(self.unblock_command, row["ip"], 0) \
                if self.mode == "command" and self.unblock_command else ""
            db.execute("UPDATE blocks SET status = ?, removed = ?, removed_by = ?, output = output || ?"
                       " WHERE id = ?", ("removed" if author != "sistema" else "expired",
                                         _iso(self.clock()), author, ("\n" + output) if output else "", block_id))
            self._note(db, row["alert_id"], row["incident_id"], author, f"IP {row['ip']} desbloqueada ({why})")
        self.write_list()
        return {"ok": True}

    def expire(self) -> int:
        """Quita los bloqueos caducados. Devuelve cuántos."""
        with self._db() as db:
            ids = [r["id"] for r in db.execute(
                "SELECT id FROM blocks WHERE status = 'active' AND expires <= ?", (_iso(self.clock()),))]
        for i in ids:
            try:
                self.unblock(i, "sistema", "caducado")
            except Exception:
                log.exception("no se pudo quitar el bloqueo caducado %s", i)
        return len(ids)

    def _run(self, template: list | None, ip: str, seconds: float) -> str:
        if not template:
            return ""
        args = [str(a).replace("{ip}", ip).replace("{seconds}", str(int(seconds)))
                .replace("{duration}", _fmt(seconds)) for a in template]
        try:
            out = subprocess.run(args, capture_output=True, timeout=30, shell=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ResponseError(f"el comando de bloqueo falló: {exc}")
        text = (out.stdout + out.stderr).decode("utf-8", "replace").strip()
        if out.returncode != 0:
            raise ResponseError(f"el comando de bloqueo terminó con código {out.returncode}: {text[:300]}")
        return text

    @staticmethod
    def _note(db, alert_id, incident_id, author, text):
        from .cases import add_note
        for target, tid in (("alert", alert_id), ("incident", incident_id)):
            if tid:
                try:
                    add_note(db, target, int(tid), author, "response", text)
                except sqlite3.Error:
                    pass

    # --- lista ---
    def active(self) -> list[dict]:
        with self._db() as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM blocks WHERE status = 'active' ORDER BY created DESC")]

    def history(self, limit: int = 50) -> list[dict]:
        with self._db() as db:
            return [dict(r) for r in db.execute(
                "SELECT * FROM blocks WHERE status != 'active' ORDER BY id DESC LIMIT ?", (limit,))]

    def list_text(self) -> str:
        lines = ["# IPs bloqueadas por Mini-SIEM (se regenera sola; no editar)"]
        lines += [f"{b['ip']}  # hasta {b['expires']} - {b['reason'][:80]}" for b in reversed(self.active())]
        return "\n".join(lines) + "\n"

    def write_list(self) -> None:
        self.list_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.list_file.with_suffix(".tmp")
        tmp.write_text(self.list_text(), encoding="utf-8", newline="\n")
        os.replace(tmp, self.list_file)

    def describe(self) -> dict:
        return {"enabled": self.enabled, "mode": self.mode, "list_file": str(self.list_file),
                "default_duration": _fmt(self.default_duration), "max_duration": _fmt(self.max_duration),
                "token": bool(self.list_token)}


def _fmt(seconds: float) -> str:
    s = int(seconds)
    if s % 86400 == 0:
        return f"{s // 86400}d"
    if s % 3600 == 0:
        return f"{s // 3600}h"
    return f"{s // 60}m"
