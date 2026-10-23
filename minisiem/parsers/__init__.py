"""Punto de entrada único: convierte una línea/mensaje crudo en eventos normalizados."""

from __future__ import annotations

import json
from datetime import datetime, tzinfo

from ..event import new_event, now as utcnow
from .nginx import parse_nginx
from .syslog import parse_header, parse_syslog
from .windows import looks_like_windows, normalize_windows, parse_xml_events

KINDS = ("syslog", "nginx", "winjson", "winxml", "auto")


def _parse_json(text: str, tz: tzinfo, host: str | None) -> dict | None:
    try:
        rec = json.loads(text)
    except ValueError:
        return None
    if not isinstance(rec, dict):
        return None
    if looks_like_windows(rec):
        ev = normalize_windows(rec, tz, text)
        ev["host.name"] = ev["host.name"] or host
        return ev
    ev = new_event(utcnow(), rec.get("host") or host, "generic", None, text)
    ev.update({k: v for k, v in rec.items() if k not in ev})
    return ev


def parse_line(line: str, kind: str, tz: tzinfo, host: str | None = None,
               now: datetime | None = None) -> list[dict]:
    """`kind`: syslog | nginx | winjson | winxml | auto.

    En modo syslog/auto se detectan automáticamente:
      * mensajes JSON (p. ej. eventos Windows reenviados por el agente PowerShell)
      * logs de nginx enviados por syslog (`access_log syslog:server=...`)
    """
    line = line.strip("\r\n\x00")
    if not line.strip():
        return []

    if kind == "nginx":
        ev = parse_nginx(line, tz, host)
        return [ev] if ev else []
    if kind == "winxml":
        return [normalize_windows(r, tz) for r in parse_xml_events(line)]
    if kind == "winjson" or line.lstrip().startswith("{"):
        ev = _parse_json(line, tz, host)
        return [ev] if ev else []
    if kind == "auto":
        ev = parse_nginx(line, tz, host)
        if ev:
            return [ev]

    hdr = parse_header(line, tz, now)
    if hdr and (hdr["app"] or "").lower() == "nginx":
        ev = parse_nginx(hdr["msg"], tz, hdr["host"] or host)
        if ev:
            return [ev]
    if hdr and hdr["msg"].lstrip().startswith("{"):
        ev = _parse_json(hdr["msg"], tz, hdr["host"] or host)
        if ev:
            return [ev]
    return [parse_syslog(line, tz, host, now)]
