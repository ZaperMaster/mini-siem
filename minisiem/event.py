"""Esquema normalizado de eventos (inspirado en Elastic Common Schema).

Un evento es un dict plano con claves con puntos, para que las reglas Sigma
puedan referirse a los campos directamente (`source.ip`, `user.name`...).

Campos comunes:
    @timestamp          datetime con zona horaria
    host.name           equipo que generó el log
    log.product         linux | windows | nginx
    log.service         sshd, sudo, security, access...
    log.original        línea original
    message             texto legible
    event.category      authentication | iam | web | process | configuration
    event.action        logon, user_created, group_member_added, http_request...
    event.outcome       success | failure | None
    event.count         nº de repeticiones (p. ej. "message repeated 3 times")
    user.name           usuario que actúa / que inicia sesión
    user.target.name    usuario afectado (creado, añadido a un grupo...)
    group.name          grupo afectado
    source.ip           IP de origen
    time.hour           hora local (0-23), la añade el motor
    time.weekday        día de la semana ISO (1=lunes ... 7=domingo), la añade el motor
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone, tzinfo

LOCAL_TZ = datetime.now().astimezone().tzinfo

_FRACTION = re.compile(r"(\.\d{6})\d+")


def new_event(ts: datetime, host: str | None, product: str, service: str | None,
              original: str, fields: dict | None = None) -> dict:
    ev = {
        "@timestamp": ts,
        "host.name": host,
        "log.product": product,
        "log.service": service,
        "log.original": original,
        "message": original,
        "event.category": None,
        "event.action": None,
        "event.outcome": None,
    }
    if fields:
        ev.update(fields)
    return ev


def parse_ts(value, tz: tzinfo | None = None) -> datetime:
    """Convierte un timestamp ISO-ish (o datetime) en datetime con zona."""
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip().replace(" ", "T", 1)
        text = _FRACTION.sub(r"\1", text)  # Windows da 7-9 decimales
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz or LOCAL_TZ)
    return dt


def add_time_fields(ev: dict, tz: tzinfo) -> None:
    local = ev["@timestamp"].astimezone(tz)
    ev["time.hour"] = local.hour
    ev["time.weekday"] = local.isoweekday()


def to_jsonable(obj):
    if isinstance(obj, dict):
        return {k: to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, datetime):
        return obj.isoformat()
    return obj


def dumps(obj) -> str:
    return json.dumps(to_jsonable(obj), ensure_ascii=False, default=str)


def now() -> datetime:
    return datetime.now(timezone.utc)
