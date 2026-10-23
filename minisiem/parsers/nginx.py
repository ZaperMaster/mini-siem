"""Parser del formato `combined` de nginx (también vale para `common`)."""

from __future__ import annotations

import re
from datetime import datetime, timezone, timedelta, tzinfo
from urllib.parse import unquote_plus

from ..event import new_event, now as utcnow
from .syslog import MONTHS

_Q = r'"(?P<{}>(?:[^"\\]|\\.)*)"'
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] ' + _Q.format("request") +
    r' (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: ' + _Q.format("referer") + ' ' + _Q.format("ua") + ')?')
TIME = re.compile(r"(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})")


def _parse_time(text: str) -> datetime | None:
    m = TIME.match(text)
    if not m:
        return None
    d, mon, y, h, mi, s, sign, oh, om = m.groups()
    off = timedelta(hours=int(oh), minutes=int(om)) * (1 if sign == "+" else -1)
    return datetime(int(y), MONTHS[mon], int(d), int(h), int(mi), int(s), tzinfo=timezone(off))


def parse_nginx(line: str, tz: tzinfo, host: str | None = None) -> dict | None:
    line = line.rstrip("\r\n")
    m = COMBINED.match(line)
    if not m:
        return None
    d = m.groupdict()
    status = int(d["status"])
    method = target = proto = None
    parts = d["request"].split(" ")
    if len(parts) == 3:
        method, target, proto = parts
    else:  # petición malformada (escáneres, basura TLS...)
        target = d["request"]
    path, _, query = (target or "").partition("?")
    fields = {
        "event.category": "web",
        "event.action": "http_request",
        "event.outcome": "success" if status < 400 else "failure",
        "source.ip": d["ip"],
        "user.name": None if d["user"] == "-" else d["user"],
        "http.request.method": method,
        "http.version": proto,
        "http.response.status_code": status,
        "http.response.bytes": 0 if d["bytes"] == "-" else int(d["bytes"]),
        "http.request.referrer": None if d["referer"] in (None, "-") else d["referer"],
        "url.original": target,
        "url.path": path,
        "url.query": query or None,
        "url.decoded": unquote_plus(target or ""),
        "user_agent.original": None if d["ua"] in (None, "-") else d["ua"],
    }
    msg = f'{d["ip"]} {d["request"]} -> {status}'
    fields["log.category"] = "webserver"  # categoría de Sigma para logs de servidores web
    ev = new_event(_parse_time(d["time"]) or utcnow(), host, "nginx", "access", line, fields)
    ev["message"] = msg
    return ev
