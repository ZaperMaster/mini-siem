"""Parser de syslog (RFC 3164, RFC 5424 y formato ISO de rsyslog) y extractores
para los programas que nos interesan: sshd, sudo, useradd, usermod, gpasswd..."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, tzinfo

from ..event import new_event, now as utcnow, parse_ts
from .network import extract_network

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

_TAG = r"(?P<app>[^:\[\s]+)(?:\[(?P<pid>[^\]]*)\])?:\s?(?P<msg>.*)"
RFC3164 = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+" + _TAG + r"$", re.S)
ISO = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+" + _TAG + r"$", re.S)
RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<pid>\S+)\s+"
    r"(?P<msgid>\S+)\s+(?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+)\s?(?P<msg>.*)$", re.S)
REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[\s*(?P<msg>.*?)\s*\]$")


def parse_header(line: str, tz: tzinfo, now: datetime | None = None) -> dict | None:
    for rx, kind in ((RFC5424, "5424"), (ISO, "iso"), (RFC3164, "3164")):
        m = rx.match(line)
        if not m:
            continue
        d = m.groupdict()
        if kind == "3164":
            mon, day, hms = d["ts"].split()
            h, mi, s = map(int, hms.split(":"))
            ref = (now or utcnow()).astimezone(tz)
            ts = datetime(ref.year, MONTHS[mon], int(day), h, mi, s, tzinfo=tz)
            if ts > ref + timedelta(days=1):  # syslog no lleva año: diciembre leído en enero
                ts = ts.replace(year=ref.year - 1)
        elif d["ts"] == "-":
            ts = now or utcnow()
        else:
            ts = parse_ts(d["ts"], tz)
        pid = d.get("pid")
        return {
            "ts": ts,
            "host": None if d["host"] == "-" else d["host"],
            "app": None if d["app"] == "-" else d["app"],
            "pid": None if pid in (None, "-", "") else pid,
            "msg": d["msg"].rstrip("\r\n"),
            "pri": int(d["pri"]) if d.get("pri") else None,
        }
    return None


# --- extractores por programa -------------------------------------------------
# Cada entrada: (regex, campos fijos). Los grupos con nombre se mapean con FIELD_MAP.

FIELD_MAP = {
    "user": "user.name", "target": "user.target.name", "ip": "source.ip",
    "port": "source.port", "group": "group.name", "uid": "user.target.id",
    "method": "auth.method", "cmd": "process.command_line", "reason": "event.reason",
    "runas": "user.effective.name",
}

AUTH_FAIL = {"event.category": "authentication", "event.action": "logon", "event.outcome": "failure"}
AUTH_OK = {"event.category": "authentication", "event.action": "logon", "event.outcome": "success"}

EXTRACTORS: dict[str, list[tuple[re.Pattern, dict]]] = {
    "sshd": [
        (re.compile(r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)"), AUTH_FAIL),
        (re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"), AUTH_OK),
        # sshd registra "Invalid user" y luego "Failed password ...": no lo contamos como fallo para no duplicar
        (re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)"),
         {"event.category": "authentication", "event.action": "invalid_user"}),
    ],
    "sudo": [
        (re.compile(r"^\s*(?P<user>\S+) : (?P<reason>[^;]*?(?:incorrect password|NOT in sudoers|not allowed)[^;]*) ; .*?USER=(?P<runas>\S+) ; COMMAND=(?P<cmd>.+)$"),
         {"event.category": "process", "event.action": "sudo", "event.outcome": "failure"}),
        (re.compile(r"^\s*(?P<user>\S+) : TTY=\S+ ; PWD=.*? ; USER=(?P<runas>\S+) ; COMMAND=(?P<cmd>.+)$"),
         {"event.category": "process", "event.action": "sudo", "event.outcome": "success"}),
    ],
    "useradd": [
        (re.compile(r"^new user: name=(?P<target>[^,]+), UID=(?P<uid>\d+)"),
         {"event.category": "iam", "event.action": "user_created", "event.outcome": "success"}),
        (re.compile(r"^add '(?P<target>[^']+)' to group '(?P<group>[^']+)'"),
         {"event.category": "iam", "event.action": "group_member_added", "event.outcome": "success"}),
    ],
    "usermod": [
        (re.compile(r"^add '(?P<target>[^']+)' to group '(?P<group>[^']+)'"),
         {"event.category": "iam", "event.action": "group_member_added", "event.outcome": "success"}),
    ],
    "gpasswd": [
        (re.compile(r"^user (?P<target>\S+) added by (?P<user>\S+) to group (?P<group>\S+)"),
         {"event.category": "iam", "event.action": "group_member_added", "event.outcome": "success"}),
    ],
    "userdel": [
        (re.compile(r"^delete user '(?P<target>[^']+)'"),
         {"event.category": "iam", "event.action": "user_deleted", "event.outcome": "success"}),
    ],
    "passwd": [
        (re.compile(r"password changed for (?P<target>\S+)"),
         {"event.category": "iam", "event.action": "password_changed", "event.outcome": "success"}),
    ],
}


def extract(app: str | None, msg: str) -> dict:
    for rx, fixed in EXTRACTORS.get((app or "").lower(), ()):
        m = rx.search(msg)
        if m:
            out = dict(fixed)
            for k, v in m.groupdict().items():
                if v is not None and v != "":
                    out[FIELD_MAP[k]] = int(v) if k in ("port",) else v
            return out
    return {}


def parse_syslog(line: str, tz: tzinfo, default_host: str | None = None,
                 now: datetime | None = None) -> dict:
    """Devuelve siempre un evento; si la cabecera no se reconoce, queda como genérico."""
    line = line.rstrip("\r\n")
    hdr = parse_header(line, tz, now)
    if hdr is None:
        return new_event(now or utcnow(), default_host, "linux", None, line)

    msg, count = hdr["msg"], 1
    rep = REPEATED.match(msg)
    if rep:  # deduplicación de rsyslog
        msg, count = rep["msg"], int(rep["n"])

    ev = new_event(hdr["ts"], hdr["host"] or default_host, "linux", hdr["app"], line,
                   {"message": msg, "process.name": hdr["app"], "process.pid": hdr["pid"],
                    "syslog.priority": hdr["pri"]})
    if count > 1:
        ev["event.count"] = count
    fields = extract(hdr["app"], msg) or extract_network(hdr["app"], msg)
    if fields:
        ev.update(fields)
        if (hdr["app"] or "").lower() == "filterlog":
            ev["log.product"] = "pfsense"
    return ev
