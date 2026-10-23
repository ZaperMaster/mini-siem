"""Normalización de eventos de Windows.

Acepta:
  * XML de eventos (wevtutil, Get-WinEvent ... .ToXml(), export de EVTX)
  * JSON plano (agents/forward-winevents.ps1, NXLog) o anidado al estilo Winlogbeat
Los campos originales (EventID, TargetUserName, LogonType...) se conservan tal cual,
así que muchas reglas de SigmaHQ funcionan sin cambios.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import tzinfo

from ..event import new_event, now as utcnow, parse_ts

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# EventID -> (category, action, outcome)
EVENT_MAP = {
    4624: ("authentication", "logon", "success"),
    4625: ("authentication", "logon", "failure"),
    4634: ("authentication", "logoff", "success"),
    4648: ("authentication", "explicit_credentials", "success"),
    4672: ("iam", "special_privileges_assigned", "success"),
    4688: ("process", "process_created", "success"),
    4720: ("iam", "user_created", "success"),
    4722: ("iam", "user_enabled", "success"),
    4724: ("iam", "password_reset", "success"),
    4726: ("iam", "user_deleted", "success"),
    4728: ("iam", "group_member_added", "success"),   # grupo global
    4732: ("iam", "group_member_added", "success"),   # grupo local (Administradores)
    4756: ("iam", "group_member_added", "success"),   # grupo universal
    4740: ("iam", "account_locked_out", "success"),
    1102: ("configuration", "audit_log_cleared", "success"),
    7045: ("configuration", "service_installed", "success"),
}
LOGON_IDS = {4624, 4625, 4634, 4648}

PS_MODERN = {4103: "ps_module", 4104: "ps_script"}
PS_CLASSIC = {400: "ps_classic_start", 600: "ps_classic_provider_start", 800: "ps_classic_script"}

# Sysmon (canal Microsoft-Windows-Sysmon/Operational): EventID -> (categoría Sigma, acción, categoría)
SYSMON_MAP = {
    1: ("process_creation", "process_created", "process"),
    2: ("file_change", "file_time_changed", "file"),
    3: ("network_connection", "network_connection", "network"),
    4: ("sysmon_status", "sysmon_state_changed", "configuration"),
    5: ("process_termination", "process_terminated", "process"),
    6: ("driver_load", "driver_loaded", "driver"),
    7: ("image_load", "image_loaded", "process"),
    8: ("create_remote_thread", "remote_thread_created", "process"),
    10: ("process_access", "process_accessed", "process"),
    11: ("file_event", "file_created", "file"),
    12: ("registry_add", "registry_key_changed", "registry"),
    13: ("registry_set", "registry_value_set", "registry"),
    14: ("registry_rename", "registry_key_renamed", "registry"),
    15: ("create_stream_hash", "file_stream_created", "file"),
    16: ("sysmon_status", "sysmon_config_changed", "configuration"),
    17: ("pipe_created", "pipe_created", "process"),
    19: ("wmi_event", "wmi_filter", "process"),
    20: ("wmi_event", "wmi_consumer", "process"),
    21: ("wmi_event", "wmi_binding", "process"),
    22: ("dns_query", "dns_query", "dns"),
    23: ("file_delete", "file_deleted", "file"),
    25: ("process_tampering", "process_tampered", "process"),
    26: ("file_delete_detected", "file_deleted", "file"),
    255: ("sysmon_error", "sysmon_error", "configuration"),
}
GROUP_IDS = {4728, 4732, 4756}
_CN = re.compile(r"^CN=((?:[^,\\]|\\.)+)", re.I)


def _clean(v):
    return None if v in (None, "", "-") else v


def parse_xml_event(elem: ET.Element) -> dict:
    """<Event> XML -> dict plano con System + EventData."""
    sys = elem.find(f"{NS}System")
    rec = {
        "EventID": int(sys.findtext(f"{NS}EventID")),
        "TimeCreated": sys.find(f"{NS}TimeCreated").get("SystemTime"),
        "Computer": sys.findtext(f"{NS}Computer"),
        "Channel": sys.findtext(f"{NS}Channel"),
        "RecordId": int(sys.findtext(f"{NS}EventRecordID") or 0),
        "Provider": sys.find(f"{NS}Provider").get("Name"),
        "Level": sys.findtext(f"{NS}Level"),
        "Keywords": sys.findtext(f"{NS}Keywords"),
    }
    unnamed = []
    for d in elem.iterfind(f"{NS}EventData/{NS}Data"):
        if d.get("Name"):
            rec[d.get("Name")] = d.text
        elif d.text:
            unnamed.append(d.text)
    if unnamed:  # Application, PowerShell clásico...: Sigma los busca en el campo Data
        rec["Data"] = "\n".join(unnamed)
    for wrapper in elem.iterfind(f"{NS}UserData/*"):  # p. ej. 1102 LogFileCleared
        for child in wrapper:
            rec.setdefault(child.tag.rpartition("}")[2], child.text)
    return rec


def parse_xml_events(text: str) -> list[dict]:
    """Uno o varios <Event> concatenados (con o sin elemento raíz)."""
    text = re.sub(r"<\?xml[^>]*\?>", "", text).strip()
    if not text:
        return []
    root = ET.fromstring(f"<Events>{text}</Events>")
    events = root.iter(f"{NS}Event")
    return [parse_xml_event(e) for e in events]


def _flatten(rec: dict) -> dict:
    """Admite el formato anidado de Winlogbeat y claves alternativas de NXLog."""
    out = dict(rec)
    wl = rec.get("winlog")
    if isinstance(wl, dict):
        out.update(wl.get("event_data") or {})
        out.setdefault("EventID", wl.get("event_id"))
        out.setdefault("Computer", wl.get("computer_name"))
        out.setdefault("Channel", wl.get("channel"))
        out.setdefault("TimeCreated", rec.get("@timestamp"))
    for nested in ("EventData", "event_data"):
        if isinstance(rec.get(nested), dict):
            out.update(rec[nested])
    if isinstance(wl, dict):
        out.setdefault("Provider", wl.get("provider_name"))
    for alt, key in (("Id", "EventID"), ("event_id", "EventID"), ("Hostname", "Computer"),
                     ("MachineName", "Computer"), ("EventTime", "TimeCreated"),
                     ("SystemTime", "TimeCreated")):
        if alt in out and key not in out:
            out[key] = out[alt]
    return out


def looks_like_windows(rec: dict) -> bool:
    return any(k in rec for k in ("EventID", "Id", "event_id", "winlog"))


def _is_sysmon(r: dict) -> bool:
    return "sysmon" in str(r.get("Channel") or "").lower() or "sysmon" in str(r.get("Provider") or "").lower()


def _basename(path):
    return str(path).replace("/", "\\").rsplit("\\", 1)[-1] if path else None


def _user(value):
    """'DOMINIO\\usuario' -> ('usuario', 'DOMINIO')."""
    if not value or value == "-":
        return None, None
    dom, _, user = str(value).rpartition("\\")
    return user, dom or None


def _int(v):
    return int(v) if v is not None and str(v).isdigit() else None


def _sysmon(ev: dict, r: dict, eid: int) -> None:
    sigma_cat, action, cat = SYSMON_MAP.get(eid, (None, f"sysmon_{eid}", None))
    ev.update({"log.service": "sysmon", "log.category": sigma_cat, "event.category": cat,
               "event.action": action, "event.outcome": "success" if sigma_cat else None})
    image = _clean(r.get("Image")) or _clean(r.get("SourceImage"))
    ev["process.executable"] = image
    ev["process.name"] = _basename(image)
    ev["process.pid"] = _int(r.get("ProcessId") or r.get("SourceProcessId"))
    ev["user.name"], ev["user.domain"] = _user(r.get("User") or r.get("SourceUser"))
    if eid == 1:
        ev["process.command_line"] = _clean(r.get("CommandLine"))
        ev["process.parent.executable"] = _clean(r.get("ParentImage"))
        ev["process.parent.name"] = _basename(r.get("ParentImage"))
        ev["process.parent.command_line"] = _clean(r.get("ParentCommandLine"))
        ev["process.hash"] = _clean(r.get("Hashes"))
    elif eid == 3:
        ev["network.transport"] = (r.get("Protocol") or "").lower() or None
        ev["network.direction"] = "outbound" if str(r.get("Initiated")).lower() == "true" else "inbound"
        ev["source.ip"] = _clean(r.get("SourceIp"))
        ev["source.port"] = _int(r.get("SourcePort"))
        ev["destination.ip"] = _clean(r.get("DestinationIp"))
        ev["destination.port"] = _int(r.get("DestinationPort"))
        ev["destination.domain"] = _clean(r.get("DestinationHostname"))
    elif eid == 10:
        ev["process.target.executable"] = _clean(r.get("TargetImage"))
        ev["process.target.name"] = _basename(r.get("TargetImage"))
    elif eid == 6:
        ev["file.path"] = _clean(r.get("ImageLoaded"))
    elif eid in (2, 11, 15, 23, 26):
        ev["file.path"] = _clean(r.get("TargetFilename"))
    elif eid in (12, 13, 14):
        ev["registry.path"] = _clean(r.get("TargetObject"))
        ev["registry.data"] = _clean(r.get("Details"))
        if eid == 12 and str(r.get("EventType", "")).lower() == "deletekey":
            ev["log.category"] = "registry_delete"
            ev["event.action"] = "registry_key_deleted"
    elif eid == 22:
        ev["dns.question.name"] = _clean(r.get("QueryName"))
        ev["dns.answers"] = _clean(r.get("QueryResults"))
    what = (ev.get("process.command_line") or ev.get("dns.question.name") or ev.get("file.path")
            or ev.get("registry.path") or ev.get("process.target.executable")
            or (f"{ev.get('destination.ip')}:{ev.get('destination.port')}" if eid == 3 else None) or "")
    ev["message"] = f"Sysmon {eid} {action} {ev.get('process.name') or '-'} {what}".strip()


def normalize_windows(rec: dict, tz: tzinfo, original: str | None = None) -> dict:
    r = _flatten(rec)
    eid = int(r.get("EventID"))
    r["EventID"] = eid
    ts = parse_ts(r["TimeCreated"], tz) if r.get("TimeCreated") else utcnow()
    channel = r.get("Channel") or "Security"
    if r.get("Provider") and not r.get("Provider_Name"):
        r["Provider_Name"] = r["Provider"]  # nombre del campo en las reglas de Sigma
    ev = new_event(ts, r.get("Computer"), "windows", str(channel).lower(), original or str(rec))
    channel_l = str(channel).lower()
    if "powershell" in channel_l:
        # Sigma: service powershell (Operational) y powershell-classic ("Windows PowerShell")
        classic = channel_l == "windows powershell"
        ev["log.service"] = "powershell-classic" if classic else "powershell"
        ev["log.category"] = (PS_CLASSIC if classic else PS_MODERN).get(eid)
    if _is_sysmon(r):
        for k, v in r.items():
            if k not in ("winlog", "EventData", "event_data") and "." not in k:
                ev[k] = v
        ev["event.code"] = eid
        _sysmon(ev, r, eid)
        return ev
    # campos originales (sin pisar los normalizados)
    for k, v in r.items():
        if k not in ("winlog", "EventData", "event_data") and "." not in k:
            ev[k] = v

    cat, action, outcome = EVENT_MAP.get(eid, (None, f"event_{eid}", None))
    ev.update({"event.category": cat, "event.action": action, "event.outcome": outcome,
               "event.code": eid})

    if eid in LOGON_IDS:
        ev["user.name"] = _clean(r.get("TargetUserName"))
        ev["user.domain"] = _clean(r.get("TargetDomainName"))
        ev["source.ip"] = _clean(r.get("IpAddress"))
        port = _clean(r.get("IpPort"))
        ev["source.port"] = int(port) if port and str(port).isdigit() else None
        ev["source.hostname"] = _clean(r.get("WorkstationName"))
        if r.get("LogonType") is not None and str(r["LogonType"]).isdigit():
            ev["LogonType"] = int(r["LogonType"])
    elif eid in GROUP_IDS:
        ev["user.name"] = _clean(r.get("SubjectUserName"))
        ev["group.name"] = _clean(r.get("TargetUserName"))
        ev["group.id"] = _clean(r.get("TargetSid"))
        member = _clean(r.get("MemberName"))
        m = _CN.match(member or "")
        ev["user.target.name"] = m.group(1) if m else member
        ev["user.target.id"] = _clean(r.get("MemberSid"))
    elif cat == "iam":
        ev["user.name"] = _clean(r.get("SubjectUserName"))
        ev["user.target.name"] = _clean(r.get("TargetUserName"))
        ev["user.target.id"] = _clean(r.get("TargetSid"))
    elif eid == 4688:
        ev["log.category"] = "process_creation"
        ev["user.name"] = _clean(r.get("SubjectUserName"))
        ev["process.executable"] = _clean(r.get("NewProcessName"))
        ev["process.name"] = _basename(r.get("NewProcessName"))
        ev["process.command_line"] = _clean(r.get("CommandLine"))
        ev["process.parent.executable"] = _clean(r.get("ParentProcessName"))
        ev["process.parent.name"] = _basename(r.get("ParentProcessName"))
        # alias con los nombres de Sysmon, que son los que usan las reglas de SigmaHQ
        ev.setdefault("Image", ev["process.executable"])
        ev.setdefault("ParentImage", ev["process.parent.executable"])
    elif eid == 1102:
        ev["user.name"] = _clean(r.get("SubjectUserName"))

    who = ev.get("user.name") or "-"
    tgt = ev.get("user.target.name") or ev.get("user.target.id")
    ev["message"] = f"EventID {eid} {action} user={who}" + (f" target={tgt}" if tgt else "") + \
        (f" group={ev['group.name']}" if ev.get("group.name") else "") + \
        (f" from={ev['source.ip']}" if ev.get("source.ip") else "")
    return ev
