"""Extractores para firewalls y DNS que llegan por syslog.

Firewall:
  * netfilter (iptables, nftables, UFW): "kernel: [UFW BLOCK] IN=eth0 ... SRC=… DST=… PROTO=TCP SPT=… DPT=…"
  * pfSense / OPNsense: "filterlog: 5,,,1000000103,igb0,match,block,in,4,…" (CSV)
DNS:
  * dnsmasq / Pi-hole: "query[A] ejemplo.com from 192.168.1.20", "gravity blocked ads.com is 0.0.0.0"
  * BIND: "client @0x… 192.168.1.5#53412 (ejemplo.com): query: ejemplo.com IN A +E(0)K (…)"

Campos: source.ip/port, destination.ip/port, network.transport, network.direction,
event.action firewall_allow|firewall_deny, dns.question.name, dns.question.type,
event.action dns_query|dns_blocked.
"""

from __future__ import annotations

import re

_KV = re.compile(r"\b([A-Z]+)=(\S*)")
_NF_PREFIX = re.compile(r"\[((?:UFW )?[A-Z ]+?)\]|(?:^|\s)((?:FW|IPT|NFT)?[-_ ]?(?:DROP|BLOCK|REJECT|DENY|ACCEPT|ALLOW)\w*)", re.I)
DENY_WORDS = ("DROP", "BLOCK", "REJECT", "DENY")


def _port(v):
    return int(v) if v and str(v).isdigit() else None


def parse_netfilter(msg: str) -> dict | None:
    """Línea de log de netfilter (requiere SRC= y DST=)."""
    if "SRC=" not in msg or "DST=" not in msg:
        return None
    kv = dict(_KV.findall(msg))
    head = msg.split("IN=", 1)[0].upper()
    deny = any(w in head for w in DENY_WORDS)
    allow = any(w in head for w in ("ACCEPT", "ALLOW"))
    action = "firewall_deny" if deny or not allow else "firewall_allow"
    m = _NF_PREFIX.search(msg.split("IN=", 1)[0])
    rule = (m.group(1) or m.group(2)).strip() if m else None
    direction = "inbound" if kv.get("IN") and not kv.get("OUT") else \
        "outbound" if kv.get("OUT") and not kv.get("IN") else "forward"
    return {
        "event.category": "network", "event.action": action, "event.outcome": None,
        "log.category": "firewall",
        "source.ip": kv.get("SRC"), "destination.ip": kv.get("DST"),
        "source.port": _port(kv.get("SPT")), "destination.port": _port(kv.get("DPT")),
        "network.transport": (kv.get("PROTO") or "").lower() or None,
        "network.direction": direction,
        "observer.ingress.interface": kv.get("IN") or None,
        "observer.egress.interface": kv.get("OUT") or None,
        "rule.name": rule,
    }


def parse_filterlog(msg: str) -> dict | None:
    """pfSense/OPNsense filterlog (formato CSV, IPv4 e IPv6)."""
    f = msg.strip().split(",")
    if len(f) < 9 or f[6] not in ("pass", "block", "reject"):
        return None
    out = {"event.category": "network", "log.category": "firewall", "event.outcome": None,
           "event.action": "firewall_allow" if f[6] == "pass" else "firewall_deny",
           "rule.id": f[3] or f[0], "observer.ingress.interface": f[4],
           "network.direction": {"in": "inbound", "out": "outbound"}.get(f[7], f[7])}
    try:
        if f[8] == "4":
            proto, src, dst, rest = f[16].lower(), f[18], f[19], f[20:]
        elif f[8] == "6":
            proto, src, dst, rest = f[12].lower(), f[15], f[16], f[17:]
        else:
            return None
    except IndexError:
        return None
    out.update({"network.transport": proto, "source.ip": src, "destination.ip": dst})
    if proto in ("tcp", "udp") and len(rest) >= 2:
        out["source.port"], out["destination.port"] = _port(rest[0]), _port(rest[1])
    return out


_DNSMASQ_QUERY = re.compile(r"^query\[(?P<type>[A-Z0-9]+)\]\s+(?P<name>\S+)\s+from\s+(?P<client>\S+)")
_DNSMASQ_BLOCK = re.compile(
    r"^(?:gravity blocked|regex blacklisted|regex blocked|exactly blacklisted|exactly blocked|"
    r"special domain|\S*gravity\.db|\S*black\.list)\s+(?P<name>\S+)\s+is\s+(?P<answer>\S+)")
_BIND = re.compile(r"client (?:@\S+ )?(?P<client>[0-9a-fA-F:.]+)#\d+ \([^)]*\): query: (?P<name>\S+) IN (?P<type>\S+)")


def parse_dns(app: str, msg: str) -> dict | None:
    app = (app or "").lower()
    if app in ("dnsmasq", "pihole-ftl", "pihole"):
        m = _DNSMASQ_QUERY.match(msg)
        if m:
            return {"event.category": "dns", "event.action": "dns_query", "log.category": "dns",
                    "dns.question.name": m["name"].rstrip(".").lower(), "dns.question.type": m["type"],
                    "source.ip": m["client"]}
        m = _DNSMASQ_BLOCK.match(msg)
        if m:
            return {"event.category": "dns", "event.action": "dns_blocked", "log.category": "dns",
                    "dns.question.name": m["name"].rstrip(".").lower(), "dns.blocked": True,
                    "dns.answers": m["answer"]}
        return None
    if app == "named":
        m = _BIND.search(msg)
        if m:
            return {"event.category": "dns", "event.action": "dns_query", "log.category": "dns",
                    "dns.question.name": m["name"].rstrip(".").lower(), "dns.question.type": m["type"],
                    "source.ip": m["client"]}
    return None


def extract_network(app: str | None, msg: str) -> dict | None:
    a = (app or "").lower()
    if a == "filterlog":
        return parse_filterlog(msg)
    if a in ("dnsmasq", "pihole-ftl", "pihole", "named"):
        return parse_dns(a, msg)
    if "SRC=" in msg and "DST=" in msg:  # kernel, ulogd, ufw...
        return parse_netfilter(msg)
    return None
