"""Enriquecimiento de eventos antes de pasar por las reglas.

Campos que añade (si hay datos):
    source.ip_type                 private | public | loopback | link_local | multicast | reserved
    source.geo.country_iso_code    ES, US...      (GeoIP)
    source.geo.country_name / source.geo.city_name
    source.as.number / source.as.organization.name   (base de datos ASN)
    threat.matched                 true si la IP está en alguna lista de amenazas
    threat.feeds                   [nombres de las listas]
    host.known                     false si el equipo no está en el inventario
    host.criticality / host.role / host.owner / host.tags
    source.asset.name              si la IP de origen es un equipo inventariado

Las reglas pueden usar todos estos campos; p. ej. `threat.matched: true` o
`source.geo.country_iso_code|expand: '%paises_permitidos%'`.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import re
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .mmdb import InvalidDatabaseError, Reader
from .rules import LEVELS

log = logging.getLogger(__name__)
CRITICALITY = ("low", "medium", "high", "critical")
_ISO_ARTICLE = re.compile(r"\s*\((?:el|la|los|las)\)|,\s*$")
# DB-IP da los nombres en español con la forma oficial ISO ("Rusia, (la) Federación de");
# para los países que más salen en un SIEM se usa el nombre corriente
COMMON_NAMES_ES = {
    "US": "Estados Unidos", "GB": "Reino Unido", "RU": "Rusia", "KR": "Corea del Sur",
    "KP": "Corea del Norte", "IR": "Irán", "NL": "Países Bajos", "VN": "Vietnam", "TW": "Taiwán",
    "BO": "Bolivia", "VE": "Venezuela", "TZ": "Tanzania", "SY": "Siria", "MD": "Moldavia",
    "LA": "Laos", "CZ": "Chequia", "DO": "República Dominicana", "PH": "Filipinas",
    "AE": "Emiratos Árabes Unidos", "CD": "República Democrática del Congo", "CN": "China",
    "HK": "Hong Kong", "MO": "Macao", "PS": "Palestina", "MK": "Macedonia del Norte",
    "AX": "Islas Åland", "VG": "Islas Vírgenes Británicas", "VI": "Islas Vírgenes de EE. UU.",
}


def _country_name(iso: str, names: dict) -> str | None:
    if iso in COMMON_NAMES_ES:
        return COMMON_NAMES_ES[iso]
    name = names.get("es") or names.get("en") or ""
    return re.sub(r"\s{2,}", " ", _ISO_ARTICLE.sub("", name)).strip() or None
_LAN_NETS = {4: [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                   "100.64.0.0/10")],
             6: [ipaddress.ip_network("fc00::/7")]}


def ip_type(ip) -> str | None:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.is_loopback:
        return "loopback"
    if a.is_link_local:
        return "link_local"
    if a.is_multicast:
        return "multicast"
    # "private" solo para redes de LAN de verdad; ipaddress también llama privadas a
    # rangos de documentación (TEST-NET) y otros reservados, que no son de tu red
    if any(a in n for n in _LAN_NETS[a.version]):
        return "private"
    if a.is_global:
        return "public"
    return "reserved"


# --- GeoIP ------------------------------------------------------------------------------

class GeoIP:
    """Una o varias bases MMDB (país/ciudad y ASN). Admite los esquemas de MaxMind
    GeoLite2 y de DB-IP Lite, que usan los mismos nombres de campo."""

    def __init__(self, paths: list[str | Path]):
        self.readers = []
        for p in paths:
            try:
                self.readers.append(Reader(p))
            except (OSError, InvalidDatabaseError, KeyError) as exc:
                log.warning("GeoIP: no se pudo abrir %s: %s", p, exc)

    def lookup(self, ip: str, prefix: str = "source") -> dict:
        out = self._lookup(ip)
        if prefix != "source":
            out = {prefix + k[len("source"):]: v for k, v in out.items()}
        return out

    def _lookup(self, ip: str) -> dict:
        out = {}
        for r in self.readers:
            try:
                rec = r.get(ip)
            except (ValueError, InvalidDatabaseError, IndexError):
                continue
            if not isinstance(rec, dict):
                continue
            country = rec.get("country") or rec.get("registered_country") or {}
            if country.get("iso_code"):
                out["source.geo.country_iso_code"] = country["iso_code"]
                out["source.geo.country_name"] = _country_name(country["iso_code"], country.get("names") or {})
            loc = rec.get("location") or {}
            if loc.get("latitude") is not None and loc.get("longitude") is not None:
                out["source.geo.location.lat"] = loc["latitude"]
                out["source.geo.location.lon"] = loc["longitude"]
            city = (rec.get("city") or {}).get("names") or {}
            if city:
                out["source.geo.city_name"] = city.get("es") or city.get("en")
            if rec.get("autonomous_system_number"):
                out["source.as.number"] = rec["autonomous_system_number"]
                out["source.as.organization.name"] = rec.get("autonomous_system_organization")
        return out

    def describe(self) -> list[str]:
        return [f"{r.path.name} ({r.database_type})" for r in self.readers]

    def close(self):
        for r in self.readers:
            r.close()


# --- listas de amenazas -------------------------------------------------------------------

_IP_TOKEN = re.compile(r"^[0-9a-fA-F:.]+(?:/\d{1,3})?$")


class IPSet:
    """Conjunto de IPs/redes con búsqueda rápida (un set por longitud de prefijo)."""

    def __init__(self):
        self.nets = {4: {}, 6: {}}
        self.size = 0

    def add(self, text: str) -> bool:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return False
        bits = net.max_prefixlen
        self.nets[net.version].setdefault(net.prefixlen, set()).add(
            int(net.network_address) >> (bits - net.prefixlen))
        self.size += 1
        return True

    def __contains__(self, ip) -> bool:
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        n, bits = int(a), a.max_prefixlen
        return any((n >> (bits - p)) in s for p, s in self.nets[a.version].items())


_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_SINKHOLES = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def _is_net(token: str) -> bool:
    try:
        ipaddress.ip_network(token, strict=False)
        return True
    except ValueError:
        return False


def parse_feed(text: str) -> list[str]:
    """IPs, redes o dominios, uno por línea. Admite comentarios con # o ; (Spamhaus
    DROP), varias columnas (se coge la primera) y el formato hosts de las listas de
    bloqueo DNS ("0.0.0.0 dominio-malo.com")."""
    out = []
    for line in text.splitlines():
        parts = re.split(r"[\s;#,]+", line.strip())
        token = parts[0] if parts else ""
        if token in _SINKHOLES and len(parts) > 1 and parts[1]:
            token = parts[1]
        token = token.lower().rstrip(".")
        if not token or token in _SINKHOLES:
            continue
        if _IP_TOKEN.match(token) and _is_net(token):
            out.append(token)
        elif _DOMAIN.match(token):
            out.append(token)
    return out


@dataclass
class Feed:
    name: str
    path: Path
    url: str | None = None


class ThreatIntel:
    """Listas de IPs/redes y de dominios. Un dominio de la lista cubre sus subdominios."""

    def __init__(self, feeds: list[Feed]):
        self.feeds = feeds
        self.sets: dict[str, IPSet] = {}
        self.domains: dict[str, set] = {}
        for f in feeds:
            s, d = IPSet(), set()
            if f.path.exists():
                for token in parse_feed(f.path.read_text(encoding="utf-8", errors="replace")):
                    if not s.add(token):
                        d.add(token)
            elif not f.url:
                log.warning("lista de amenazas %s: no existe %s", f.name, f.path)
            self.sets[f.name] = s
            self.domains[f.name] = d

    def lookup(self, ip) -> list[str]:
        return [name for name, s in self.sets.items() if s.size and ip in s]

    def lookup_domain(self, name) -> list[str]:
        labels = str(name).lower().rstrip(".").split(".")
        candidates = {".".join(labels[i:]) for i in range(len(labels) - 1)}
        return [feed for feed, d in self.domains.items() if d and candidates & d]

    def describe(self) -> list[dict]:
        out = []
        for f in self.feeds:
            mtime = f.path.stat().st_mtime if f.path.exists() else None
            out.append({"name": f.name, "entries": self.sets[f.name].size + len(self.domains[f.name]),
                        "url": f.url,
                        "updated": datetime.fromtimestamp(mtime, timezone.utc).isoformat(timespec="seconds")
                        if mtime else None})
        return out


def update_feeds(feeds: list[Feed], timeout: float = 60) -> list[tuple[str, bool, str]]:
    """Descarga las listas con `url`. Solo sustituye el fichero si la descarga trae IPs."""
    results = []
    for f in feeds:
        if not f.url:
            continue
        try:
            req = urllib.request.Request(f.url, headers={"User-Agent": "mini-siem/0.1"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                text = r.read(50_000_000).decode("utf-8", "replace")
            n = len(parse_feed(text))
            if not n:
                raise ValueError("la descarga no contiene IPs (¿URL correcta?)")
            f.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = f.path.with_suffix(f.path.suffix + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(f.path)
            results.append((f.name, True, f"{n} entradas"))
        except (OSError, ValueError) as exc:
            results.append((f.name, False, str(exc)))
    return results


# --- inventario de equipos -----------------------------------------------------------------

@dataclass
class Asset:
    name: str
    patterns: list = field(default_factory=list)   # host.name (con comodines)
    ips: IPSet = field(default_factory=IPSet)
    criticality: str = "medium"
    role: str | None = None
    owner: str | None = None
    tags: list = field(default_factory=list)
    description: str = ""
    silence_after: float | None = None   # None = el de heartbeat.after; -1 = nunca


def load_assets(path: Path) -> list[Asset]:
    if not path or not path.exists():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or []
    if not isinstance(data, list):
        raise ValueError(f"{path}: debe ser una lista de equipos")
    assets = []
    for i, d in enumerate(data, 1):
        if not isinstance(d, dict) or not d.get("name"):
            raise ValueError(f"{path}: el equipo #{i} necesita 'name'")
        crit = d.get("criticality", "medium")
        if crit not in CRITICALITY:
            raise ValueError(f"{path}: criticality de {d['name']} debe ser {'/'.join(CRITICALITY)}")
        hosts = d.get("hosts") or [d["name"]]
        a = Asset(name=str(d["name"]), patterns=[str(h).lower() for h in
                                                 (hosts if isinstance(hosts, list) else [hosts])],
                  criticality=crit, role=d.get("role"), owner=d.get("owner"),
                  tags=list(d.get("tags") or []), description=d.get("description", ""))
        silence = d.get("silence_after")
        if silence in ("never", "nunca", 0, False):
            a.silence_after = -1
        elif silence is not None:
            from .rules import RuleError, parse_timespan
            try:
                a.silence_after = parse_timespan(silence)
            except RuleError as exc:
                raise ValueError(f"{path}: silence_after de {d['name']}: {exc}") from exc
        ips = d.get("ips") or []
        for ip in ips if isinstance(ips, list) else [ips]:
            if not a.ips.add(str(ip)):
                raise ValueError(f"{path}: IP no válida en {d['name']}: {ip}")
        assets.append(a)
    return assets


# --- enriquecedor ------------------------------------------------------------------------------

DEFAULT_ADJUST = {"critical": 1, "high": 0, "medium": 0, "low": -1}


class Enricher:
    def __init__(self, geo: GeoIP | None = None, intel: ThreatIntel | None = None,
                 assets: list[Asset] | None = None, level_adjust: dict | None = None):
        self.geo = geo
        self.intel = intel
        self.assets = assets or []
        self.level_adjust = DEFAULT_ADJUST if level_adjust is None else level_adjust
        self._geo_cache: dict[str, dict] = {}
        self._host_cache: dict[str, Asset | None] = {}

    @classmethod
    def from_config(cls, cfg: dict) -> "Enricher":
        e = cfg.get("enrichment") or {}
        geo = GeoIP(e.get("geoip") or []) if e.get("geoip") else None
        feeds = feeds_from_config(cfg)
        intel = ThreatIntel(feeds) if feeds else None
        assets = load_assets(Path(cfg["assets_file"])) if cfg.get("assets_file") else []
        adjust = (cfg.get("assets") or {}).get("level_adjust")
        return cls(geo, intel, assets, adjust)

    # --- eventos ---
    def asset_for_host(self, host) -> Asset | None:
        if not host:
            return None
        key = str(host).lower()
        if key not in self._host_cache:
            self._host_cache[key] = next(
                (a for a in self.assets if any(fnmatch.fnmatchcase(key, p) for p in a.patterns)), None)
            if len(self._host_cache) > 10000:
                self._host_cache.clear()
        return self._host_cache[key]

    def asset_for_ip(self, ip) -> Asset | None:
        return next((a for a in self.assets if a.ips.size and ip in a.ips), None)

    THREAT_FIELDS = (("source.ip", "ip"), ("destination.ip", "ip"), ("dns.question.name", "domain"),
                     ("destination.domain", "domain"), ("url.domain", "domain"))

    def _geo(self, ip: str, prefix: str) -> dict:
        if ip not in self._geo_cache:
            if len(self._geo_cache) > 50000:
                self._geo_cache.clear()
            self._geo_cache[ip] = self.geo.lookup(ip)
        out = self._geo_cache[ip]
        return out if prefix == "source" else {prefix + k[len("source"):]: v for k, v in out.items()}

    def apply(self, ev: dict) -> dict:
        for prefix in ("source", "destination"):
            ip = ev.get(f"{prefix}.ip")
            if not ip:
                continue
            kind = ip_type(ip)
            ev[f"{prefix}.ip_type"] = kind
            if kind == "public" and self.geo:
                ev.update(self._geo(ip, prefix))
            if self.assets:
                a = self.asset_for_ip(ip)
                if a:
                    ev[f"{prefix}.asset.name"] = a.name
        if self.intel:
            feeds, first = [], None
            for field, kind in self.THREAT_FIELDS:
                value = ev.get(field)
                if not value:
                    continue
                hits = self.intel.lookup(value) if kind == "ip" else self.intel.lookup_domain(value)
                if hits:
                    feeds += [h for h in hits if h not in feeds]
                    first = first or (field, kind, value)
            if feeds:
                ev["threat.matched"] = True
                ev["threat.feeds"] = feeds
                ev["threat.indicator.field"], ev["threat.indicator.type"], ev["threat.indicator.value"] = first
        if self.assets:
            a = self.asset_for_host(ev.get("host.name"))
            ev["host.known"] = a is not None
            if a:
                ev["host.criticality"] = a.criticality
                if a.role:
                    ev["host.role"] = a.role
                if a.owner:
                    ev["host.owner"] = a.owner
                if a.tags:
                    ev["host.tags"] = a.tags
        return ev

    # --- alertas ---
    def adjust_alert(self, alert: dict) -> None:
        """Sube o baja el nivel según la criticidad del equipo afectado."""
        events = alert.get("events") or []
        crit = next((e.get("host.criticality") for e in reversed(events) if e.get("host.criticality")), None)
        step = self.level_adjust.get(crit, 0) if crit else 0
        rule = alert["rule"]
        if not step or rule["level"] == "informational":  # lo informativo no se ajusta
            return
        base = rule["level"]
        idx = min(max(LEVELS.index(base) + step, LEVELS.index("low")), len(LEVELS) - 1)
        if LEVELS[idx] != base:
            rule["base_level"] = base
            rule["level"] = LEVELS[idx]
            alert["level_reason"] = f"equipo de criticidad {crit}"

    def describe(self) -> dict:
        return {"geoip": self.geo.describe() if self.geo else [],
                "threat_feeds": self.intel.describe() if self.intel else [],
                "assets": len(self.assets)}


def feeds_from_config(cfg: dict) -> list[Feed]:
    base = Path(cfg.get("intel_dir") or "intel")
    feeds = []
    for i, f in enumerate((cfg.get("enrichment") or {}).get("threat_feeds") or []):
        if not isinstance(f, dict) or not f.get("name"):
            raise ValueError(f"enrichment.threat_feeds[{i}] necesita 'name'")
        if not re.fullmatch(r"[\w\-]+", f["name"]):
            raise ValueError(f"nombre de lista no válido: {f['name']!r}")
        # `path` relativa va dentro de intel_dir; sin `path`, intel/<name>.txt
        feeds.append(Feed(f["name"], base / (f.get("path") or f"{f['name']}.txt"), f.get("url")))
    return feeds


class EnrichmentManager:
    """Recarga el enriquecedor cuando cambian sus ficheros (inventario, listas, GeoIP)."""

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.enricher = Enricher.from_config(cfg)
        self._fp = self._fingerprint()
        self.last_error: str | None = None

    def _files(self) -> list[Path]:
        files = [Path(p) for p in ((self.cfg.get("enrichment") or {}).get("geoip") or [])]
        files += [f.path for f in feeds_from_config(self.cfg)]
        if self.cfg.get("assets_file"):
            files.append(Path(self.cfg["assets_file"]))
        return files

    def _fingerprint(self):
        out = []
        for p in self._files():
            try:
                st = p.stat()
                out.append((str(p), st.st_mtime_ns, st.st_size))
            except OSError:
                out.append((str(p), None, None))
        return tuple(out)

    def reload_if_changed(self) -> bool:
        fp = self._fingerprint()
        if fp == self._fp:
            return False
        self._fp = fp
        try:
            new = Enricher.from_config(self.cfg)
        except (ValueError, OSError, yaml.YAMLError) as exc:
            if str(exc) != self.last_error:
                log.error("enriquecimiento NO recargado, se mantiene el anterior: %s", exc)
            self.last_error = str(exc)
            return False
        old, self.enricher = self.enricher, new
        if old.geo:
            old.geo.close()
        self.last_error = None
        log.info("enriquecimiento recargado: %s", new.describe())
        return True
