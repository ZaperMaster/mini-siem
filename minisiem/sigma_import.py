"""Importación de reglas de SigmaHQ (https://github.com/SigmaHQ/sigma).

    python -m minisiem sigma-import sigma_core.zip               # release descargada
    python -m minisiem sigma-import C:/src/sigma                  # repositorio clonado
    python -m minisiem sigma-import https://.../sigma_core.zip    # descarga directa

Para cada regla:
  1. filtra por estado (stable/test) y nivel mínimo;
  2. comprueba que su logsource corresponde a algo que este SIEM recibe;
  3. traduce el logsource (servicios de Windows -> canal, auth de Linux...) y los
     nombres de campo que no coinciden (servidores web, DNS, firewall);
  4. la compila con el motor real: si usa algo no soportado, se descarta con el motivo;
  5. la escribe en rules/sigmahq/ con la misma estructura de carpetas.

Lo que había en rules/sigmahq/ se mueve antes a rules/.papelera/. Las reglas
desactivadas (disabled.txt) y las excepciones siguen valiendo tras reimportar
porque van por id.

Las reglas de SigmaHQ se distribuyen con la Detection Rule License (DRL) 1.1, que
exige mantener la atribución: se conservan los campos author y references.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
import urllib.request
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

import yaml

from .rules import LEVELS, RuleError, build_correlation, build_rule

log = logging.getLogger(__name__)
DEFAULT_URL = "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_core.zip"

# --- logsources soportados ------------------------------------------------------------------

# Categorías de Windows que producen nuestros parsers (Sysmon, 4688, PowerShell)
WINDOWS_CATEGORIES = {
    "process_creation", "process_access", "process_termination", "process_tampering",
    "network_connection", "dns_query", "file_event", "file_delete", "file_delete_detected",
    "create_stream_hash", "registry_event", "registry_add", "registry_delete", "registry_set",
    "registry_rename", "image_load", "create_remote_thread", "pipe_created",
    "ps_script", "ps_module", "ps_classic_start", "ps_classic_provider_start", "ps_classic_script",
    "driver_load", "wmi_event", "file_change", "sysmon_status", "sysmon_error",
}
# Servicio de Sigma -> nombre del canal del Event Log (en minúsculas, como log.service)
WINDOWS_SERVICES = {
    "security": "security", "system": "system", "application": "application",
    "sysmon": "sysmon", "powershell": "powershell", "powershell-classic": "powershell-classic",
    "taskscheduler": "microsoft-windows-taskscheduler/operational",
    "wmi": "microsoft-windows-wmi-activity/operational",
    "windefend": "microsoft-windows-windows defender/operational",
    "bits-client": "microsoft-windows-bits-client/operational",
    "codeintegrity-operational": "microsoft-windows-codeintegrity/operational",
    "firewall-as": "microsoft-windows-windows firewall with advanced security/firewall",
    "ntlm": "microsoft-windows-ntlm/operational",
    "dns-client": "microsoft-windows-dns client events/operational",
    "printservice-admin": "microsoft-windows-printservice/admin",
    "printservice-operational": "microsoft-windows-printservice/operational",
    "smbclient-security": "microsoft-windows-smbclient/security",
    "terminalservices-localsessionmanager": "microsoft-windows-terminalservices-localsessionmanager/operational",
    "appxdeployment-server": "microsoft-windows-appxdeploymentserver/operational",
    "shell-core": "microsoft-windows-shell-core/operational",
    "openssh": "openssh/operational",
    "dns-server": "dns server",
    "msexchange-management": "msexchange management",
    "diagnosis-scripted": "microsoft-windows-diagnosis-scripted/operational",
    "iis-configuration": "microsoft-iis-configuration/operational",
    "microsoft-servicebus-client": "microsoft-servicebus-client",
}
LINUX_SERVICES_UNSUPPORTED = {"auditd": "no se recogen logs de auditd"}
LINUX_SERVICES_ANY = {"auth", "syslog"}   # en nuestros eventos son "cualquier log de Linux"

# Nombres de campo de Sigma -> los nuestros, por categoría
WEB_FIELDS = {
    "cs-uri-query": "url.original", "cs-uri": "url.original", "c-uri": "url.original",
    "cs-uri-stem": "url.path", "c-uri-stem": "url.path", "c-uri-query": "url.query",
    "c-useragent": "user_agent.original", "cs-user-agent": "user_agent.original",
    "sc-status": "http.response.status_code", "cs-method": "http.request.method",
    "c-ip": "source.ip", "cs-referer": "http.request.referrer", "cs-username": "user.name",
    "sc-bytes": "http.response.bytes", "cs-version": "http.version",
}
DNS_FIELDS = {"query": "dns.question.name", "record_type": "dns.question.type",
              "answer": "dns.answers", "src_ip": "source.ip"}
FIREWALL_FIELDS = {"src_ip": "source.ip", "dst_ip": "destination.ip", "src_port": "source.port",
                   "dst_port": "destination.port", "protocol": "network.transport"}
FIELD_MAPS = {"webserver": WEB_FIELDS, "dns": DNS_FIELDS, "firewall": FIREWALL_FIELDS}


class Skip(Exception):
    """La regla no se importa; el mensaje es el motivo (se agrupan en el resumen)."""


def map_logsource(ls: dict) -> tuple[dict, dict]:
    """(logsource traducido, mapa de campos) o Skip si no lo recibimos."""
    ls = {k: str(v).lower() for k, v in (ls or {}).items() if k in ("product", "service", "category")}
    product, service, category = ls.get("product"), ls.get("service"), ls.get("category")
    if product == "windows":
        if category and category not in WINDOWS_CATEGORIES:
            raise Skip(f"windows/{category}: categoría no recibida")
        if service:
            if service not in WINDOWS_SERVICES:
                raise Skip(f"windows/servicio {service}: canal no recogido")
            ls["service"] = WINDOWS_SERVICES[service]
        return ls, {}   # solo product: windows -> cualquier evento de Windows (palabras clave)
    if product == "linux":
        if category:
            raise Skip(f"linux/{category}: requiere auditd o Sysmon para Linux")
        if service in LINUX_SERVICES_UNSUPPORTED:
            raise Skip(f"linux/{service}: {LINUX_SERVICES_UNSUPPORTED[service]}")
        if service in LINUX_SERVICES_ANY:
            ls.pop("service")
        return ls, {}
    # access logs de apache y nginx comparten formato: las reglas de ambos valen
    if category in FIELD_MAPS and product in (None, "apache", "nginx"):
        return {"category": category}, FIELD_MAPS[category]
    what = "/".join(x for x in (product, service, category) if x)
    raise Skip(f"{what or 'sin logsource'}: fuente no soportada")


def _rename_key(key: str, fmap: dict) -> str:
    name, sep, mods = key.partition("|")
    return fmap.get(name, name) + sep + mods


def rename_fields(detection: dict, fmap: dict) -> dict:
    if not fmap:
        return detection

    def walk(x):
        if isinstance(x, dict):
            return {_rename_key(k, fmap): v for k, v in x.items()}
        if isinstance(x, list):
            return [walk(i) if isinstance(i, dict) else i for i in x]
        return x
    return {k: (v if k in ("condition", "timeframe") else walk(v)) for k, v in detection.items()}


# --- conversión de una regla ------------------------------------------------------------------

@dataclass
class Options:
    statuses: set = field(default_factory=lambda: {"stable", "test"})
    min_level: str = "high"
    products: set | None = None          # None = todos los soportados


def convert(doc: dict, opts: Options) -> dict:
    """Devuelve la regla lista para nuestro motor o lanza Skip."""
    if not isinstance(doc, dict) or not doc.get("title"):
        raise Skip("documento sin title")
    if doc.get("action"):
        raise Skip("colección de reglas (action: global) no soportada")
    status = str(doc.get("status", "")).lower()
    if status in ("deprecated", "unsupported"):
        raise Skip(f"status {status}")
    if "correlation" in doc:
        return dict(doc)  # se valida después, cuando se conoce el resto
    if opts.statuses and status not in opts.statuses:
        raise Skip(f"status {status or 'sin status'} (filtrado)")
    level = str(doc.get("level", "medium")).lower()
    if level not in LEVELS:
        raise Skip(f"level {level} no válido")
    if LEVELS.index(level) < LEVELS.index(opts.min_level):
        raise Skip(f"level {level} (filtrado)")
    det = doc.get("detection") or {}
    conds = det.get("condition")
    for c in conds if isinstance(conds, list) else [conds]:
        if c and "|" in str(c):
            raise Skip("condición con agregación (count) del formato antiguo")
    ls, fmap = map_logsource(doc.get("logsource") or {})
    if opts.products and (ls.get("product") or "otros") not in opts.products:
        raise Skip(f"producto {ls.get('product') or 'otros'} (filtrado)")
    out = dict(doc)
    out["logsource"] = ls
    out["detection"] = rename_fields(det, fmap)
    if fmap and out.get("fields"):
        out["fields"] = [fmap.get(f, f) for f in out["fields"]]
    out.pop("tests", None)
    try:
        build_rule(out, "", {})
    except (RuleError, re.error, ValueError, TypeError, KeyError) as exc:
        msg = str(exc)
        m = re.match(r"modificador no soportado: (.+)", msg)
        raise Skip(f"modificador no soportado: {m[1]}" if m else f"no compila: {msg[:80]}")
    return out


# --- lectura de la fuente ------------------------------------------------------------------------

def iter_source(source: str):
    """(ruta relativa, texto) de cada .yml de reglas en una carpeta, un zip o una URL."""
    if re.match(r"^https?://", source):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sigma.zip"
            log.info("descargando %s", source)
            req = urllib.request.Request(source, headers={"User-Agent": "mini-siem"})
            with urllib.request.urlopen(req, timeout=120) as r, open(target, "wb") as fh:
                shutil.copyfileobj(r, fh)
            yield from iter_source(str(target))
        return
    p = Path(source)
    if p.is_file() and zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            for info in z.infolist():
                name = info.filename
                if name.endswith((".yml", ".yaml")) and _is_rule_path(name) and info.file_size < 2_000_000:
                    yield _rel(name), z.read(info).decode("utf-8", "replace")
        return
    if p.is_dir():
        for f in sorted(p.rglob("*")):
            rel = f.relative_to(p).as_posix()
            if f.suffix in (".yml", ".yaml") and _is_rule_path(rel) and f.stat().st_size < 2_000_000:
                yield _rel(rel), f.read_text(encoding="utf-8", errors="replace")
        return
    raise FileNotFoundError(f"no existe o no es una carpeta/zip de reglas: {source}")


def _is_rule_path(path: str) -> bool:
    # en el repo: rules/, rules-threat-hunting/, rules-emerging-threats/...; se ignoran
    # deprecated/, tests/, documentación y otras herramientas
    parts = path.replace("\\", "/").split("/")
    return any(p.startswith("rules") for p in parts) and "deprecated" not in parts \
        and not any(p.startswith(".") for p in parts)


def _rel(path: str) -> str:
    """Desde la carpeta rules*/ en adelante (sin el prefijo del zip)."""
    parts = path.replace("\\", "/").split("/")
    i = next(i for i, p in enumerate(parts) if p.startswith("rules"))
    return "/".join(parts[i:])


# --- importación ---------------------------------------------------------------------------------

@dataclass
class ImportReport:
    read: int = 0
    imported: int = 0
    correlations: int = 0
    skipped: Counter = field(default_factory=Counter)
    by_category: Counter = field(default_factory=Counter)
    dest: str = ""

    def lines(self, top: int = 12) -> list[str]:
        out = [f"leídas {self.read}, importadas {self.imported}"
               + (f" (+{self.correlations} correlaciones)" if self.correlations else "")
               + f", descartadas {sum(self.skipped.values())}"]
        if self.by_category:
            out.append("importadas por fuente: " + ", ".join(f"{k} {v}" for k, v in self.by_category.most_common(8)))
        if self.skipped:
            out.append("motivos de descarte más comunes:")
            out += [f"  {n:>5}  {why}" for why, n in self.skipped.most_common(top)]
        return out


def run_import(source: str, rules_dir: Path, opts: Options | None = None, dry_run: bool = False,
               dest_name: str = "sigmahq") -> ImportReport:
    opts = opts or Options()
    rep = ImportReport()
    accepted: dict[str, tuple[str, dict]] = {}   # rel -> (texto, doc convertido)
    pending_corr: list[tuple[str, dict]] = []
    seen_ids: set[str] = set()
    for rel, text in iter_source(source):
        try:
            docs = [d for d in yaml.safe_load_all(text) if d]
        except yaml.YAMLError:
            rep.skipped["YAML no válido"] += 1
            continue
        for n, doc in enumerate(docs):
            rep.read += 1
            try:
                out = convert(doc, opts)
            except Skip as exc:
                rep.skipped[_bucket(str(exc))] += 1
                continue
            rid = str(out.get("id") or out["title"])
            if rid in seen_ids:
                rep.skipped["id duplicado"] += 1
                continue
            seen_ids.add(rid)
            key = rel if len(docs) == 1 else f"{rel[:-4]}_{n}.yml"
            if "correlation" in out:
                pending_corr.append((key, out))
            else:
                accepted[key] = out

    # correlaciones: solo si sus reglas base se importaron (van por `name`)
    names = {d.get("name") for d in accepted.values() if d.get("name")}
    for key, doc in pending_corr:
        refs = (doc.get("correlation") or {}).get("rules") or []
        refs = [refs] if isinstance(refs, str) else refs
        if not set(refs) <= names:
            rep.skipped["correlación sin sus reglas base"] += 1
            continue
        try:
            build_correlation(doc, key)
        except (RuleError, KeyError, ValueError, TypeError) as exc:
            rep.skipped[_bucket(f"correlación no soportada: {exc}")] += 1
            continue
        accepted[key] = doc
        rep.correlations += 1
    rep.imported = len(accepted) - rep.correlations
    for doc in accepted.values():
        ls = doc.get("logsource") or {}
        if "correlation" not in doc:
            rep.by_category[ls.get("category") or ls.get("service") or ls.get("product") or "?"] += 1

    dest = Path(rules_dir) / dest_name
    rep.dest = str(dest)
    if dry_run:
        return rep
    tmp = Path(rules_dir) / f".{dest_name}.nuevo"
    if tmp.exists():
        shutil.rmtree(tmp)
    stamp = date.today().isoformat()
    for key, doc in accepted.items():
        target = tmp / _rel_dest(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        header = (f"# Importada de SigmaHQ ({key}) el {stamp} con `minisiem sigma-import`.\n"
                  "# NO EDITAR: se sobrescribe al reimportar. Para ajustarla usa excepciones\n"
                  "# o desactívala en el panel. Licencia: Detection Rule License (DRL) 1.1.\n")
        target.write_text(header + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False,
                                                  width=1000), encoding="utf-8", newline="\n")
    (tmp / "LEEME.txt").write_text(
        "Reglas importadas de SigmaHQ (https://github.com/SigmaHQ/sigma).\n"
        "Licencia: Detection Rule License (DRL) 1.1 - https://github.com/SigmaHQ/Detection-Rule-License\n"
        f"Importadas el {stamp}: {rep.imported} reglas y {rep.correlations} correlaciones.\n"
        "Esta carpeta se reemplaza entera en cada importación.\n", encoding="utf-8")
    if dest.exists():
        trash = Path(rules_dir) / ".papelera"
        trash.mkdir(exist_ok=True)
        os.replace(dest, trash / f"{dest_name}-{datetime.now():%Y%m%d-%H%M%S}")
    os.replace(tmp, dest)
    return rep


def _rel_dest(key: str) -> str:
    # rules/windows/process_creation/x.yml -> windows/process_creation/x.yml
    parts = key.split("/")
    if parts[0] == "rules":
        parts = parts[1:]
    else:  # rules-threat-hunting/... -> threat-hunting/...
        parts[0] = parts[0].replace("rules-", "")
    return "/".join(parts)


def _bucket(reason: str) -> str:
    """Agrupa motivos parecidos para que el resumen sea legible."""
    reason = re.sub(r"no compila: .*", "no compila con este motor", reason)
    return reason
