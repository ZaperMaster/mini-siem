"""Mantenimiento: configuración local, copias de seguridad, actualización de la app y de
las bases de datos externas, y certificados TLS.

config.local.yaml guarda lo que no debe ir a git (contraseña, tokens de notificación,
TLS). Se fusiona encima de config.yaml y está en .gitignore.
"""

from __future__ import annotations

import gzip
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import __version__

log = logging.getLogger(__name__)
RESTART_CODE = 75          # el supervisor reinicia al instante con este código de salida
USER_AGENT = "mini-siem"
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")


# --- configuración local ---------------------------------------------------------------

def read_local(path: str | Path) -> dict:
    p = Path(path)
    return (yaml.safe_load(p.read_text(encoding="utf-8")) or {}) if p.exists() else {}


def update_local(path: str | Path, changes: dict) -> dict:
    """Fusiona `changes` en config.local.yaml (escritura atómica)."""
    from .config import deep_merge
    p = Path(path)
    data = deep_merge(read_local(p), changes)
    tmp = p.with_suffix(".tmp")
    tmp.write_text("# Ajustes de este equipo. No va a git: puede contener contraseñas y tokens.\n"
                   + yaml.safe_dump(data, allow_unicode=True, sort_keys=False),
                   encoding="utf-8", newline="\n")
    os.replace(tmp, p)
    return data


# --- copias de seguridad -----------------------------------------------------------------

def backup_db(db_path: str | Path, dest: str | Path, keep: int = 7) -> Path:
    """Copia consistente de la base de datos (API de backup de SQLite, sin parar el SIEM)."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / f"minisiem-{datetime.now():%Y%m%d-%H%M%S}.db"
    src = sqlite3.connect(str(db_path), timeout=30)
    dst = sqlite3.connect(str(target))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    for old in sorted(dest.glob("minisiem-*.db"))[:-max(keep, 1)]:
        old.unlink()
    return target


def list_backups(dest: str | Path) -> list[dict]:
    out = []
    for p in sorted(Path(dest).glob("minisiem-*.db"), reverse=True):
        st = p.stat()
        out.append({"name": p.name, "bytes": st.st_size,
                    "created": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds")})
    return out


# --- actualización de la app ---------------------------------------------------------------

def _git(repo, *args, timeout=120) -> str:
    out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=timeout)
    if out.returncode != 0:
        raise RuntimeError((out.stderr or out.stdout).strip() or f"git {args[0]} falló")
    return out.stdout.strip()


def version_string(repo: str | Path | None = None) -> str:
    try:
        return f"{__version__}+{_git(repo or Path(__file__).parent.parent, 'rev-parse', '--short', 'HEAD', timeout=10)}"
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return __version__


def update_status(repo: str | Path, branch: str = "main", fetch: bool = True) -> dict:
    """¿Hay una versión nueva en GitHub? No cambia nada en la copia de trabajo."""
    try:
        if fetch:
            _git(repo, "fetch", "--quiet", "origin", branch)
        current = _git(repo, "rev-parse", "HEAD")
        remote = _git(repo, "rev-parse", f"origin/{branch}")
        behind = int(_git(repo, "rev-list", "--count", f"HEAD..origin/{branch}"))
        ahead = int(_git(repo, "rev-list", "--count", f"origin/{branch}..HEAD"))
        on = _git(repo, "rev-parse", "--abbrev-ref", "HEAD")
        changes = []
        if behind:
            changes = _git(repo, "log", "--format=%s", "-n", "10", f"HEAD..origin/{branch}").splitlines()
        return {"ok": True, "current": current[:7], "remote": remote[:7], "behind": behind, "ahead": ahead,
                "branch": on, "available": behind > 0 and on == branch, "changes": changes}
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": str(exc)[:300], "available": False}


def apply_update(repo: str | Path, branch: str = "main", python: str | None = None) -> dict:
    """Trae la versión nueva solo si es un avance directo y comprueba que arranca; si no,
    vuelve a la anterior. Tus cambios locales (inventario, reglas) no se tocan: si chocan con
    la versión nueva, git se niega y no se actualiza."""
    st = update_status(repo, branch)
    if not st.get("ok"):
        raise RuntimeError(st["error"])
    if not st["available"]:
        return {"updated": False, **st}
    previous = _git(repo, "rev-parse", "HEAD")
    _git(repo, "merge", "--ff-only", f"origin/{branch}")
    check = subprocess.run([python or sys.executable, "-m", "minisiem", "rules"], cwd=str(repo),
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    if check.returncode != 0:
        _git(repo, "reset", "--keep", previous)
        raise RuntimeError("la versión nueva no pasa la comprobación de reglas; se mantiene la "
                           f"anterior: {(check.stdout + check.stderr)[-300:]}")
    return {"updated": True, "from": previous[:7], "to": _git(repo, "rev-parse", "--short", "HEAD")}


# --- GeoIP y ATT&CK ---------------------------------------------------------------------------

def _download(url: str, target: Path, timeout: float = 300) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(target, "wb") as fh:
        shutil.copyfileobj(r, fh)


def geoip_update(dest: str | Path, today: date | None = None, download=_download) -> list[str]:
    """Descarga DB-IP Lite (país y ASN) del mes y sustituye las bases solo si son válidas."""
    from .mmdb import Reader
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    today = today or date.today()
    last_month = today.replace(day=1) - timedelta(days=1)
    done = []
    with tempfile.TemporaryDirectory() as tmp:
        for db in ("country", "asn"):
            gz, raw = Path(tmp) / f"{db}.gz", Path(tmp) / f"{db}.mmdb"
            for month in (today, last_month):   # el día 1 puede no estar publicada todavía
                try:
                    download(f"https://download.db-ip.com/free/dbip-{db}-lite-{month:%Y-%m}.mmdb.gz", gz)
                    break
                except OSError as exc:
                    log.info("DB-IP %s %s: %s", db, f"{month:%Y-%m}", exc)
            else:
                raise RuntimeError(f"no se pudo descargar DB-IP {db}")
            with gzip.open(gz) as src, open(raw, "wb") as dst:
                shutil.copyfileobj(src, dst)
            reader = Reader(raw)
            if reader.node_count < 1000:
                raise RuntimeError(f"la base {db} descargada no parece válida")
            reader.close()
            shutil.move(str(raw), dest / f"dbip-{db}-lite.mmdb")
            done.append(f"{db} ({month:%Y-%m})")
    return done


def geoip_outdated(dest: str | Path, days: int = 32) -> bool:
    files = list(Path(dest).glob("dbip-*-lite.mmdb"))
    limit = datetime.now().timestamp() - days * 86400
    return bool(files) and any(f.stat().st_mtime < limit for f in files)


def parse_attack(stix: dict) -> dict:
    """STIX de MITRE -> {T1059.001: {name, tactics: [...]}}, sin técnicas retiradas."""
    out = {}
    for o in stix.get("objects", []):
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((r.get("external_id") for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if tid:
            out[tid] = {"name": o.get("name"),
                        "tactics": [p["phase_name"].replace("-", "_") for p in o.get("kill_chain_phases", [])
                                    if p.get("kill_chain_name") == "mitre-attack"]}
    return out


def attack_update(target: str | Path, url: str = ATTACK_URL, download=_download) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "attack.json"
        download(url, raw)
        catalog = parse_attack(json.loads(raw.read_text(encoding="utf-8")))
    if len(catalog) < 100:
        raise RuntimeError("la descarga de ATT&CK no parece válida")
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(catalog, ensure_ascii=False), encoding="utf-8")
    return len(catalog)


# --- TLS ---------------------------------------------------------------------------------------

def find_openssl() -> str | None:
    candidates = [shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe",
                  r"C:\Program Files\Git\mingw64\bin\openssl.exe"]
    return next((c for c in candidates if c and Path(c).exists()), None)


def make_certificate(dest: str | Path, ips: list[str], days: int = 825) -> dict:
    """Certificado autofirmado para syslog TLS. Devuelve rutas y la huella SHA-1 que usa el agente."""
    openssl = find_openssl()
    if not openssl:
        raise RuntimeError("no encuentro openssl (viene con Git para Windows)")
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    key, crt = dest / "siem.key", dest / "siem.crt"
    san = ",".join(["DNS:localhost", *[f"IP:{ip}" for ip in ips]])
    env = {**os.environ, "MSYS_NO_PATHCONV": "1"}
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", str(days), "-subj", "/CN=mini-siem", "-addext", f"subjectAltName={san}"],
                   check=True, capture_output=True, env=env)
    fp = subprocess.run([openssl, "x509", "-in", str(crt), "-noout", "-fingerprint", "-sha1"],
                        check=True, capture_output=True, text=True, env=env).stdout
    return {"cert": str(crt), "key": str(key), "thumbprint": re.sub(r"[^0-9A-F]", "", fp.split("=", 1)[1].upper())}
