"""Carga de config.yaml (las rutas relativas se resuelven respecto al fichero)."""

from __future__ import annotations

import os
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from .event import LOCAL_TZ
from .rules import parse_timespan

DEFAULTS = {
    "timezone": "local",
    "rules_dir": "rules",
    "lists_dir": "lists",
    "exceptions_dir": "exceptions",
    "database": "data/minisiem.db",
    "alerts_file": "data/alerts.jsonl",
    "store_events": True,
    "dedup": "10m",
    "notifications": [],
    "assets_file": "assets.yml",
    "intel_dir": "intel",
    "enrichment": {},
    "retention": {},
    "incidents": {},
    "backup": {"every": "24h", "keep": 7, "dir": "data/backups"},
    "update": {"auto": True, "every": "6h", "branch": "main"},
    "watchdog": {},
    "inputs": {"syslog": {"host": "0.0.0.0", "udp_port": 5514, "tcp_port": 5514},
               "files": [], "windows": []},
}


def deep_merge(base: dict, extra: dict) -> dict:
    """Mapas recursivos; las listas y los valores simples de `extra` sustituyen."""
    out = dict(base)
    for k, v in extra.items():
        out[k] = deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_config(path: str | Path | None) -> dict:
    cfg = {**DEFAULTS, "inputs": dict(DEFAULTS["inputs"])}
    base = Path.cwd()
    if path:
        p = Path(path)
        base = p.resolve().parent
        with open(p, encoding="utf-8") as fh:
            user = yaml.safe_load(fh) or {}
        local = p.with_name("config.local.yaml")   # secretos y ajustes de este equipo (no va a git)
        if local.exists():
            user = deep_merge(user, yaml.safe_load(local.read_text(encoding="utf-8")) or {})
        cfg.update({k: v for k, v in user.items() if k != "inputs"})
        cfg["inputs"].update(user.get("inputs") or {})

    def resolve(v):
        return str((base / v).resolve()) if v else v

    cfg["local_config"] = str(base / "config.local.yaml")
    cfg["repo_dir"] = str(Path(__file__).resolve().parent.parent)
    cfg["backup"] = {**DEFAULTS["backup"], **(cfg.get("backup") or {})}
    cfg["backup"]["dir"] = resolve(cfg["backup"]["dir"])
    cfg["update"] = {**DEFAULTS["update"], **(cfg.get("update") or {})}

    for key in ("rules_dir", "lists_dir", "exceptions_dir", "database", "alerts_file",
                "assets_file", "intel_dir"):
        cfg[key] = resolve(cfg[key])
    # Inventario propio (no se sube a git): si existe assets.local.yml, se usa en lugar del ejemplo
    if cfg["assets_file"]:
        own = Path(cfg["assets_file"]).with_name("assets.local.yml")
        if Path(cfg["assets_file"]).name == "assets.yml" and own.exists():
            cfg["assets_file"] = str(own)
    enr = dict(cfg.get("enrichment") or {})
    geo = enr.get("geoip") or []
    enr["geoip"] = [resolve(g) for g in (geo if isinstance(geo, list) else [geo])]
    cfg["enrichment"] = enr
    for f in cfg["inputs"].get("files") or []:
        f["path"] = resolve(f["path"])
    tls = (cfg["inputs"].get("syslog") or {}).get("tls")
    if tls:
        for k in ("cert", "key", "ca"):
            if tls.get(k):
                tls[k] = resolve(tls[k])
    cfg["state_file"] = resolve(cfg.get("state_file", "data/state.json"))
    cfg["tz"] = get_tz(cfg["timezone"])
    cfg["dedup_seconds"] = parse_timespan(cfg["dedup"]) if cfg.get("dedup") else 0
    # compatibilidad: el antiguo `webhook:` pasa a ser un canal más
    if cfg.get("webhook"):
        wh = cfg.pop("webhook")
        cfg["notifications"] = [*(cfg.get("notifications") or []),
                                {"type": "webhook", "url": wh["url"], "on": "alerts",
                                 "min_level": wh.get("min_level", "medium")}]
    # los secretos pueden venir de variables de entorno: bot_token: ${TELEGRAM_TOKEN}
    cfg["notifications"] = _expand_env(cfg.get("notifications") or [])
    return cfg


def _expand_env(obj):
    if isinstance(obj, dict):
        return {k: _expand_env(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand_env(v) for v in obj]
    return os.path.expandvars(obj) if isinstance(obj, str) else obj


def get_tz(name: str | None):
    if not name or name == "local":
        return LOCAL_TZ
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError as exc:
        raise SystemExit(f"zona horaria desconocida '{name}' (en Windows: pip install tzdata)") from exc
