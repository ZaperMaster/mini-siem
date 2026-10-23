"""Alerta de equipo silencioso: un equipo que deja de mandar logs puede estar caído
o, peor, alguien ha parado su agente o borrado la configuración de reenvío.

    heartbeat:
      after: 1h            # silencio que dispara la alerta (null = desactivado)
      monitor: inventory   # inventory: equipos de assets.yml | all: también los no inventariados
      level: medium        # se ajusta con la criticidad del equipo (assets.level_adjust)

En assets.yml cada equipo puede tener su propio umbral: `silence_after: 15m`, o
`silence_after: never` para portátiles que se apagan.

Se usa la hora de LLEGADA de los logs (no la del propio log), y tras arrancar el SIEM
cada equipo tiene un periodo de gracia igual a su umbral.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

from .rules import LEVELS, parse_timespan

SILENT_RULE = {"id": "minisiem-heartbeat", "title": "Equipo sin enviar logs",
               "tags": ["attack.defense_evasion", "attack.t1562.002"], "type": "heartbeat"}
BACK_RULE = {"id": "minisiem-heartbeat-recovered", "title": "Equipo vuelve a enviar logs",
             "tags": [], "type": "heartbeat"}


def _fmt(seconds: float) -> str:
    seconds = int(seconds)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if seconds < 60:
        return f"{seconds}s"
    return (f"{d}d " if d else "") + (f"{h}h " if h or d else "") + f"{m}m"


class Heartbeat:
    def __init__(self, after: float | None = 3600, monitor: str = "inventory", level: str = "medium",
                 clock=time.time):
        if monitor not in ("inventory", "all"):
            raise ValueError("heartbeat.monitor debe ser inventory o all")
        if level not in LEVELS:
            raise ValueError(f"heartbeat.level no válido: {level}")
        self.after = after
        self.monitor = monitor
        self.level = level
        self.clock = clock
        self.started = clock()
        self.last: dict[str, float] = {}      # equipo -> último log recibido (reloj del SIEM)
        self.names: dict[str, str] = {}       # clave en minúsculas -> nombre para mostrar
        self.silent: dict[str, float] = {}    # equipo -> desde cuándo se considera callado

    @classmethod
    def from_config(cls, cfg: dict | None) -> "Heartbeat | None":
        cfg = cfg or {}
        after = cfg.get("after", "1h")
        if after in (None, 0, "never", "nunca"):
            return None
        return cls(parse_timespan(after), cfg.get("monitor", "inventory"), cfg.get("level", "medium"))

    # --- entrada ---
    def _key(self, host, enricher):
        """Agrupa los alias de un mismo equipo bajo el nombre del inventario."""
        asset = enricher.asset_for_host(host) if enricher else None
        if asset:
            return asset.name.lower(), asset.name, asset
        return str(host).lower(), str(host), None

    def seen(self, ev: dict, enricher=None) -> dict | None:
        """Registra un evento. Si el equipo estaba callado, devuelve la alerta de vuelta."""
        host = ev.get("host.name")
        if not host:
            return None
        key, name, asset = self._key(host, enricher)
        if asset is None and self.monitor == "inventory":
            return None
        now = self.clock()
        self.last[key] = now
        self.names[key] = name
        since = self.silent.pop(key, None)
        if since is None:
            return None
        alert = self._alert(BACK_RULE, "informational", name, asset,
                            f"{name} vuelve a enviar logs tras {_fmt(now - since)} en silencio",
                            {"silencio": _fmt(now - since)})
        alert["join_only"] = True   # se añade al incidente abierto del equipo, si lo hay
        return alert

    # --- comprobación periódica ---
    def threshold(self, asset) -> float | None:
        if asset is not None and asset.silence_after is not None:
            return None if asset.silence_after < 0 else asset.silence_after
        return self.after

    def check(self, enricher=None) -> list[dict]:
        now = self.clock()
        keys = dict.fromkeys(self.last)
        for a in (enricher.assets if enricher else []):
            keys.setdefault(a.name.lower())
            self.names.setdefault(a.name.lower(), a.name)
        alerts = []
        for key in keys:
            name = self.names.get(key, key)
            asset = next((a for a in (enricher.assets if enricher else []) if a.name.lower() == key), None)
            if asset is None and self.monitor == "inventory":
                continue
            limit = self.threshold(asset)
            if limit is None or key in self.silent:
                continue
            last = max(self.last.get(key, 0), self.started)   # periodo de gracia tras arrancar
            quiet = now - last
            if quiet >= limit:
                self.silent[key] = last
                heard = "desde que arrancó el SIEM" if key not in self.last else f"desde hace {_fmt(quiet)}"
                alerts.append(self._alert(SILENT_RULE, self.level, name, asset,
                                          f"{name} no envía logs {heard} (umbral {_fmt(limit)})",
                                          {"silencio": _fmt(quiet)}))
        return alerts

    def status(self, enricher=None) -> dict:
        """Para el panel: {equipo: {last, silent, after}}."""
        out = {}
        for key in set(self.last) | {a.name.lower() for a in (enricher.assets if enricher else [])}:
            asset = next((a for a in (enricher.assets if enricher else []) if a.name.lower() == key), None)
            last = self.last.get(key)
            out[key] = {"last_received": datetime.fromtimestamp(last, timezone.utc).isoformat(timespec="seconds")
                        if last else None,
                        "silent": key in self.silent, "after": self.threshold(asset)}
        return out

    def _alert(self, rule: dict, level: str, name: str, asset, message: str, extra: dict) -> dict:
        ts = datetime.fromtimestamp(self.clock(), timezone.utc)
        ev = {"@timestamp": ts.isoformat(), "host.name": name, "message": message,
              "event.category": "host", "event.action": rule["id"]}
        if asset is not None:
            ev["host.criticality"] = asset.criticality
        summary = f"{rule['title']} | host.name={name} " + " ".join(f"{k}={v}" for k, v in extra.items())
        return {"@timestamp": ts, "rule": {**rule, "level": level}, "host.name": name,
                "summary": summary, "count": 1, "events": [ev]}
