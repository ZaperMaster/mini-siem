"""Detección por comportamiento: correlaciones que aprenden qué es normal.

    first_seen         un valor nuevo para una clave (país nuevo para un usuario,
                       proceso nunca visto en un equipo...) tras un periodo de aprendizaje
    volume_spike       la hora actual tiene muchos más eventos que la media reciente
    impossible_travel  dos logins del mismo usuario demasiado lejos para el tiempo que
                       ha pasado (con coordenadas) o en países distintos en poco tiempo

Se escriben como cualquier correlación:

    correlation:
      type: first_seen
      rules: [login_ok]
      group-by: [user.name]
      field: source.geo.country_iso_code
      learning: 7d

El estado aprendido se guarda en SQLite (tabla behavior_state) para que reiniciar el
SIEM no obligue a aprender de nuevo; en backtesting y tests vive solo en memoria.
"""

from __future__ import annotations

import json
import math
import sqlite3
from datetime import datetime, timedelta, timezone

BEHAVIOR_TYPES = {"first_seen", "volume_spike", "impossible_travel"}


class StateStore:
    """Estado por (correlación, clave). Sin `path` ni `conn`, solo en memoria.

    En `run` se le pasa la MISMA conexión que usa SQLiteStore (`conn`): con una conexión
    propia, su escritura esperaría al bloqueo de la transacción de eventos aún sin
    confirmar y pararía la ingesta."""

    def __init__(self, path: str | None = None, conn: sqlite3.Connection | None = None):
        self.mem: dict[tuple, dict] = {}
        self.db = conn
        if path and conn is None:
            self.db = sqlite3.connect(str(path), check_same_thread=False, timeout=10)
        if self.db is not None:
            self.db.execute("CREATE TABLE IF NOT EXISTS behavior_state (corr TEXT, key TEXT, state TEXT,"
                            " updated TEXT, PRIMARY KEY (corr, key))")
            for corr, key, state in self.db.execute("SELECT corr, key, state FROM behavior_state"):
                self.mem[(corr, key)] = json.loads(state)

    def get(self, corr: str, key: str) -> dict:
        return self.mem.setdefault((corr, key), {})

    def save(self, corr: str, key: str) -> None:
        if self.db is not None:
            self.db.execute("INSERT OR REPLACE INTO behavior_state VALUES (?,?,?,?)",
                            (corr, key, json.dumps(self.mem[(corr, key)]),
                             datetime.now(timezone.utc).isoformat(timespec="seconds")))
            self.db.commit()

    def forget(self, keep: set[str]) -> None:
        """Olvida el estado de correlaciones que ya no existen."""
        for k in [k for k in self.mem if k[0] not in keep]:
            del self.mem[k]
        if self.db is not None and keep:
            marks = ",".join("?" * len(keep))
            self.db.execute(f"DELETE FROM behavior_state WHERE corr NOT IN ({marks})", tuple(keep))
            self.db.commit()


def _epoch(ts: datetime) -> float:
    return ts.timestamp()


def haversine_km(lat1, lon1, lat2, lon2) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _fmt_h(hours: float) -> str:
    return f"{hours * 60:.0f} min" if hours < 1 else f"{hours:.1f} h"


class Behavior:
    """Evalúa una correlación de comportamiento. Devuelve (n, eventos, campos extra) o None."""

    def __init__(self, store: StateStore | None = None):
        self.store = store or StateStore()

    def handle(self, corr, ev: dict, key: tuple):
        skey = json.dumps(key, ensure_ascii=False, default=str)
        st = self.store.get(corr.id, skey)
        fn = {"first_seen": self._first_seen, "volume_spike": self._spike,
              "impossible_travel": self._travel}[corr.type]
        result, changed = fn(corr, ev, st, _epoch(ev["@timestamp"]))
        if changed:
            self.store.save(corr.id, skey)
        return result

    # --- first_seen ---
    def _first_seen(self, corr, ev, st, now):
        value = ev.get(corr.params["field"])
        if value in (None, ""):
            return None, False
        value = str(value).lower()
        meta = self.store.get(corr.id, "__meta__")
        if "start" not in meta:          # el aprendizaje empieza con el primer evento de la regla
            meta["start"] = now
            self.store.save(corr.id, "__meta__")
        values = st.setdefault("values", {})
        if value in values:
            values[value][1] = now       # último visto (para olvidar los más antiguos)
            return None, False
        learning = now - meta["start"] < corr.params["learning"]
        known = sorted(values, key=lambda v: -values[v][1])[:5]
        values[value] = [now, now]
        limit = corr.params["max_values"]
        if len(values) > limit:          # se olvida lo menos reciente
            for old in sorted(values, key=lambda v: values[v][1])[:len(values) - limit]:
                del values[old]
        if learning:
            return None, True
        return (1, [ev], {corr.params["field"]: ev.get(corr.params["field"]),
                          "conocidos": ", ".join(known) or "ninguno"}), True

    # --- volume_spike ---
    def _spike(self, corr, ev, st, now):
        span = corr.timespan
        bucket = int(now // span)
        counts = st.setdefault("counts", {})
        counts[str(bucket)] = counts.get(str(bucket), 0) + ev.get("event.count", 1)
        first = st.setdefault("first", bucket)
        history = int(corr.params["history"] // span)
        for b in [b for b in counts if int(b) < bucket - history]:
            del counts[b]
        if bucket - first < history:     # todavía sin historia suficiente
            return None, True
        prev = [counts.get(str(b), 0) for b in range(bucket - history, bucket)]
        mean = sum(prev) / len(prev)
        current = counts[str(bucket)]
        threshold = max(corr.params["min"], corr.params["factor"] * mean)
        if current < threshold or st.get("alerted") == bucket:
            return None, True
        st["alerted"] = bucket
        return (current, [ev], {"eventos": current, "media": round(mean, 1),
                                "x": round(current / mean, 1) if mean else "∞"}), True

    # --- impossible_travel ---
    def _travel(self, corr, ev, st, now):
        lat, lon = ev.get("source.geo.location.lat"), ev.get("source.geo.location.lon")
        country = ev.get("source.geo.country_iso_code")
        if country is None and lat is None:
            return None, False
        cur = {"t": now, "lat": lat, "lon": lon, "country": country, "ip": ev.get("source.ip")}
        prev = st.get("last")
        st["last"] = cur
        if not prev or cur["ip"] == prev.get("ip"):
            return None, True
        hours = max((now - prev["t"]) / 3600, 1 / 60)
        if None not in (lat, lon, prev.get("lat"), prev.get("lon")):
            km = haversine_km(prev["lat"], prev["lon"], lat, lon)
            speed = km / hours
            if km < corr.params["min_distance"] or speed <= corr.params["max_speed"]:
                return None, True
            extra = {"km": round(km), "km/h": round(speed)}
        else:  # solo país (bases como DB-IP Country Lite no traen coordenadas)
            if not country or not prev.get("country") or country == prev["country"] \
                    or now - prev["t"] > corr.timespan:
                return None, True
            extra = {}
        return (2, [ev], {"desde": f"{prev.get('country') or '?'} ({prev.get('ip')})",
                          "hasta": f"{country or '?'} ({cur['ip']})", "en": _fmt_h(hours), **extra}), True
