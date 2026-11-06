"""Motor de detección: evalúa cada evento contra las reglas y mantiene el estado
de las correlaciones (ventanas deslizantes por clave de group-by).

Las ventanas usan el tiempo del evento, no el reloj, así que reproducir logs
antiguos (`minisiem replay`) da los mismos resultados que en directo.
"""

from __future__ import annotations

import logging
from collections import Counter, defaultdict, deque
from datetime import timedelta, tzinfo

from .behavior import BEHAVIOR_TYPES, Behavior
from .event import LOCAL_TZ, add_time_fields, parse_ts, to_jsonable
from .rules import CATEGORY_ALIASES, Correlation, Rule, RuleSet

log = logging.getLogger(__name__)

MAX_EVIDENCE = 10
GC_EVERY = 5000


def _summary(title: str, fields: dict) -> str:
    parts = [f"{k}={','.join(map(str, v)) if isinstance(v, list) else v}"
             for k, v in fields.items() if v not in (None, "", [])]
    return f"{title} | " + " ".join(parts) if parts else title


class Engine:
    def __init__(self, ruleset: RuleSet, tz: tzinfo | None = None, sinks=(),
                 dedup_seconds: float = 600, state_store=None):
        self.dedup = timedelta(seconds=dedup_seconds)
        self.last_seen: dict[tuple, object] = {}  # (regla, resumen) -> último timestamp
        self.deduplicated = 0
        self.tz = tz or LOCAL_TZ
        self.sinks = list(sinks)
        self.state: dict[str, dict] = defaultdict(dict)
        self.hits: Counter = Counter()       # id -> coincidencias (tras excepciones)
        self.excepted: Counter = Counter()   # id -> descartadas por excepciones
        self._sigs: dict[str, tuple] = {}
        self.alert_hooks: list = []          # callable(alerta) antes de las salidas
        self.behavior = Behavior(state_store)   # estado de first_seen, volume_spike...
        self.set_ruleset(ruleset)
        self.processed = 0

    def set_ruleset(self, ruleset: RuleSet) -> None:
        """Cambia las reglas en caliente. Las correlaciones que siguen existiendo
        conservan sus ventanas abiertas."""
        self.ruleset = ruleset
        self._index_rules(ruleset.rules)
        self.by_rule: dict[str, list[Correlation]] = defaultdict(list)
        for corr in ruleset.correlations:
            for name in corr.rules:
                self.by_rule[name].append(corr)
        # Sigma: las reglas usadas por una correlación no alertan solas salvo `generate: true`
        self.suppressed = {name for name, cs in self.by_rule.items()
                           if not any(c.generate for c in cs)}
        sigs = {c.id: (c.type, tuple(c.rules), tuple(c.group_by), c.value_field)
                for c in ruleset.correlations}
        for cid in list(self.state):
            if sigs.get(cid) != self._sigs.get(cid):
                del self.state[cid]
        self._sigs = sigs

    # --- persistencia de las ventanas de correlación ---
    def save_windows(self) -> None:
        """Guarda las ventanas abiertas: 4 fallos de login no se olvidan al reiniciar."""
        store = self.behavior.store
        data = {}
        for cid, buckets in self.state.items():
            items = []
            for key, b in buckets.items():
                if isinstance(b, deque):
                    items.append([list(key), "q", [to_jsonable(e) for _, e in list(b)[-200:]]])
                else:
                    items.append([list(key), "m", {n: to_jsonable(e) for n, (_, e) in b.items()}])
            if items:
                data[cid] = items
        store.mem[("__windows__", "all")] = data
        store.save("__windows__", "all")

    def load_windows(self) -> int:
        data = self.behavior.store.mem.get(("__windows__", "all")) or {}
        live = {c.id for c in self.ruleset.correlations if c.type not in BEHAVIOR_TYPES}

        def back(e):
            return parse_ts(e["@timestamp"]), {**e, "@timestamp": parse_ts(e["@timestamp"])}
        n = 0
        for cid, items in data.items():
            if cid not in live:
                continue
            for key, kind, payload in items:
                self.state[cid][tuple(key)] = deque(back(e) for e in payload) if kind == "q" \
                    else {name: back(e) for name, e in payload.items()}
                n += 1
        return n

    def _index_rules(self, rules) -> None:
        """Reglas candidatas por log.category del evento (en el orden original), para no
        evaluar cientos de reglas de procesos de Windows con cada línea de nginx."""
        def cat(r):
            return str(r.logsource.get("category") or "").lower() or None
        cats = {c for r in rules if (c := cat(r))}
        cats |= {a for c in list(cats) for a in CATEGORY_ALIASES.get(c, ())}
        self._generic = [r for r in rules if cat(r) is None]
        self._by_category = {
            c: [r for r in rules if cat(r) in (None, c) or c in CATEGORY_ALIASES.get(cat(r), ())]
            for c in cats}

    def candidates(self, ev: dict) -> list[Rule]:
        c = ev.get("log.category")
        return self._by_category.get(str(c).lower(), self._generic) if c else self._generic

    # ------------------------------------------------------------------
    def process(self, ev: dict) -> list[dict]:
        add_time_fields(ev, self.tz)
        alerts = []
        lowered: dict = {}  # log.product/service/category en minúsculas, una vez por evento
        for rule in self.candidates(ev):
            try:
                if not rule.matches(ev, lowered):
                    continue
                if rule.exceptions and rule.excepted(ev):
                    self.excepted[rule.id] += 1
                    continue
            except Exception:  # una regla rota no debe tumbar la ingesta
                log.exception("error evaluando %s", rule.title)
                continue
            self.hits[rule.id] += 1
            if rule.name not in self.suppressed:
                alert = self._alert_from_rule(rule, ev)
                if self._is_duplicate(alert):
                    self.deduplicated += 1
                else:
                    alerts.append(alert)
            for corr in self.by_rule.get(rule.name, ()):
                try:
                    alert = self._correlate(corr, rule, ev)
                except Exception:  # una correlación rota no debe parar el procesado del evento
                    log.exception("error en la correlación %s", corr.title)
                    continue
                if alert:
                    alerts.append(alert)

        self.processed += 1
        if self.processed % GC_EVERY == 0:
            self._gc(ev["@timestamp"])
        self.emit(alerts)
        return alerts

    def emit(self, alerts: list[dict]) -> None:
        """Pasa alertas por los hooks y las salidas (también las que no vienen de reglas,
        como las de equipo silencioso)."""
        for alert in alerts:
            for hook in self.alert_hooks:
                try:
                    hook(alert)
                except Exception:
                    log.exception("error en hook de alerta")
            for sink in self.sinks:
                try:
                    sink.emit(alert)
                except Exception:
                    log.exception("error en salida %s", type(sink).__name__)

    # ------------------------------------------------------------------
    def _is_duplicate(self, alert: dict) -> bool:
        """Misma regla y mismos campos clave dentro de la ventana -> se descarta."""
        if not self.dedup:
            return False
        key = (alert["rule"]["id"], alert["summary"])
        ts, prev = alert["@timestamp"], self.last_seen.get(key)
        if prev is not None and timedelta(0) <= ts - prev < self.dedup:
            return True
        self.last_seen[key] = ts
        return False

    def _alert_from_rule(self, rule: Rule, ev: dict) -> dict:
        key = {k: ev.get(k) for k in ("host.name", "user.name", "user.target.name",
                                      "group.name", "source.ip", *rule.fields)}
        key["país"] = ev.get("source.geo.country_iso_code")
        key["amenaza"] = ",".join(ev.get("threat.feeds") or []) or None
        return {
            "@timestamp": ev["@timestamp"],
            "rule": {"id": rule.id, "title": rule.title, "level": rule.level,
                     "tags": rule.tags, "type": "detection"},
            "host.name": ev.get("host.name"),
            "summary": _summary(rule.title, key),
            "count": ev.get("event.count", 1),
            "events": [to_jsonable(ev)],
        }

    def _correlate(self, corr: Correlation, rule: Rule, ev: dict) -> dict | None:
        key = tuple(ev.get(f) for f in corr.group_by)
        if any(v in (None, "", "-") for v in key):
            # "muchos fallos desde la misma IP" no tiene sentido con eventos sin IP
            # (p. ej. contraseñas mal tecleadas en local): no cuentan para esa correlación
            return None
        ts = ev["@timestamp"]
        start = ts - timedelta(seconds=corr.timespan)
        buckets = self.state[corr.id]
        extra = {}

        if corr.type in BEHAVIOR_TYPES:  # aprenden lo normal; llevan su propio estado
            result = self.behavior.handle(corr, ev, key)
            if result is None:
                return None
            n, events, extra = result
        elif corr.type in ("event_count", "value_count"):
            dq = buckets.setdefault(key, deque())
            dq.append((ts, ev))
            while dq and dq[0][0] < start:
                dq.popleft()
            if corr.type == "event_count":
                n = sum(e.get("event.count", 1) for _, e in dq)
            else:
                n = len({e.get(corr.value_field) for _, e in dq} - {None})
            if not corr.condition_met(n):
                return None
            events = [e for _, e in dq]
        else:  # temporal: todas las reglas referenciadas dentro de la ventana
            seen = buckets.setdefault(key, {})
            seen[rule.name] = (ts, ev)
            for name in [k for k, (t, _) in seen.items() if t < start]:
                del seen[name]
            if not all(name in seen for name in corr.rules):
                return None
            n = len(seen)
            events = [e for _, e in sorted(seen.values(), key=lambda x: x[0])]

        if corr.type not in BEHAVIOR_TYPES:
            del buckets[key]  # reinicia la ventana para no repetir la alerta en cada evento
        group = dict(zip(corr.group_by, key))
        if corr.exceptions and corr.excepted({**ev, **group}):
            self.excepted[corr.id] += 1
            return None
        self.hits[corr.id] += 1
        if corr.type == "value_count":
            sample = sorted({str(e.get(corr.value_field)) for e in events} - {"None"})
            group[corr.value_field] = ", ".join(sample[:5]) + ("..." if len(sample) > 5 else "")
        return {
            "@timestamp": ts,
            "rule": {"id": corr.id, "title": corr.title, "level": corr.level,
                     "tags": corr.tags, "type": corr.type},
            "host.name": ev.get("host.name"),
            "summary": _summary(corr.title, {**group, **extra} if extra else {**group, "count": n}),
            "group": group,
            "count": n,
            "events": [to_jsonable(e) for e in events[-MAX_EVIDENCE:]],
        }

    def _gc(self, now) -> None:
        """Elimina ventanas de claves que llevan tiempo sin actividad."""
        self.last_seen = {k: t for k, t in self.last_seen.items() if now - t < self.dedup}
        for corr in self.ruleset.correlations:
            buckets = self.state.get(corr.id)
            if not buckets or corr.type in BEHAVIOR_TYPES:
                continue
            limit = now - timedelta(seconds=corr.timespan)
            for key in list(buckets):
                b = buckets[key]
                last = b[-1][0] if isinstance(b, deque) else max(t for t, _ in b.values())
                if last < limit:
                    del buckets[key]
