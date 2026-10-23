"""Operaciones sobre las reglas: recarga en caliente, edición segura de ficheros,
tests embebidos (`tests:`) y backtesting contra los eventos guardados."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .event import add_time_fields, parse_ts
from .rules import (DISABLED_FILE, SUFFIXES, RuleError, RuleSet, Sources, load_rules,
                    read_disabled)

log = logging.getLogger(__name__)
_KEY = re.compile(r"^(rules|exceptions|lists)/(?:[\w\-]+/)*[\w\-]+\.(?:ya?ml|txt)$")
TEST_T0 = datetime(2026, 1, 7, 12, 0, tzinfo=timezone.utc)  # un miércoles a mediodía


class RuleManager:
    """Punto único para leer/validar/escribir reglas, listas y excepciones."""

    def __init__(self, src: Sources):
        self.src = src
        self.last_error: str | None = None
        self.loaded_at: datetime | None = None
        self._fingerprint = None

    @classmethod
    def from_config(cls, cfg: dict) -> "RuleManager":
        return cls(Sources(Path(cfg["rules_dir"]), Path(cfg["lists_dir"]),
                           Path(cfg["exceptions_dir"])))

    # --- carga ------------------------------------------------------------------
    def load(self, overrides: dict | None = None, strict: bool = True) -> RuleSet:
        return load_rules(self.src, overrides, strict)

    def fingerprint(self) -> tuple:
        items = []
        for root, base in self.src.roots().items():
            if base.is_dir():
                for p in base.rglob("*"):
                    if p.is_file():
                        st = p.stat()
                        items.append((str(p), st.st_mtime_ns, st.st_size))
        return tuple(sorted(items))

    def reload_if_changed(self, engine) -> bool:
        """Recarga si algo cambió en disco. Si hay errores, mantiene las reglas
        anteriores y deja el error en last_error."""
        fp = self.fingerprint()
        if fp == self._fingerprint:
            return False
        self._fingerprint = fp
        try:
            rs = self.load()
        except RuleError as exc:
            if str(exc) != self.last_error:
                log.error("reglas NO recargadas, se mantienen las anteriores:\n%s", exc)
            self.last_error = str(exc)
            return False
        engine.set_ruleset(rs)
        self.last_error = None
        self.loaded_at = datetime.now(timezone.utc)
        log.info("reglas recargadas: %d reglas, %d correlaciones activas",
                 len(rs.rules), len(rs.correlations))
        return True

    async def watch(self, engine, interval: float = 2.0):
        self._fingerprint = self.fingerprint()  # lo ya cargado al arrancar
        while True:
            await asyncio.sleep(interval)
            try:
                self.reload_if_changed(engine)
            except OSError as exc:
                log.warning("no se pudieron leer las reglas: %s", exc)

    # --- ficheros ------------------------------------------------------------------
    def path_for(self, key: str) -> Path:
        """Valida la clave ('rules/x/y.yml') y devuelve la ruta dentro de su raíz."""
        if not _KEY.match(key or ""):
            raise RuleError("nombre de fichero no válido (letras, números, - y _; "
                            "rules/… o exceptions/… .yml, lists/… .txt)")
        root, rel = key.split("/", 1)
        base = self.src.roots().get(root)
        if base is None or Path(rel).suffix not in SUFFIXES[root]:
            raise RuleError(f"extensión no permitida en {root}/")
        path = (base / rel).resolve()
        if not path.is_relative_to(base.resolve()) or rel == DISABLED_FILE:
            raise RuleError("ruta no permitida")
        return path

    def read(self, key: str) -> str:
        p = self.path_for(key)
        if not p.exists():
            raise FileNotFoundError(key)
        return p.read_text(encoding="utf-8")

    def write(self, key: str, content: str) -> RuleSet:
        """Valida el conjunto completo con el cambio y solo entonces escribe."""
        p = self.path_for(key)
        rs = self.load({key: content})
        _atomic_write(p, content)
        return rs

    def delete(self, key: str) -> None:
        """No borra: mueve a <raíz>/.papelera/ (el cargador ignora las carpetas con punto)."""
        p = self.path_for(key)
        self.load({key: None})  # ¿rompe algo quitarla? (p. ej. una correlación que la usa)
        root = self.src.roots()[key.split("/", 1)[0]]
        trash = root / ".papelera"
        trash.mkdir(exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        os.replace(p, trash / f"{stamp}-{p.name}")

    def set_enabled(self, rule_id: str, enabled: bool) -> None:
        rs = self.load(strict=False)
        if rule_id not in {x.id for x in (*rs.all_rules, *rs.all_correlations)}:
            raise RuleError(f"no existe ninguna regla con id {rule_id}")
        disabled = read_disabled(self.src)
        disabled.discard(rule_id) if enabled else disabled.add(rule_id)
        titles = {x.id: x.title for x in (*rs.all_rules, *rs.all_correlations)}
        lines = ["# ids de reglas desactivadas (las gestiona el panel; también puedes editarlo)"]
        lines += [f"{i}  # {titles.get(i, '?')}" for i in sorted(disabled)]
        _atomic_write(Path(self.src.rules_dir) / DISABLED_FILE, "\n".join(lines) + "\n")


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(content, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


# --- tests embebidos ----------------------------------------------------------------

@dataclass
class TestResult:
    rule_id: str
    title: str
    case: str          # "match #1", "nomatch #2"
    ok: bool
    detail: str = ""


def _test_event(raw: dict, n: int) -> dict:
    if not isinstance(raw, dict):
        raise RuleError("cada evento de test debe ser un mapa campo: valor")
    ev = dict(raw)
    ev["@timestamp"] = parse_ts(ev["@timestamp"], timezone.utc) if "@timestamp" in ev \
        else TEST_T0 + timedelta(seconds=n)
    return ev


def run_rule_tests(rs: RuleSet, only: set[str] | None = None) -> list[TestResult]:
    """Detección: cada evento de `match` debe coincidir y cada uno de `nomatch` no.
    Correlación: cada entrada es una secuencia de eventos que se pasa por un motor
    nuevo con todas las reglas; en `match` debe saltar la correlación."""
    from .engine import Engine

    results = []
    for rule in rs.all_rules:
        if only and rule.id not in only:
            continue
        for kind in ("match", "nomatch"):
            for n, raw in enumerate(rule.tests.get(kind) or [], 1):
                case = f"{kind} #{n}"
                try:
                    ev = _test_event(raw, n)
                    if "time.hour" not in ev:
                        add_time_fields(ev, timezone.utc)
                    got = rule.matches(ev)
                except Exception as exc:
                    results.append(TestResult(rule.id, rule.title, case, False, f"error: {exc}"))
                    continue
                ok = got == (kind == "match")
                results.append(TestResult(rule.id, rule.title, case, ok,
                                          "" if ok else ("no coincide" if kind == "match" else "coincide y no debería")))

    full = RuleSet(rs.all_rules, rs.all_correlations, lists=rs.lists)
    for corr in rs.all_correlations:
        if only and corr.id not in only:
            continue
        for kind in ("match", "nomatch"):
            for n, seq in enumerate(corr.tests.get(kind) or [], 1):
                case = f"{kind} #{n}"
                try:
                    if not isinstance(seq, list):
                        raise RuleError("en una correlación cada caso es una lista de eventos")
                    eng = Engine(full, timezone.utc, dedup_seconds=0)
                    got = any(a["rule"]["id"] == corr.id
                              for i, raw in enumerate(seq) for a in eng.process(_test_event(raw, i)))
                except Exception as exc:
                    results.append(TestResult(corr.id, corr.title, case, False, f"error: {exc}"))
                    continue
                ok = got == (kind == "match")
                results.append(TestResult(corr.id, corr.title, case, ok,
                                          "" if ok else ("no saltó" if kind == "match" else "saltó y no debería")))
    return results


# --- backtesting -------------------------------------------------------------------

@dataclass
class BacktestResult:
    start: str | None = None
    end: str | None = None
    events: int = 0
    truncated: bool = False
    rules: dict = field(default_factory=dict)   # id -> resumen
    samples: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"start": self.start, "end": self.end, "events": self.events,
                "truncated": self.truncated, "rules": list(self.rules.values()),
                "samples": self.samples}


def backtest(rs: RuleSet, db_path: str | Path, rule_ids: set[str] | None = None,
             days: float = 7, max_events: int = 200_000, tz=timezone.utc,
             dedup_seconds: float = 600, max_samples: int = 50) -> BacktestResult:
    """Pasa los eventos guardados de los últimos `days` días (contando desde el
    más reciente) por un motor nuevo y cuenta lo que habrían hecho `rule_ids`."""
    from .engine import Engine

    out = BacktestResult()
    if not Path(db_path).exists():
        return out
    db = sqlite3.connect(str(db_path))
    try:
        newest = db.execute("SELECT max(ts) FROM events").fetchone()[0]
        if not newest:
            return out
        start = (datetime.fromisoformat(newest) - timedelta(days=days)).isoformat(timespec="seconds")
        rows = db.execute("SELECT data FROM events WHERE ts >= ? ORDER BY ts, id LIMIT ?",
                          (start, max_events + 1)).fetchall()
    finally:
        db.close()

    out.truncated = len(rows) > max_events
    rows = rows[:max_events]
    targets = rule_ids or {x.id for x in (*rs.rules, *rs.correlations)}
    engine = Engine(rs, tz, dedup_seconds=dedup_seconds)
    alerts_by: Counter = Counter()
    hosts: dict[str, Counter] = {}
    for (data,) in rows:
        ev = json.loads(data)
        ev["@timestamp"] = parse_ts(ev["@timestamp"])
        for a in engine.process(ev):
            rid = a["rule"]["id"]
            if rid not in targets:
                continue
            alerts_by[rid] += 1
            hosts.setdefault(rid, Counter())[a.get("host.name") or "-"] += 1
            if len(out.samples) < max_samples:
                out.samples.append({"ts": a["@timestamp"].isoformat(), "level": a["rule"]["level"],
                                    "summary": a["summary"], "rule_id": rid})
    out.events = len(rows)
    if rows:
        out.start = json.loads(rows[0][0])["@timestamp"]
        out.end = json.loads(rows[-1][0])["@timestamp"]
    for x in (*rs.rules, *rs.correlations):
        if x.id in targets:
            out.rules[x.id] = {
                "id": x.id, "title": x.title, "level": x.level,
                "kind": "correlation" if hasattr(x, "timespan") else "rule",
                "only_for_correlation": getattr(x, "name", None) in engine.suppressed,
                "matches": engine.hits[x.id], "alerts": alerts_by[x.id],
                "excepted": engine.excepted[x.id],
                "hosts": hosts.get(x.id, Counter()).most_common(5),
            }
    return out


def with_enabled(rs: RuleSet, ids: set[str]) -> RuleSet:
    """Copia de `rs` con `ids` activadas aunque estén en disabled.txt (para probar
    una regla antes de encenderla), incluidas las reglas base de sus correlaciones."""
    corrs = [c for c in rs.all_correlations if c in rs.correlations or c.id in ids]
    needed = {n for c in corrs for n in c.rules}
    rules = [r for r in rs.all_rules if r in rs.rules or r.id in ids or r.name in needed]
    return RuleSet(rules, corrs, rs.errors, rs.catalog, rs.all_rules, rs.all_correlations, rs.lists)


def ids_in(rs: RuleSet, key: str) -> set[str]:
    """Ids de las reglas/correlaciones definidas en un fichero o, si es un fichero de
    excepciones, de las reglas a las que afectan sus excepciones."""
    every = (*rs.all_rules, *rs.all_correlations)
    return {x.id for x in every if x.path == key} or \
        {x.id for x in every if any(e.source == key for e in x.exceptions)}
