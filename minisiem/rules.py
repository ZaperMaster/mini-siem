"""Carga y compilación de reglas tipo Sigma.

Soportado:
  * detection: mapas (AND), listas de mapas (OR), listas de valores (OR), keywords
  * modificadores: contains, startswith, endswith, all, re (+ i), cidr,
    gt/gte/lt/lte, exists, cased, expand; comodines * y ? en los valores
  * condition: and / or / not / paréntesis / `1 of x*` / `all of x*` / `them`
  * logsource: product, service y category (contra log.product / log.service /
    log.category; category usa los nombres de Sigma: process_creation, dns_query,
    network_connection, firewall...)
  * correlaciones Sigma v2: event_count, value_count y temporal
    (`group-by`, `timespan`, `condition: {gte: N}`, `generate`)

Extensiones propias:
  * listas en lists/<nombre>.txt, usadas con `campo|expand: '%nombre%'`
  * excepciones en exceptions/*.yml (sin tocar la regla)
  * `tests:` dentro de la regla con eventos que deben/no deben dispararla
  * rules/disabled.txt con los ids de reglas desactivadas
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Callable

import yaml

Pred = Callable[[dict], bool]
LEVELS = ("informational", "low", "medium", "high", "critical")
DISABLED_FILE = "disabled.txt"


class RuleError(ValueError):
    pass


# --- valores y modificadores --------------------------------------------------

def wildcard_regex(value: str, cased: bool = False) -> re.Pattern:
    out, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.S | (0 if cased else re.I))


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


NUMERIC = {"gt": lambda a, b: a > b, "gte": lambda a, b: a >= b,
           "lt": lambda a, b: a < b, "lte": lambda a, b: a <= b}
# modificadores que transforman el valor antes de comparar (se aplican en orden)
TRANSFORMS = {"windash", "base64", "base64offset", "utf16le", "utf16be", "utf16", "wide"}
SUPPORTED = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "exists",
             "cased", "expand", "fieldref", *NUMERIC, *TRANSFORMS}
# Sigma: algunas categorías engloban a otras
CATEGORY_ALIASES = {
    "registry_event": {"registry_add", "registry_delete", "registry_set", "registry_rename"},
    "file_event": {"file_event", "file_create"},
}
WINDASH = ("-", "/", "\u2013", "\u2014", "\u2015")  # guion, barra, en dash, em dash, barra horizontal
_PLACEHOLDER = re.compile(r"^%([\w\-]+)%$")


def compile_value(value, mods: list[str]) -> Callable[[object], bool]:
    unknown = set(mods) - SUPPORTED
    if unknown:
        raise RuleError(f"modificador no soportado: {', '.join(sorted(unknown))}")

    if "exists" in mods:
        want = bool(value)
        return lambda x: (x is not None) == want
    if value is None:
        return lambda x: x is None or x == ""
    for op, fn in NUMERIC.items():
        if op in mods:
            ref = _num(value)
            if ref is None:
                raise RuleError(f"{op} necesita un número, no {value!r}")
            return lambda x, fn=fn, ref=ref: (n := _num(x)) is not None and fn(n, ref)
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(value), strict=False)
        except ValueError as exc:
            raise RuleError(f"cidr no válido: {value!r}") from exc

        def in_net(x):
            try:
                return ipaddress.ip_address(str(x)) in net
            except ValueError:
                return False
        return in_net
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        rx = re.compile(str(value), flags)
        return lambda x: x is not None and rx.search(str(x)) is not None
    if isinstance(value, (bool, int, float)) and not {"contains", "startswith", "endswith"} & set(mods):
        return lambda x: x == value or (x is not None and str(x).lower() == str(value).lower())

    pattern = str(value)
    cased = "cased" in mods
    if "*" not in pattern and "?" not in pattern and "\\\\" not in pattern:
        # atajo sin regex (la mayoría de valores de Sigma): mismo resultado, mucho más rápido
        needle = pattern if cased else pattern.lower()
        norm = (lambda x: str(x)) if cased else (lambda x: str(x).lower())
        if "contains" in mods:
            return lambda x: x is not None and needle in norm(x)
        if "startswith" in mods:
            return lambda x: x is not None and norm(x).startswith(needle)
        if "endswith" in mods:
            return lambda x: x is not None and norm(x).endswith(needle)
        return lambda x: x is not None and norm(x) == needle
    if "contains" in mods:
        pattern = f"*{pattern}*"
    elif "startswith" in mods:
        pattern = f"{pattern}*"
    elif "endswith" in mods:
        pattern = f"*{pattern}"
    rx = wildcard_regex(pattern, cased=cased)
    return lambda x: x is not None and rx.match(str(x)) is not None


def _expand(values: list, lists: dict[str, list[str]]) -> list:
    out = []
    for v in values:
        m = _PLACEHOLDER.match(v) if isinstance(v, str) else None
        if not m:
            out.append(v)
        elif m[1] in lists:
            out += lists[m[1]]
        else:
            raise RuleError(f"la lista '{m[1]}' no existe (crea lists/{m[1]}.txt)")
    return out


def _b64offsets(data: bytes) -> list[str]:
    """Las tres formas en que `data` puede aparecer dentro de un texto en base64,
    según su desplazamiento (modificador base64offset de Sigma)."""
    import base64
    start, end = (0, 2, 3), (None, -3, -2)
    out = []
    for i in range(3):
        enc = base64.b64encode(b" " * i + data).decode()
        out.append(enc[start[i]:end[(len(data) + i) % 3]])
    return out


def _transform(value, mods: list[str]) -> list:
    """Aplica los modificadores de transformación en orden; devuelve las variantes."""
    import base64
    variants = [value]
    for m in mods:
        nxt = []
        for v in variants:
            if m == "windash":
                text = str(v)
                nxt += [text] if "-" not in text and "/" not in text else \
                    list(dict.fromkeys([text] + [re.sub(r"(?<!\w)[-/]", d, text) for d in WINDASH]))
            elif m in ("utf16le", "wide"):
                nxt.append(str(v).encode("utf-16-le"))
            elif m == "utf16be":
                nxt.append(str(v).encode("utf-16-be"))
            elif m == "utf16":
                nxt.append(b"\xff\xfe" + str(v).encode("utf-16-le"))
            elif m == "base64":
                raw = v if isinstance(v, bytes) else str(v).encode()
                nxt.append(base64.b64encode(raw).decode())
            elif m == "base64offset":
                nxt += _b64offsets(v if isinstance(v, bytes) else str(v).encode())
        variants = nxt
    return [v.decode("latin-1") if isinstance(v, bytes) else v for v in variants]


def compile_field(spec: str, values, lists: dict | None = None) -> Pred:
    name, *mods = spec.split("|")
    if not isinstance(values, list):
        values = [values]
    if "fieldref" in mods:  # compara con el valor de otro campo del mismo evento
        if set(mods) - {"fieldref"}:
            raise RuleError("fieldref solo se admite sin otros modificadores")
        refs = [str(v) for v in values]

        def same(ev):
            a = ev.get(name)
            return a is not None and any(str(a).lower() == str(ev.get(r)).lower() for r in refs)
        return same
    if "expand" in mods:
        mods = [m for m in mods if m != "expand"]
        values = _expand(values, lists or {})
        if not values:  # lista vacía: la búsqueda nunca coincide
            unknown = set(mods) - SUPPORTED
            if unknown:
                raise RuleError(f"modificador no soportado: {', '.join(sorted(unknown))}")
            return lambda ev: False
    if not values:
        raise RuleError(f"lista vacía en {spec}")
    transforms = [m for m in mods if m in TRANSFORMS]
    if transforms:
        mods = [m for m in mods if m not in TRANSFORMS]
        if "windash" not in transforms and not {"contains", "startswith", "endswith"} & set(mods) \
                and transforms[-1] == "base64offset":
            raise RuleError("base64offset necesita contains")
        # cada valor original vale si coincide alguna de sus variantes (importa con |all)
        groups = [[compile_value(x, mods) for x in _transform(v, transforms)] for v in values]
        preds = [lambda x, g=g: any(p(x) for p in g) for g in groups]
    else:
        preds = [compile_value(v, mods) for v in values]
    combine = all if "all" in mods else any

    if len(preds) == 1:  # caso más común: sin any()/all() por medio
        only = preds[0]

        def match_one(ev: dict) -> bool:
            val = ev.get(name)
            if isinstance(val, list):
                return any(only(x) for x in val)
            return only(val)
        return match_one

    def match(ev: dict) -> bool:
        val = ev.get(name)
        if isinstance(val, list):
            return combine(any(p(x) for x in val) for p in preds)
        return combine(p(val) for p in preds)
    return match


def compile_search(defn, lists: dict | None = None) -> Pred:
    if isinstance(defn, dict):
        preds = [compile_field(k, v, lists) for k, v in defn.items()]
        return lambda ev: all(p(ev) for p in preds)
    if isinstance(defn, list):
        if all(isinstance(x, dict) for x in defn):
            subs = [compile_search(x, lists) for x in defn]
            return lambda ev: any(s(ev) for s in subs)
        # keywords: se buscan en la línea original
        kws = [compile_value(str(x), ["contains"]) for x in defn]
        return lambda ev: any(k(ev.get("log.original")) for k in kws)
    raise RuleError(f"definición de búsqueda no válida: {defn!r}")


# --- condition ------------------------------------------------------------------

_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class _ConditionParser:
    def __init__(self, text: str, searches: dict[str, Pred]):
        self.toks = _TOKEN.findall(text)
        self.i = 0
        self.searches = searches

    def _peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _next(self):
        tok = self._peek()
        if tok is None:
            raise RuleError("condición incompleta")
        self.i += 1
        return tok

    def _kw(self, word: str) -> bool:
        tok = self._peek()
        if tok is not None and tok.lower() == word:
            self.i += 1
            return True
        return False

    def parse(self) -> Pred:
        node = self._or()
        if self._peek() is not None:
            raise RuleError(f"token inesperado en condición: {self._peek()!r}")
        return node

    def _or(self) -> Pred:
        node = self._and()
        while self._kw("or"):
            left, right = node, self._and()
            node = lambda ev, l=left, r=right: l(ev) or r(ev)
        return node

    def _and(self) -> Pred:
        node = self._not()
        while self._kw("and"):
            left, right = node, self._not()
            node = lambda ev, l=left, r=right: l(ev) and r(ev)
        return node

    def _not(self) -> Pred:
        if self._kw("not"):
            inner = self._not()
            return lambda ev: not inner(ev)
        return self._atom()

    def _atom(self) -> Pred:
        tok = self._next()
        if tok == "(":
            node = self._or()
            if self._next() != ")":
                raise RuleError("falta ')' en la condición")
            return node
        if tok.lower() in ("1", "any", "all") and self._kw("of"):
            target = self._next()
            if target == "them":
                names = [n for n in self.searches if not n.startswith("_")]
            else:
                names = [n for n in self.searches if fnmatch.fnmatchcase(n, target)]
            if not names:
                raise RuleError(f"'{target}' no coincide con ninguna búsqueda")
            preds = [self.searches[n] for n in names]
            if tok.lower() == "all":
                return lambda ev: all(p(ev) for p in preds)
            return lambda ev: any(p(ev) for p in preds)
        if tok in self.searches:
            return self.searches[tok]
        raise RuleError(f"búsqueda desconocida en condición: {tok!r}")


# --- reglas, correlaciones y excepciones -------------------------------------------

@dataclass
class RuleException:
    """Excepción: si `match` coincide, el evento no cuenta para las reglas indicadas."""
    targets: list
    pred: Pred
    reason: str = ""
    expires: datetime | None = None
    source: str = ""

    def applies(self, ev: dict) -> bool:
        if self.expires and ev.get("@timestamp") and ev["@timestamp"] >= self.expires:
            return False
        return self.pred(ev)


@dataclass
class Rule:
    id: str
    title: str
    level: str
    matcher: Pred
    name: str | None = None
    description: str = ""
    tags: list = field(default_factory=list)
    logsource: dict = field(default_factory=dict)
    fields: list = field(default_factory=list)
    tests: dict = field(default_factory=dict)
    exceptions: list = field(default_factory=list)
    path: str = ""

    def __post_init__(self):
        # (campo del evento, valores aceptados) precalculado: se evalúa con cada evento
        self._ls = []
        for key, evfield in (("product", "log.product"), ("service", "log.service"),
                             ("category", "log.category")):
            want = self.logsource.get(key)
            if want:
                want = str(want).lower()
                ok = {want} | (CATEGORY_ALIASES.get(want, set()) if key == "category" else set())
                self._ls.append((evfield, frozenset(ok)))

    def matches(self, ev: dict, lowered: dict | None = None) -> bool:
        """`lowered`: caché opcional {campo: valor en minúsculas} compartida entre reglas."""
        for evfield, ok in self._ls:
            if lowered is not None:
                have = lowered.get(evfield)
                if have is None:
                    have = lowered[evfield] = str(ev.get(evfield) or "").lower()
            else:
                have = str(ev.get(evfield) or "").lower()
            if have not in ok:
                return False
        return self.matcher(ev)

    def excepted(self, ev: dict) -> bool:
        return any(e.applies(ev) for e in self.exceptions)


@dataclass
class Correlation:
    id: str
    title: str
    level: str
    type: str
    rules: list
    timespan: float
    group_by: list = field(default_factory=list)
    condition: dict = field(default_factory=dict)
    value_field: str | None = None
    generate: bool = False
    name: str | None = None
    description: str = ""
    tags: list = field(default_factory=list)
    tests: dict = field(default_factory=dict)
    exceptions: list = field(default_factory=list)
    params: dict = field(default_factory=dict)   # parámetros de los tipos de comportamiento
    path: str = ""

    def condition_met(self, n: int) -> bool:
        ops = {"gt": n.__gt__, "gte": n.__ge__, "eq": n.__eq__}
        return all(ops[k](v) for k, v in self.condition.items())

    def excepted(self, ev: dict) -> bool:
        return any(e.applies(ev) for e in self.exceptions)


@dataclass
class RuleSet:
    rules: list[Rule]                 # activas
    correlations: list[Correlation]   # activas
    errors: list[str] = field(default_factory=list)
    catalog: list[dict] = field(default_factory=list)   # todo lo que hay en disco
    all_rules: list[Rule] = field(default_factory=list)
    all_correlations: list[Correlation] = field(default_factory=list)
    lists: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.all_rules:
            self.all_rules = list(self.rules)
        if not self.all_correlations:
            self.all_correlations = list(self.correlations)


_SPAN = re.compile(r"^(\d+)\s*([smhdw])$")
_SPAN_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_timespan(text) -> float:
    m = _SPAN.match(str(text).strip())
    if not m:
        raise RuleError(f"timespan no válido: {text!r} (usa 30s, 5m, 1h, 1d)")
    return int(m[1]) * _SPAN_SECONDS[m[2]]


def _level(doc: dict) -> str:
    level = str(doc.get("level", "medium")).lower()
    if level not in LEVELS:
        raise RuleError(f"level no válido: {level}")
    return level


def _tests(doc: dict) -> dict:
    t = doc.get("tests") or {}
    if not isinstance(t, dict) or set(t) - {"match", "nomatch"}:
        raise RuleError("tests debe tener solo 'match' y/o 'nomatch'")
    return t


def build_rule(doc: dict, path: str = "", lists: dict | None = None) -> Rule:
    if not doc.get("title"):
        raise RuleError("falta title")
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise RuleError("falta detection.condition")
    searches = {k: compile_search(v, lists) for k, v in det.items()
                if k not in ("condition", "timeframe")}
    conds = det["condition"] if isinstance(det["condition"], list) else [det["condition"]]
    preds = [_ConditionParser(str(c), searches).parse() for c in conds]
    matcher = preds[0] if len(preds) == 1 else (lambda ev: any(p(ev) for p in preds))
    return Rule(id=str(doc.get("id") or doc["title"]), title=doc["title"], level=_level(doc),
                matcher=matcher, name=doc.get("name"), description=doc.get("description", ""),
                tags=doc.get("tags") or [], logsource=doc.get("logsource") or {},
                fields=doc.get("fields") or [], tests=_tests(doc), path=path)


def build_correlation(doc: dict, path: str = "") -> Correlation:
    if not doc.get("title"):
        raise RuleError("falta title")
    c = doc["correlation"]
    ctype = c.get("type")
    if ctype not in ("event_count", "value_count", "temporal", *BEHAVIOR_DEFAULTS):
        raise RuleError(f"tipo de correlación no soportado: {ctype}")
    params = _behavior_params(ctype, c) if ctype in BEHAVIOR_DEFAULTS else {}
    cond = dict(c.get("condition") or {})
    value_field = cond.pop("field", None)
    if ctype == "value_count" and not value_field:
        raise RuleError("value_count necesita condition.field")
    if set(cond) - {"gt", "gte", "eq"}:
        raise RuleError("condition de correlación admite gt, gte y eq")
    rules = c.get("rules") or []
    if isinstance(rules, str):
        rules = [rules]
    if not rules:
        raise RuleError("la correlación no referencia ninguna regla")
    group_by = c.get("group-by") or []
    if isinstance(group_by, str):
        group_by = [group_by]
    if ctype in BEHAVIOR_DEFAULTS:
        if not group_by and ctype != "volume_spike":
            raise RuleError(f"{ctype} necesita group-by")
        timespan = parse_timespan(c.get("timespan") or BEHAVIOR_DEFAULTS[ctype]["timespan"])
    elif "timespan" not in c:
        raise RuleError("falta correlation.timespan")
    else:
        timespan = parse_timespan(c["timespan"])
    return Correlation(id=str(doc.get("id") or doc["title"]), title=doc["title"], level=_level(doc),
                       type=ctype, rules=rules, timespan=timespan, params=params,
                       group_by=group_by, condition=cond, value_field=value_field,
                       generate=bool(c.get("generate", False)), name=doc.get("name"),
                       description=doc.get("description", ""), tags=doc.get("tags") or [],
                       tests=_tests(doc), path=path)


# Tipos de comportamiento (minisiem.behavior) y sus parámetros por defecto
BEHAVIOR_DEFAULTS = {
    "first_seen": {"timespan": "1d", "learning": "7d", "max_values": 500},
    "volume_spike": {"timespan": "1h", "history": "24h", "factor": 3, "min": 20},
    "impossible_travel": {"timespan": "2h", "max_speed": 900, "min_distance": 500},
}


def _behavior_params(ctype: str, c: dict) -> dict:
    d = BEHAVIOR_DEFAULTS[ctype]
    p = {}
    if ctype == "first_seen":
        if not c.get("field"):
            raise RuleError("first_seen necesita field (el valor cuya novedad se vigila)")
        p["field"] = c["field"]
        p["learning"] = parse_timespan(c.get("learning", d["learning"]))
        p["max_values"] = int(c.get("max_values", d["max_values"]))
    elif ctype == "volume_spike":
        p["history"] = parse_timespan(c.get("history", d["history"]))
        p["factor"] = float(c.get("factor", d["factor"]))
        p["min"] = int(c.get("min", d["min"]))
        if p["factor"] <= 1 or p["min"] < 1:
            raise RuleError("volume_spike: factor > 1 y min >= 1")
    else:
        p["max_speed"] = float(c.get("max_speed", d["max_speed"]))
        p["min_distance"] = float(c.get("min_distance", d["min_distance"]))
    return p


def _expiry(value) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime.combine(value, time.max, tzinfo=timezone.utc)
    try:
        return _expiry(date.fromisoformat(str(value)))
    except ValueError as exc:
        raise RuleError(f"expires no válido: {value!r} (usa AAAA-MM-DD)") from exc


def build_exception(entry: dict, path: str = "", lists: dict | None = None) -> RuleException:
    if not isinstance(entry, dict) or "rule" not in entry or "match" not in entry:
        raise RuleError("cada excepción necesita 'rule' y 'match'")
    targets = entry["rule"] if isinstance(entry["rule"], list) else [entry["rule"]]
    return RuleException(targets=[str(t) for t in targets],
                         pred=compile_search(entry["match"], lists),
                         reason=str(entry.get("reason", "")),
                         expires=_expiry(entry.get("expires")), source=path)


# --- carga desde disco ---------------------------------------------------------------

@dataclass
class Sources:
    """Directorios de reglas, listas y excepciones. Las claves de fichero son
    'rules/web/nginx.yml', 'lists/x.txt', 'exceptions/y.yml'."""
    rules_dir: Path
    lists_dir: Path | None = None
    exceptions_dir: Path | None = None

    def roots(self) -> dict[str, Path]:
        out = {"rules": Path(self.rules_dir)}
        if self.lists_dir:
            out["lists"] = Path(self.lists_dir)
        if self.exceptions_dir:
            out["exceptions"] = Path(self.exceptions_dir)
        return out


SUFFIXES = {"rules": (".yml", ".yaml"), "exceptions": (".yml", ".yaml"), "lists": (".txt",)}


def iter_files(src: Sources, root: str, overrides: dict | None = None) -> dict[str, str]:
    """{clave: contenido} de un directorio, aplicando `overrides` (None = borrado)."""
    base = src.roots().get(root)
    out: dict[str, str] = {}
    if base and base.is_dir():
        for p in sorted(base.rglob("*")):
            rel = p.relative_to(base)
            if p.is_file() and p.suffix in SUFFIXES[root] and not any(
                    part.startswith(".") for part in rel.parts):
                if root == "rules" and rel.as_posix() == DISABLED_FILE:
                    continue
                out[f"{root}/{rel.as_posix()}"] = p.read_text(encoding="utf-8")
    for key, content in (overrides or {}).items():
        if key.startswith(root + "/") and key != f"rules/{DISABLED_FILE}":
            if content is None:
                out.pop(key, None)
            else:
                out[key] = content
    return dict(sorted(out.items()))


def read_disabled(src: Sources, overrides: dict | None = None) -> set[str]:
    key = f"rules/{DISABLED_FILE}"
    if overrides and key in overrides:
        text = overrides[key] or ""
    else:
        p = Path(src.rules_dir) / DISABLED_FILE
        text = p.read_text(encoding="utf-8") if p.exists() else ""
    return {ln.split("#")[0].strip() for ln in text.splitlines()} - {""}


def parse_list(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def _entry(kind: str, key: str, obj=None, doc: dict | None = None, error: str | None = None) -> dict:
    doc = doc or {}
    e = {"kind": kind, "file": key, "title": getattr(obj, "title", None) or doc.get("title") or "?",
         "id": getattr(obj, "id", None) or doc.get("id"), "level": getattr(obj, "level", None),
         "name": getattr(obj, "name", None), "enabled": True, "error": error}
    if kind == "correlation" and obj:
        e["type"] = obj.type
    if obj is not None and hasattr(obj, "tests"):
        e["tests"] = sum(len(v or []) for v in obj.tests.values())
    return e


def load_rules(src: Sources | str | Path, overrides: dict | None = None,
               strict: bool = True) -> RuleSet:
    """Carga todo. Con strict=True cualquier error lanza RuleError; si no, los
    errores se devuelven en RuleSet.errors y se cargan las reglas válidas."""
    if not isinstance(src, Sources):
        src = Sources(Path(src))
    errors: list[str] = []
    catalog: list[dict] = []

    lists = {Path(k).stem: parse_list(v) for k, v in iter_files(src, "lists", overrides).items()}

    rules: list[Rule] = []
    corrs: list[Correlation] = []
    for key, text in iter_files(src, "rules", overrides).items():
        try:
            docs = [d for d in yaml.safe_load_all(text) if d]
        except yaml.YAMLError as exc:
            errors.append(f"{key}: YAML no válido: {exc}")
            catalog.append(_entry("rule", key, error=f"YAML no válido: {exc}"))
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                errors.append(f"{key}: cada documento debe ser un mapa")
                continue
            kind = "correlation" if "correlation" in doc else "rule"
            try:
                if kind == "correlation":
                    obj = build_correlation(doc, key)
                    corrs.append(obj)
                else:
                    obj = build_rule(doc, key, lists)
                    rules.append(obj)
                catalog.append(_entry(kind, key, obj))
            except (RuleError, KeyError, re.error, ValueError, TypeError) as exc:
                msg = str(exc) if isinstance(exc, RuleError) else f"{type(exc).__name__}: {exc}"
                errors.append(f"{key} [{doc.get('title', '?')}]: {msg}")
                catalog.append(_entry(kind, key, doc=doc, error=msg))

    # nombres e ids
    names = [r.name for r in rules if r.name]
    for n in sorted({n for n in names if names.count(n) > 1}):
        errors.append(f"nombre de regla duplicado: {n}")
    ids = [x.id for x in (*rules, *corrs)]
    for i in sorted({i for i in ids if ids.count(i) > 1}):
        errors.append(f"id duplicado: {i}")
    for c in corrs:
        missing = set(c.rules) - set(names)
        if missing:
            errors.append(f"{c.path} [{c.title}]: referencia reglas inexistentes: {', '.join(sorted(missing))}")

    # excepciones
    by_ref: dict[str, list] = {}
    for x in (*rules, *corrs):
        for ref in {x.id, x.title, x.name} - {None}:
            by_ref.setdefault(ref, []).append(x)
    for key, text in iter_files(src, "exceptions", overrides).items():
        try:
            data = [d for d in yaml.safe_load_all(text) if d]
        except yaml.YAMLError as exc:
            errors.append(f"{key}: YAML no válido: {exc}")
            catalog.append(_entry("exception", key, error="YAML no válido"))
            continue
        entries = [e for d in data for e in (d if isinstance(d, list) else [d])]
        for n, entry in enumerate(entries, 1):
            label = f"{key} #{n}"
            try:
                exc_obj = build_exception(entry, key, lists)
                for t in exc_obj.targets:
                    targets = [*rules, *corrs] if t == "*" else by_ref.get(t)
                    if not targets:
                        raise RuleError(f"la regla '{t}' no existe")
                    for x in targets:
                        x.exceptions.append(exc_obj)
                catalog.append({"kind": "exception", "file": key, "title": exc_obj.reason or label,
                                "id": None, "level": None, "name": None, "enabled": True,
                                "error": None, "targets": exc_obj.targets,
                                "expires": exc_obj.expires.date().isoformat() if exc_obj.expires else None})
            except (RuleError, re.error, ValueError, TypeError) as exc:
                errors.append(f"{label}: {exc}")
                catalog.append({**_entry("exception", key, error=str(exc)), "title": label})

    if strict and errors:
        raise RuleError("\n".join(errors))

    # desactivadas: una correlación queda inactiva si alguna regla que usa lo está
    disabled = read_disabled(src, overrides)
    active_rules = [r for r in rules if r.id not in disabled]
    active_names = {r.name for r in active_rules if r.name}
    active_corrs = [c for c in corrs if c.id not in disabled and set(c.rules) <= active_names]
    active_ids = {x.id for x in (*active_rules, *active_corrs)}
    for e in catalog:
        if e["kind"] != "exception" and e["id"]:
            e["enabled"] = e["id"] in active_ids
            e["disabled"] = e["id"] in disabled
    return RuleSet(active_rules, active_corrs, errors, catalog, rules, corrs, lists)
