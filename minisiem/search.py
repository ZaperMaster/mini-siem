"""Lenguaje de búsqueda del panel, traducido a SQL parametrizado.

    source.ip:203.0.113.50                       igualdad (sin distinguir mayúsculas)
    user.name:adm*   url.path:*wp-login*          comodines * y ?
    http.response.status_code:>=400               comparaciones > >= < <=
    threat.feeds:firehol                          también busca dentro de listas
    host.name:*                                   el campo existe
    user.name:"juan pérez"                        valores con espacios
    event.outcome:failure AND NOT host.name:web01
    (source.ip:1.2.3.4 OR source.ip:5.6.7.8) -user.name:root
    sudo "NOT in sudoers"                         texto libre (mensaje y todos los campos)

Sin operador entre términos se entiende AND. AND/OR/NOT en mayúsculas o minúsculas.
En alertas, los campos que no son propios de la alerta se buscan en sus eventos de
evidencia y en los campos del group-by.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

_TOKEN = re.compile(r'\s*(\(|\)|[^\s()"]+:"(?:[^"\\]|\\.)*"|"(?:[^"\\]|\\.)*"|[^\s()]+)')
_FIELD = re.compile(r"^([A-Za-z_@][\w.@\-]*):(.*)$", re.S)
_SAFE_FIELD = re.compile(r"^[\w.@\-]+$")
_NUM = re.compile(r"^-?\d+(?:\.\d+)?$")

EVENT_COLUMNS = {"host.name": "host", "log.product": "product", "event.category": "category",
                 "event.action": "action", "event.outcome": "outcome", "user.name": "user",
                 "source.ip": "src_ip", "message": "message"}
ALERT_COLUMNS = {"host.name": "host", "host": "host", "level": "level", "status": "status",
                 "title": "title", "rule.title": "title", "rule.id": "rule_id",
                 "summary": "summary", "incident": "incident_id"}


class SearchError(ValueError):
    pass


def _unquote(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s[1:-1])


def _like(value: str) -> str:
    """Valor con comodines * ? -> patrón LIKE (escapando % _ \\)."""
    v = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return v.replace("*", "%").replace("?", "_")


class _Compiler:
    def __init__(self, text: str, kind: str):
        self.toks = [t for t in _TOKEN.findall(text) if t.strip()]
        self.i = 0
        self.kind = kind
        self.table = "events" if kind == "events" else "alerts"
        self.columns = EVENT_COLUMNS if kind == "events" else ALERT_COLUMNS
        self.params: list = []

    # --- análisis ---
    def compile(self) -> str:
        if not self.toks:
            return ""
        sql = self._or()
        if self.i < len(self.toks):
            raise SearchError(f"no se esperaba {self.toks[self.i]!r}")
        return sql

    def _peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _kw(self, word):
        t = self._peek()
        if t is not None and t.upper() == word:
            self.i += 1
            return True
        return False

    def _or(self):
        parts = [self._and()]
        while self._kw("OR"):
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"

    def _and(self):
        parts = [self._not()]
        while True:
            if self._kw("AND"):
                parts.append(self._not())
                continue
            t = self._peek()
            if t is None or t == ")" or t.upper() == "OR":
                break
            parts.append(self._not())  # AND implícito
        return parts[0] if len(parts) == 1 else "(" + " AND ".join(parts) + ")"

    def _not(self):
        # COALESCE: "no es X" incluye los eventos que no tienen el campo (NULL)
        if self._kw("NOT"):
            return f"NOT COALESCE({self._not()}, 0)"
        t = self._peek()
        if t and t.startswith("-") and len(t) > 1 and not _NUM.match(t):
            self.toks[self.i] = t[1:]
            return f"NOT COALESCE({self._not()}, 0)"
        return self._atom()

    def _atom(self):
        t = self._peek()
        if t is None:
            raise SearchError("la búsqueda termina de forma incompleta")
        self.i += 1
        if t == "(":
            inner = self._or()
            if self._peek() != ")":
                raise SearchError("falta cerrar un paréntesis")
            self.i += 1
            return inner
        if t == ")":
            raise SearchError("paréntesis de cierre sin abrir")
        m = _FIELD.match(t)
        if m:
            value = m[2]
            if value.startswith('"') and value.endswith('"') and len(value) >= 2:
                return self._field(m[1], _unquote(value), quoted=True)
            if not value:
                raise SearchError(f"falta el valor en {t!r}")
            return self._field(m[1], value, quoted=False)
        return self._text(_unquote(t) if t.startswith('"') and len(t) >= 2 else t)

    # --- generación ---
    def _cond(self, expr: str, value: str, quoted: bool) -> str:
        """Condición sobre una expresión SQL ya extraída."""
        if not quoted:
            for op in (">=", "<=", ">", "<"):
                if value.startswith(op):
                    num = value[len(op):]
                    if not _NUM.match(num):
                        raise SearchError(f"{op} necesita un número, no {num!r}")
                    self.params.append(float(num))
                    return f"CAST({expr} AS REAL) {op} ?"
            if value == "*":
                return f"{expr} IS NOT NULL"
            if "*" in value or "?" in value:
                self.params.append(_like(value))
                return f"CAST({expr} AS TEXT) LIKE ? ESCAPE '\\'"
            if value.lower() in ("true", "false"):
                self.params += ["1" if value.lower() == "true" else "0", value.lower()]
                return f"(CAST({expr} AS TEXT) = ? OR CAST({expr} AS TEXT) = ?)"
        self.params.append(value)
        return f"CAST({expr} AS TEXT) = ? COLLATE NOCASE"

    def _field(self, name: str, value: str, quoted: bool) -> str:
        if name in self.columns:
            return self._cond(self.columns[name], value, quoted)
        if not _SAFE_FIELD.match(name):
            raise SearchError(f"nombre de campo no válido: {name!r}")
        path = f'$."{name}"'
        if self.kind == "events":
            # json_each recorre listas y devuelve el propio valor si es escalar
            return (f"EXISTS (SELECT 1 FROM json_each({self.table}.data, '{path}') j"
                    f" WHERE {self._cond('j.value', value, quoted)})")
        c1 = self._cond("v.value", value, quoted)
        c2 = self._cond("g.value", value, quoted)
        return ("(EXISTS (SELECT 1 FROM json_each(alerts.data, '$.events') e,"
                f" json_each(e.value, '{path}') v WHERE {c1})"
                f" OR EXISTS (SELECT 1 FROM json_each(alerts.data, '$.group.\"{name}\"') g WHERE {c2}))")

    def _text(self, word: str) -> str:
        text_col = "message" if self.kind == "events" else "summary"
        pat = "%" + _like(word) + "%"
        self.params += [pat, pat]
        return f"({text_col} LIKE ? ESCAPE '\\' OR data LIKE ? ESCAPE '\\')"


def compile_search(text: str, kind: str = "events") -> tuple[str, list]:
    """Devuelve (condición SQL, parámetros); condición vacía si no hay búsqueda."""
    if kind not in ("events", "alerts"):
        raise ValueError(kind)
    if len(text) > 2000:
        raise SearchError("búsqueda demasiado larga")
    c = _Compiler(text or "", kind)
    return c.compile(), c.params


_REL = re.compile(r"^(\d+)\s*([mhdw])$")


def parse_since(text: str | None, now: datetime | None = None) -> str | None:
    """'24h', '7d', '30m' o una fecha ISO -> ISO en UTC (para comparar con ts)."""
    if not text:
        return None
    m = _REL.match(text.strip())
    if m:
        unit = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}[m[2]]
        dt = (now or datetime.now(timezone.utc)) - timedelta(**{unit: int(m[1])})
    else:
        try:
            dt = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise SearchError(f"fecha no válida: {text!r} (usa 24h, 7d o AAAA-MM-DD)") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
