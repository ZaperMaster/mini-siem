"""API del editor de reglas del panel web.

    GET  /api/rules                  catálogo: ficheros, reglas, errores, estado
    GET  /api/rules/file?key=...     contenido de un fichero
    POST /api/rules/validate         {key, content}            -> errores + tests
    POST /api/rules/backtest         {key, content, days}      -> resultado
    POST /api/rules/save             {key, content, create}    -> valida y escribe
    POST /api/rules/delete           {key}                     -> a la papelera
    POST /api/rules/toggle           {id, enabled}
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import timezone

from .ruleops import (RuleManager, backtest, ids_in, run_rule_tests, with_enabled)
from .rules import RuleError, iter_files

MAX_BACKTEST_DAYS = 90


class RulesAPI:
    def __init__(self, manager: RuleManager, db_path: str, writable: bool,
                 tz=timezone.utc, dedup_seconds: float = 600):
        self.m = manager
        self.db_path = db_path
        self.writable = writable
        self.tz = tz
        self.dedup = dedup_seconds

    # --- lectura -------------------------------------------------------------------
    def catalog(self) -> dict:
        rs = self.m.load(strict=False)
        files = {}
        for root in self.m.src.roots():
            for key in iter_files(self.m.src, root):
                files[key] = {"key": key, "root": root, "entries": []}
        for e in rs.catalog:
            files.setdefault(e["file"], {"key": e["file"], "root": e["file"].split("/")[0],
                                         "entries": []})["entries"].append(e)
        return {
            "files": list(files.values()),
            "errors": rs.errors,
            "lists": {k: len(v) for k, v in rs.lists.items()},
            "writable": self.writable,
            "active": {"rules": len(rs.rules), "correlations": len(rs.correlations)},
            "engine": {"last_error": self.m.last_error,
                       "loaded_at": self.m.loaded_at.isoformat() if self.m.loaded_at else None},
        }

    def file(self, key: str) -> dict:
        return {"key": key, "content": self.m.read(key)}

    # --- validar / probar ------------------------------------------------------------
    def validate(self, body: dict) -> dict:
        key, content = _key_content(body)
        self.m.path_for(key)
        rs = self.m.load({key: content}, strict=False)
        mine = [e for e in rs.catalog if e["file"] == key]
        # errores de este fichero primero; los demás pueden ser consecuencia (referencias)
        errors = sorted(rs.errors, key=lambda e: not e.startswith(key))
        ids = ids_in(rs, key)
        tests = [asdict(t) for t in run_rule_tests(rs, ids)] if ids else []
        return {"ok": not errors and all(t["ok"] for t in tests), "errors": errors,
                "entries": mine, "tests": tests}

    def backtest(self, body: dict) -> dict:
        key, content = _key_content(body)
        days = min(float(body.get("days") or 7), MAX_BACKTEST_DAYS)
        rs = self.m.load({key: content})
        ids = ids_in(rs, key)
        if not ids:
            raise RuleError("este fichero no define reglas que probar")
        res = backtest(with_enabled(rs, ids), self.db_path, ids, days, tz=self.tz,
                       dedup_seconds=self.dedup)
        return res.to_dict()

    # --- escritura ---------------------------------------------------------------------
    def _check_writable(self):
        if not self.writable:
            raise PermissionError("panel en modo solo lectura: configura web.password "
                                  "para editar desde fuera de este equipo")

    def save(self, body: dict) -> dict:
        self._check_writable()
        key, content = _key_content(body)
        if body.get("create") and self.m.path_for(key).exists():
            raise FileExistsError(key)
        if not content.endswith("\n"):
            content += "\n"
        rs = self.m.write(key, content)
        return {"ok": True, "key": key,
                "active": {"rules": len(rs.rules), "correlations": len(rs.correlations)}}

    def delete(self, body: dict) -> dict:
        self._check_writable()
        key = str(body.get("key") or "")
        if not self.m.path_for(key).exists():
            raise FileNotFoundError(key)
        self.m.delete(key)
        return {"ok": True}

    def toggle(self, body: dict) -> dict:
        self._check_writable()
        self.m.set_enabled(str(body.get("id") or ""), bool(body.get("enabled")))
        return {"ok": True}


def _key_content(body: dict) -> tuple[str, str]:
    key, content = body.get("key"), body.get("content")
    if not isinstance(key, str) or not isinstance(content, str):
        raise RuleError("faltan 'key' y 'content'")
    return key, content.replace("\r\n", "\n")
