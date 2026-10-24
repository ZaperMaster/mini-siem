"""Gestión de tus datos desde el panel: importar ficheros de log, editar el inventario
de equipos y borrar todos los datos para empezar de cero."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import tempfile
from pathlib import Path

import yaml

from .enrich import CRITICALITY, load_assets

KINDS = ("syslog", "nginx", "winxml", "winjson", "auto")


def guess_kind(name: str, text: str) -> str:
    """Tipo de log por el contenido (y el nombre del fichero para nginx)."""
    head = text.lstrip()[:200]
    if head.startswith("<"):
        return "winxml" if "<Event" in head else "syslog"
    if head.startswith("{"):
        return "winjson"
    if "nginx" in Path(name).name.lower() or "access" in Path(name).name.lower():
        return "nginx"
    return "syslog"


# --- importar ------------------------------------------------------------------------------

class Importer:
    """Mete un fichero de log en el SIEM. Con `run` en marcha lo pasa por la cola en vivo
    (mismo pipeline, sin procesar el estado desde dos hilos); si solo está el panel, lo
    procesa aquí con las reglas y el enriquecimiento actuales."""

    def __init__(self, cfg: dict, manager, enrichment=None, queue=None):
        self.cfg = cfg
        self.manager = manager
        self.enrichment = enrichment
        self.queue = queue
        self.loop = None          # lo fija `run` cuando arranca su bucle

    def run(self, name: str, text: str, kind: str | None = None, host: str | None = None) -> dict:
        kind = kind if kind in KINDS and kind != "auto" else guess_kind(name, text)
        host = (host or "").strip() or None
        chunks = [text] if kind == "winxml" else [ln for ln in text.splitlines() if ln.strip()]
        if not chunks:
            raise ValueError("el fichero está vacío")
        if self.queue is not None and self.loop is not None and self.loop.is_running():
            async def feed():
                for c in chunks:
                    await self.queue.put(c, kind, host or "importado", "import")
            asyncio.run_coroutine_threadsafe(feed(), self.loop).result(timeout=900)
            return {"kind": kind, "lines": len(chunks), "live": True}
        return self._process(chunks, kind, host)

    def _process(self, chunks, kind, host) -> dict:
        from .cases import IncidentPolicy
        from .engine import Engine
        from .ingest import Pipeline
        from .outputs import SQLiteStore
        rs = self.manager.load()
        store = SQLiteStore(self.cfg["database"], self.cfg.get("store_events", True),
                            IncidentPolicy.from_config(self.cfg.get("incidents")))
        try:
            engine = Engine(rs, self.cfg["tz"], [store], self.cfg.get("dedup_seconds", 600))
            enrich = None
            if self.enrichment is not None:
                self.enrichment.reload_if_changed()
                engine.alert_hooks.append(lambda a: self.enrichment.enricher.adjust_alert(a))
                enrich = lambda ev: self.enrichment.enricher.apply(ev)  # noqa: E731
            pipe = Pipeline(engine, store, enrich=enrich)
            alerts = 0
            for c in chunks:
                alerts += len(pipe.handle_line(c, kind, host))
        finally:
            store.close()
        return {"kind": kind, "lines": len(chunks), "events": pipe.count, "alerts": alerts, "live": False}


# --- inventario --------------------------------------------------------------------------------

FIELDS = ("name", "hosts", "ips", "criticality", "role", "owner", "tags", "silence_after", "description")
LIST_FIELDS = ("hosts", "ips", "tags")


def _header(path: Path) -> str:
    """Comentarios del principio del fichero (se conservan al guardar desde el panel)."""
    if not path.exists():
        return "# Inventario de equipos (se edita desde el panel: Datos -> Inventario)\n"
    lines = []
    for ln in path.read_text(encoding="utf-8").splitlines():
        if ln.startswith("#") or not ln.strip():
            lines.append(ln)
        else:
            break
    return "\n".join(lines).rstrip() + "\n\n"


def inventory_read(path: str | Path) -> dict:
    p = Path(path)
    data = yaml.safe_load(p.read_text(encoding="utf-8")) if p.exists() else None
    items = []
    for d in data or []:
        if isinstance(d, dict):
            items.append({k: d.get(k) for k in FIELDS if d.get(k) not in (None, "", [])})
    return {"items": items, "criticality": list(CRITICALITY), "file": str(p)}


def _clean_item(d: dict) -> dict:
    out = {}
    for k in FIELDS:
        v = d.get(k)
        if k in LIST_FIELDS:
            if isinstance(v, str):
                v = [x.strip() for x in v.replace("\n", ",").split(",")]
            v = [str(x).strip() for x in (v or []) if str(x).strip()]
        elif v is not None:
            v = str(v).strip()
        if v not in (None, "", []):
            out[k] = v
    if out.get("hosts") == [out.get("name")]:
        out.pop("hosts")                      # por defecto ya es el nombre
    return out


def inventory_save(path: str | Path, items: list) -> int:
    """Valida el inventario completo y solo entonces sustituye el fichero."""
    if not isinstance(items, list):
        raise ValueError("se espera una lista de equipos")
    clean = [_clean_item(d) for d in items if isinstance(d, dict)]
    clean = [d for d in clean if d]           # filas vacías del formulario
    for i, d in enumerate(clean, 1):
        if not d.get("name"):
            raise ValueError(f"el equipo nº {i} tiene datos pero no tiene nombre")
    names = [d.get("name", "").lower() for d in clean]
    dupes = sorted({n for n in names if n and names.count(n) > 1})
    if dupes:
        raise ValueError(f"equipos repetidos: {', '.join(dupes)}")
    p = Path(path)
    text = _header(p) + (yaml.safe_dump(clean, allow_unicode=True, sort_keys=False) if clean else "[]\n")
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".assets.", suffix=".tmp")
    os.close(fd)
    try:
        Path(tmp).write_text(text, encoding="utf-8", newline="\n")
        try:
            load_assets(Path(tmp))            # valida con el mismo cargador que usa el SIEM
        except ValueError as exc:             # sin la ruta del fichero temporal en el mensaje
            raise ValueError(str(exc).replace(f"{tmp}: ", "")) from None
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return len(clean)


# --- empezar de cero ------------------------------------------------------------------------------

DATA_TABLES = ("events", "alerts", "incidents", "notes", "blocks", "behavior_state")


def reset_data(db_path: str | Path) -> dict:
    """Vacía eventos, alertas, incidentes, comentarios, bloqueos y lo aprendido por las
    reglas de comportamiento. No toca reglas, listas, excepciones ni configuración."""
    db = sqlite3.connect(str(db_path), timeout=30)
    try:
        have = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        counts = {}
        for t in DATA_TABLES:
            if t in have:
                counts[t] = db.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
                db.execute(f"DELETE FROM {t}")
        db.commit()
        db.execute("VACUUM")
    finally:
        db.close()
    return counts
