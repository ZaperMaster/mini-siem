"""Panel web de solo lectura sobre la base de datos SQLite (sin dependencias).

    GET /                       página del panel
    GET /api/stats              resumen de las últimas 24 h con datos
    GET /api/alerts?level=&host=&q=&limit=&offset=
    GET /api/alerts/<id>        alerta completa con eventos de evidencia
    GET /api/events?host=&product=&category=&outcome=&q=&limit=&offset=
    GET /api/events/<id>
    GET /api/hosts
"""

from __future__ import annotations

import base64
import csv
import io
import hmac
import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, cases
from .search import compile_search, parse_since
from .outputs import init_db
from .rules import LEVELS, RuleError

log = logging.getLogger(__name__)
STATIC = Path(__file__).parent / "static"
STATIC_FILES = {"manifest.webmanifest": "application/manifest+json", "sw.js": "text/javascript; charset=utf-8",
                "icon-192.png": "image/png", "icon-512.png": "image/png"}
STATIC_PATHS = {name: STATIC / name for name in STATIC_FILES}
MAX_LIMIT = 500
MAX_BODY = 1_000_000
MAX_UPLOAD = 50_000_000
LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}


class Dashboard:
    def __init__(self, db_path: str | Path, context: dict | None = None):
        self.db_path = str(db_path)
        self.context = context or {}   # enrichment (EnrichmentManager), retention (RetentionPolicy)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.db_path)  # crea/actualiza las tablas
        try:
            init_db(db)
        finally:
            db.close()

    def _query(self, sql: str, params=()) -> list[sqlite3.Row]:
        db = sqlite3.connect(self.db_path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            return db.execute(sql, params).fetchall()
        finally:
            db.close()

    # ------------------------------------------------------------------
    def stats(self) -> dict:
        newest = self._query("SELECT max(ts) AS t FROM (SELECT max(ts) AS ts FROM alerts"
                             " UNION ALL SELECT max(ts) FROM events)")[0]["t"]
        end = datetime.fromisoformat(newest) if newest else datetime.now(timezone.utc)
        end = end.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
        start = end - timedelta(hours=24)
        rng = (start.isoformat(timespec="seconds"), end.isoformat(timespec="seconds"))

        levels = {r["level"]: r["n"] for r in self._query(
            "SELECT level, count(*) AS n FROM alerts WHERE ts >= ? AND ts < ? GROUP BY level", rng)}
        hourly_alerts = {r["h"]: r["n"] for r in self._query(
            "SELECT substr(ts, 1, 13) AS h, count(*) AS n FROM alerts"
            " WHERE ts >= ? AND ts < ? GROUP BY h", rng)}
        hourly_events = {r["h"]: r["n"] for r in self._query(
            "SELECT substr(ts, 1, 13) AS h, count(*) AS n FROM events"
            " WHERE ts >= ? AND ts < ? GROUP BY h", rng)}
        hours = []
        for i in range(24):
            h = (start + timedelta(hours=i)).isoformat()[:13]
            hours.append({"hour": h + ":00:00+00:00", "alerts": hourly_alerts.get(h, 0),
                          "events": hourly_events.get(h, 0)})
        top_rules = self._query(
            "SELECT title, level, count(*) AS n FROM alerts WHERE ts >= ? AND ts < ?"
            " GROUP BY title ORDER BY n DESC LIMIT 6", rng)
        top_ips = self._query(
            "SELECT src_ip, count(*) AS n,"
            " max(json_extract(data, '$.\"source.geo.country_iso_code\"')) AS country,"
            " max(json_extract(data, '$.\"threat.matched\"')) AS threat,"
            " max(json_extract(data, '$.\"source.ip_type\"')) AS ip_type"
            " FROM events WHERE ts >= ? AND ts < ?"
            " AND outcome = 'failure' AND src_ip IS NOT NULL"
            " GROUP BY src_ip ORDER BY n DESC LIMIT 6", rng)
        open_inc = {r["level"]: r["n"] for r in self._query(
            "SELECT level, count(*) AS n FROM incidents WHERE status IN ('new','investigating')"
            " GROUP BY level")}
        return {
            "incidents_open": sum(open_inc.values()),
            "incidents_open_levels": open_inc,
            "start": rng[0], "end": rng[1],
            "levels": {lv: levels.get(lv, 0) for lv in LEVELS},
            "alerts": sum(levels.values()),
            "events": sum(hourly_events.values()),
            "hourly": hours,
            "top_rules": [dict(r) for r in top_rules],
            "top_ips": [dict(r) for r in top_ips],
        }

    def hosts(self) -> list[str]:
        rows = self._query("SELECT host FROM events WHERE host IS NOT NULL"
                           " UNION SELECT host FROM alerts WHERE host IS NOT NULL ORDER BY 1")
        return [r["host"] for r in rows]

    def alerts(self, q: dict) -> dict:
        where, params = [], []
        if q.get("level") in LEVELS:
            allowed = LEVELS[LEVELS.index(q["level"]):]
            where.append(f"level IN ({','.join('?' * len(allowed))})")
            params += allowed
        _status_filter(q, where, params)
        if q.get("incident", "").isdigit():
            where.append("incident_id = ?")
            params.append(int(q["incident"]))
        _common_filters(q, where, params, kind="alerts")
        return self._page("alerts", "id, ts, level, title, host, summary, status, incident_id",
                          where, params, q)

    def events(self, q: dict) -> dict:
        where, params = [], []
        for key, col in (("product", "product"), ("category", "category"), ("outcome", "outcome")):
            if q.get(key):
                where.append(f"{col} = ?")
                params.append(q[key])
        _common_filters(q, where, params, kind="events")
        return self._page("events", EVENT_LIST_COLS, where, params, q)

    def events_csv(self, q: dict, max_rows: int = 10000) -> str:
        where, params = [], []
        for key, col in (("product", "product"), ("category", "category"), ("outcome", "outcome")):
            if q.get(key):
                where.append(f"{col} = ?")
                params.append(q[key])
        _common_filters(q, where, params, kind="events")
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        rows = self._query(f"SELECT {EVENT_LIST_COLS} FROM events{clause} ORDER BY ts DESC, id DESC"
                           " LIMIT ?", (*params, max_rows))
        buf = io.StringIO()
        w = csv.writer(buf)
        cols = ["ts", "host", "product", "category", "action", "outcome", "user", "src_ip",
                "country", "threat", "message"]
        w.writerow(cols)
        for r in rows:
            w.writerow([r[c] for c in cols])
        return buf.getvalue()

    def fields(self, sample: int = 3000) -> list[dict]:
        """Campos vistos en los eventos recientes, con ejemplos (para escribir reglas)."""
        seen: dict[str, dict] = {}
        for r in self._query("SELECT data FROM events ORDER BY id DESC LIMIT ?", (sample,)):
            for k, v in json.loads(r["data"]).items():
                if v is None or k in ("log.original", "@timestamp"):
                    continue
                f = seen.setdefault(k, {"field": k, "count": 0, "examples": []})
                f["count"] += 1
                ex = str(v)[:60]
                if len(f["examples"]) < 4 and ex not in f["examples"]:
                    f["examples"].append(ex)
        return sorted(seen.values(), key=lambda f: (-f["count"], f["field"]))

    def detail(self, table: str, row_id: int) -> dict | None:
        rows = self._query(f"SELECT data FROM {table} WHERE id = ?", (row_id,))
        return json.loads(rows[0]["data"]) if rows else None

    def alert_detail(self, alert_id: int) -> dict | None:
        rows = self._query("SELECT data, status, incident_id FROM alerts WHERE id = ?", (alert_id,))
        if not rows:
            return None
        out = json.loads(rows[0]["data"])
        out.update(id=alert_id, status=rows[0]["status"], incident_id=rows[0]["incident_id"])
        out["notes"] = self._with_db(lambda db: cases.notes_for(db, "alert", alert_id))
        if out["incident_id"]:
            inc = self._with_db(lambda db: cases.get_incident_row(db, out["incident_id"]))
            out["incident"] = {k: inc[k] for k in ("id", "title", "level", "status")} if inc else None
        return out

    # --- equipos y sistema --------------------------------------------------------------
    def assets(self) -> dict:
        """Inventario + equipos vistos en los logs (con los que no están inventariados)."""
        seen = {r["host"]: dict(r) for r in self._query(
            "SELECT host, max(ts) AS last_seen, count(*) AS events FROM events"
            " WHERE host IS NOT NULL GROUP BY host")}
        open_alerts = {r["host"]: r["n"] for r in self._query(
            "SELECT host, count(*) AS n FROM alerts WHERE status IN ('new','investigating')"
            " AND host IS NOT NULL GROUP BY host")}
        mgr = self.context.get("enrichment")
        enricher = mgr.enricher if mgr else None
        items, matched = [], set()
        for a in (enricher.assets if enricher else []):
            hosts = [h for h in seen if enricher.asset_for_host(h) is a]
            matched.update(hosts)
            items.append({
                "name": a.name, "criticality": a.criticality, "role": a.role, "owner": a.owner,
                "tags": a.tags, "known": True, "hosts": hosts,
                "last_seen": max((seen[h]["last_seen"] for h in hosts), default=None),
                "events": sum(seen[h]["events"] for h in hosts),
                "open_alerts": sum(open_alerts.get(h, 0) for h in hosts)})
        for h, info in sorted(seen.items()):
            if h not in matched:
                items.append({"name": h, "criticality": None, "role": None, "owner": None, "tags": [],
                              "known": False, "hosts": [h], "last_seen": info["last_seen"],
                              "events": info["events"], "open_alerts": open_alerts.get(h, 0)})
        hb = self.context.get("heartbeat")
        status = hb.status(enricher) if hb else {}
        for it in items:
            st = status.get(it["name"].lower())
            it["silent"] = bool(st and st["silent"])
            it["silence_after"] = st["after"] if st else None
        return {"inventory_loaded": enricher is not None and bool(enricher.assets),
                "heartbeat": hb is not None, "items": items}

    def system(self) -> dict:
        size = sum(Path(self.db_path + suf).stat().st_size
                   for suf in ("", "-wal") if Path(self.db_path + suf).exists())
        ev = self._query("SELECT count(*) AS n, min(ts) AS oldest, max(ts) AS newest FROM events")[0]
        counts = {t: self._query(f"SELECT count(*) AS n FROM {t}")[0]["n"] for t in ("alerts", "incidents")}
        out = {"db_bytes": size, "events": ev["n"], "oldest_event": ev["oldest"],
               "newest_event": ev["newest"], **counts}
        policy = self.context.get("retention")
        if policy:
            from .retention import plan
            out["retention"] = policy.describe()
            out["retention_pending"] = self._with_db(lambda db: plan(db, policy))
        ingest = self.context.get("ingest")
        if ingest:
            out["ingest"] = ingest.snapshot()
        cfg = self.context.get("cfg")
        if cfg:
            from .maintenance import list_backups
            backups = list_backups(cfg["backup"]["dir"])
            out["backups"] = {"count": len(backups), "newest": backups[0]["created"] if backups else None}
            out["watchdog"] = bool((cfg.get("watchdog") or {}).get("ping_url"))
        mgr = self.context.get("enrichment")
        if mgr:
            out["enrichment"] = mgr.enricher.describe()
            out["enrichment_error"] = mgr.last_error
        return out

    def attack(self, manager, days: int = 30) -> dict:
        from types import SimpleNamespace
        from .attack import coverage
        rs = manager.load(strict=False)
        active = {x.id for x in (*rs.rules, *rs.correlations)}
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        hits = {r["rule_id"]: r["n"] for r in self._query(
            "SELECT rule_id, count(*) AS n FROM alerts WHERE ts >= ? GROUP BY rule_id", (since,))}
        items = [SimpleNamespace(id=x.id, title=x.title, level=x.level, tags=x.tags, enabled=x.id in active)
                 for x in (*rs.all_rules, *rs.all_correlations)]
        catalog = None
        cfg = self.context.get("cfg")
        path = Path(cfg["intel_dir"]) / "attack.json" if cfg else None
        if path and path.exists():
            catalog = json.loads(path.read_text(encoding="utf-8"))
        return {**coverage(items, hits, catalog), "days": days}

    # --- incidentes ------------------------------------------------------------------
    def incidents(self, q: dict) -> dict:
        where, params = [], []
        _status_filter(q, where, params)
        if q.get("level") in LEVELS:
            allowed = LEVELS[LEVELS.index(q["level"]):]
            where.append(f"level IN ({','.join('?' * len(allowed))})")
            params += allowed
        if q.get("q"):
            where.append("(title LIKE ? ESCAPE '\\' OR entities LIKE ? ESCAPE '\\'"
                         " OR rules LIKE ? ESCAPE '\\')")
            params += [_like(q["q"])] * 3
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        limit = min(_int(q.get("limit"), 100), MAX_LIMIT)
        total = self._query(f"SELECT count(*) AS n FROM incidents{clause}", params)[0]["n"]
        rows = self._query(f"SELECT * FROM incidents{clause} ORDER BY last_ts DESC, id DESC"
                           " LIMIT ? OFFSET ?", (*params, limit, _int(q.get("offset"), 0)))
        items = []
        for r in rows:
            d = dict(r)
            d["entities"] = json.loads(d["entities"] or "[]")
            d["rules"] = json.loads(d["rules"] or "[]")
            items.append(d)
        return {"total": total, "items": items}

    def incident_detail(self, inc_id: int) -> dict | None:
        inc = self._with_db(lambda db: cases.get_incident_row(db, inc_id))
        if not inc:
            return None
        inc["alerts"] = [dict(r) for r in self._query(
            "SELECT id, ts, level, title, host, summary, status FROM alerts"
            " WHERE incident_id = ? ORDER BY ts, id", (inc_id,))]
        inc["notes"] = self._with_db(lambda db: cases.notes_for(db, "incident", inc_id))
        return inc

    # --- escritura -------------------------------------------------------------------
    def _with_db(self, fn, write: bool = False):
        db = sqlite3.connect(self.db_path, timeout=10)
        try:
            out = fn(db)
            if write:
                db.commit()
            return out
        finally:
            db.close()

    def set_status(self, target: str, target_id: int, body: dict, author: str) -> dict:
        status = body.get("status")
        if status not in cases.STATUSES:
            raise ValueError(f"estado no válido: {status}")
        touched = self._with_db(lambda db: cases.set_status(
            db, target, target_id, status, author, body.get("comment"),
            cascade=bool(body.get("cascade", True))), write=True)
        return {"ok": True, "alerts_updated": touched}

    def comment(self, target: str, target_id: int, body: dict, author: str) -> dict:
        text = str(body.get("text") or "").strip()
        if not text:
            raise ValueError("el comentario está vacío")
        if len(text) > 5000:
            raise ValueError("comentario demasiado largo (máx. 5000 caracteres)")
        table = {"alert": "alerts", "incident": "incidents"}[target]

        def run(db):
            if not db.execute(f"SELECT 1 FROM {table} WHERE id = ?", (target_id,)).fetchone():
                raise LookupError(f"{target} {target_id} no existe")
            return cases.add_note(db, target, target_id, author, "comment", text)
        return {"ok": True, "id": self._with_db(run, write=True)}

    def exception_draft(self, alert_id: int, body: dict) -> dict:
        data = self.detail("alerts", alert_id)
        if data is None:
            raise LookupError(f"alerta {alert_id} no existe")
        reason = body.get("reason")
        if not reason:  # el último comentario de la alerta suele explicar el falso positivo
            notes = self._with_db(lambda db: cases.notes_for(db, "alert", alert_id))
            reason = next((n["text"] for n in reversed(notes) if n["kind"] == "comment"), None)
        return {"key": "exceptions/falsos_positivos.yml",
                "snippet": cases.exception_draft(data, alert_id, reason)}

    def _page(self, table, cols, where, params, q) -> dict:
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        limit = min(_int(q.get("limit"), 100), MAX_LIMIT)
        offset = _int(q.get("offset"), 0)
        total = self._query(f"SELECT count(*) AS n FROM {table}{clause}", params)[0]["n"]
        rows = self._query(f"SELECT {cols} FROM {table}{clause} ORDER BY ts DESC, id DESC"
                           f" LIMIT ? OFFSET ?", (*params, limit, offset))
        return {"total": total, "items": [dict(r) for r in rows]}


def _int(v, default: int) -> int:
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return default


def _status_filter(q: dict, where: list, params: list) -> None:
    st = q.get("status")
    if st == "open":
        where.append("status IN ('new','investigating')")
    elif st in cases.STATUSES:
        where.append("status = ?")
        params.append(st)


EVENT_LIST_COLS = ("id, ts, host, product, category, action, outcome, user, src_ip, message,"
                   " json_extract(data, '$.\"source.geo.country_iso_code\"') AS country,"
                   " (SELECT group_concat(value, ',') FROM json_each(data, '$.\"threat.feeds\"')) AS threat")


def _common_filters(q: dict, where: list, params: list, kind: str) -> None:
    """Equipo, rango de tiempo (since/until: 24h, 7d o fecha) y búsqueda avanzada."""
    if q.get("host"):
        where.append("host = ?")
        params.append(q["host"])
    for key, op in (("since", ">="), ("until", "<")):
        if q.get(key):
            where.append(f"ts {op} ?")
            params.append(parse_since(q[key]))
    if q.get("q"):
        sql, p = compile_search(q["q"], kind)
        if sql:
            where.append(sql)
            params += p


def _like(text: str) -> str:
    """Patrón LIKE que busca `text` literal (escapa \\ % _)."""
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


# --- HTTP ------------------------------------------------------------------------

def make_handler(dash: Dashboard, password: str | None, rules_api=None, local_only: bool = True,
                 writable: bool = True):
    responder = dash.context.get("responder")
    importer = dash.context.get("importer")
    class Handler(BaseHTTPRequestHandler):
        server_version = "MiniSIEM"

        def log_message(self, fmt, *args):
            log.debug("web %s " + fmt, self.client_address[0], *args)

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code: int = 200):
            self._send(code, json.dumps(obj, ensure_ascii=False).encode(),
                       "application/json; charset=utf-8")

        def _authorized(self) -> bool:
            if not password:
                return True
            got = self.headers.get("Authorization", "")
            # cualquier usuario vale; lo que cuenta es la contraseña
            if got.startswith("Basic "):
                try:
                    _, _, pw = base64.b64decode(got[6:]).decode().partition(":")
                except ValueError:
                    return False
                return hmac.compare_digest(pw.encode(), password.encode())
            return False

        def _notifications(self, body: dict | None = None) -> dict:
            from .maintenance import update_local
            from .notify import KINDS, Notifier
            cfg = dash.context["cfg"]
            notifier = dash.context.setdefault("notifier", Notifier.from_config(cfg))
            action = (body or {}).get("action")
            if action == "test":
                return {"results": [{"name": n, "ok": ok, "error": e} for n, ok, e in notifier.test()]}
            if action == "add":
                allowed = ("type", "name", "min_level", "on", "quiet_hours", "bot_token", "chat_id", "url", "token")
                c = {k: str(body[k]).strip() for k in allowed if str(body.get(k) or "").strip()}
                if c.get("type") not in KINDS:
                    raise ValueError("elige un tipo de canal")
                channel = KINDS[c["type"]](c)      # valida los campos obligatorios
                cfg["notifications"] = [*cfg["notifications"], c]
                update_local(cfg["local_config"], {"notifications": cfg["notifications"]})
                notifier.channels.append(channel)
            elif action == "remove":
                i = int(body.get("index", -1))
                if not 0 <= i < len(cfg["notifications"]):
                    raise LookupError("ese canal no existe")
                cfg["notifications"] = [c for n, c in enumerate(cfg["notifications"]) if n != i]
                update_local(cfg["local_config"], {"notifications": cfg["notifications"]})
                del notifier.channels[i]
            elif action:
                raise ValueError("acción desconocida")
            # nunca se devuelven tokens ni URLs secretas al navegador
            return {"channels": [{"type": c.get("type"), "min_level": c.get("min_level", "high"),
                                  "on": c.get("on", "incidents"), "quiet_hours": c.get("quiet_hours"),
                                  "target": c.get("chat_id") or "configurado"} for c in cfg["notifications"]],
                    "errors": notifier.errors}

        def _update(self, apply: bool = False) -> dict:
            from .maintenance import apply_update, update_status, version_string
            cfg = dash.context["cfg"]
            branch = cfg["update"]["branch"]
            restart = dash.context.get("restart")
            if not apply:
                return {**update_status(cfg["repo_dir"], branch), "version": version_string(cfg["repo_dir"]),
                        "auto": cfg["update"].get("auto"), "supervised": bool(os.environ.get("MINISIEM_SUPERVISED"))}
            try:
                res = apply_update(cfg["repo_dir"], branch)
            except RuntimeError as exc:
                raise ValueError(str(exc))
            res["restarting"] = bool(res.get("updated") and restart and restart())
            return res

        def _data_action(self, what: str, body: dict) -> dict:
            from .dataops import inventory_save, reset_data
            enrichment = dash.context.get("enrichment")
            if what == "inventory":
                n = inventory_save(dash.context["assets_file"], body.get("items"))
                if enrichment is not None:
                    enrichment.reload_if_changed()
                return {"ok": True, "items": n}
            if str(body.get("confirm", "")).strip() != "BORRAR":
                raise ValueError('para confirmar, escribe BORRAR')
            counts = reset_data(dash.db_path)
            if responder is not None:
                responder.write_list()
            return {"ok": True, "deleted": counts}

        def _response(self, action: str, body: dict) -> dict:
            from .response import ResponseError
            try:
                if action == "check":
                    return {"ok": True, "ip": responder.check(body.get("ip", ""))}
                if action == "unblock":
                    return responder.unblock(int(body.get("id") or 0), self._author())
                ip = str(body.get("ip", "")).strip()
                # confirmación: hay que volver a escribir la IP
                if str(body.get("confirm", "")).strip() != ip:
                    raise ResponseError("para confirmar, escribe la IP exactamente")
                return responder.block(ip, body.get("duration"), str(body.get("reason") or ""),
                                       self._author(), body.get("alert_id"), body.get("incident_id"))
            except ResponseError as exc:
                if action == "check":
                    return {"ok": False, "reason": str(exc)}
                raise ValueError(str(exc))

        def _author(self) -> str:
            """El usuario de la autenticación Basic firma los comentarios."""
            got = self.headers.get("Authorization", "")
            if got.startswith("Basic "):
                try:
                    user = base64.b64decode(got[6:]).decode().partition(":")[0].strip()
                    if user:
                        return user[:40]
                except ValueError:
                    pass
            return "local"

        def _host_ok(self) -> bool:
            """Contra DNS rebinding: si solo escuchamos en local, el Host debe ser local."""
            if not local_only:
                return True
            raw = self.headers.get("Host") or ""
            host = raw[:raw.find("]") + 1] if raw.startswith("[") else raw.rsplit(":", 1)[0]
            return host in LOOPBACK

        def _gate(self) -> bool:
            if not self._host_ok():
                self._json({"error": "host no permitido"}, 403)
                return False
            if not self._authorized():
                self._send(401, b"auth required", "text/plain",
                           {"WWW-Authenticate": 'Basic realm="Mini-SIEM"'})
                return False
            return True

        def _guard(self, fn, *args):
            """Traduce excepciones a códigos HTTP."""
            try:
                return self._json(fn(*args))
            except (RuleError, ValueError) as exc:
                return self._json({"error": str(exc)}, 400)
            except PermissionError as exc:
                return self._json({"error": str(exc)}, 403)
            except FileNotFoundError as exc:
                return self._json({"error": f"no existe: {exc}"}, 404)
            except FileExistsError as exc:
                return self._json({"error": f"ya existe: {exc}"}, 409)
            except LookupError as exc:
                return self._json({"error": str(exc)}, 404)
            except sqlite3.Error as exc:
                log.warning("web: %s", exc)
                return self._json({"error": "base de datos ocupada o no disponible"}, 503)

        def do_POST(self):
            # Leer siempre el cuerpo antes de responder: si se cierra el socket con datos
            # sin leer, Windows manda un RST y el cliente ve la conexión abortada.
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            is_upload = urlparse(self.path).path == "/api/import"
            if length < 0 or length > (MAX_UPLOAD if is_upload else MAX_BODY):
                self.close_connection = True
                return self._json({"error": "petición demasiado grande o mal formada"}, 413)
            raw = self.rfile.read(length) if length else b""
            if not self._gate():
                return
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc != self.headers.get("Host"):
                return self._json({"error": "origen no permitido"}, 403)
            if is_upload:
                # no es JSON: la cabecera propia obliga al navegador a pedir permiso (preflight
                # CORS), así que una web ajena no puede enviar ficheros aquí
                if self.headers.get("X-MiniSIEM-Upload") != "1":
                    return self._json({"error": "falta la cabecera X-MiniSIEM-Upload"}, 403)
                if not writable:
                    return self._json({"error": "panel en modo solo lectura: configura web.password"}, 403)
                if importer is None:
                    return self._json({"error": "importación no disponible"}, 404)
                q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
                text = raw.decode("utf-8-sig", "replace")
                return self._guard(importer.run, q.get("name", "subido.log"), text, q.get("kind"), q.get("host"))
            # CSRF: solo JSON (fuerza preflight CORS) y, si hay Origin, del mismo sitio
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._json({"error": "se espera application/json"}, 415)
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                return self._json({"error": "JSON no válido"}, 400)
            parts = [p for p in urlparse(self.path).path.split("/") if p]
            if not isinstance(body, dict):
                return self._json({"error": "se espera un objeto JSON"}, 400)
            actions = {"validate", "backtest", "save", "delete", "toggle"}
            if rules_api is not None and len(parts) == 3 and parts[:2] == ["api", "rules"]                     and parts[2] in actions:
                return self._guard(getattr(rules_api, parts[2]), body)
            if parts in (["api", "notifications"], ["api", "update", "apply"]):
                if not writable:
                    return self._json({"error": "panel en modo solo lectura: configura web.password"}, 403)
                if "cfg" not in dash.context:
                    return self._json({"error": "no disponible"}, 404)
                return self._guard(self._notifications, body) if parts[1] == "notifications" \
                    else self._guard(self._update, True)
            if parts in (["api", "inventory"], ["api", "data", "reset"]):
                if not writable:
                    return self._json({"error": "panel en modo solo lectura: configura web.password"}, 403)
                return self._guard(self._data_action, parts[1], body)
            if len(parts) == 3 and parts[:2] == ["api", "response"] and parts[2] in ("check", "block", "unblock"):
                if responder is None:
                    return self._json({"error": "respuesta no configurada"}, 404)
                if parts[2] != "check" and not writable:
                    return self._json({"error": "panel en modo solo lectura: configura web.password"}, 403)
                return self._guard(self._response, parts[2], body)
            # /api/(alerts|incidents)/<id>/(status|comment|exception-draft)
            if len(parts) == 4 and parts[0] == "api" and parts[1] in ("alerts", "incidents")                     and parts[2].isdigit():
                target, oid, action = parts[1][:-1], int(parts[2]), parts[3]
                if action == "exception-draft" and target == "alert":
                    return self._guard(dash.exception_draft, oid, body)
                if action in ("status", "comment"):
                    if not writable:
                        return self._json({"error": "panel en modo solo lectura: configura"
                                                    " web.password"}, 403)
                    fn = dash.set_status if action == "status" else dash.comment
                    return self._guard(fn, target, oid, body, self._author())
            return self._json({"error": "no encontrado"}, 404)

        def _token_ok(self) -> bool:
            if responder is None or not responder.list_token:
                return False
            url = urlparse(self.path)
            tok = (parse_qs(url.query).get("token") or [""])[0]
            return url.path == "/api/blocklist.txt" and hmac.compare_digest(tok, responder.list_token)

        def do_GET(self):
            if not self._token_ok() and not self._gate():
                return
            url = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            parts = [p for p in url.path.split("/") if p]
            try:
                if not parts:
                    body = (STATIC / "index.html").read_bytes()
                    return self._send(200, body, "text/html; charset=utf-8")
                # la ruta sale de una tabla fija, nunca de lo que pide el navegador
                static = STATIC_PATHS.get(parts[0]) if len(parts) == 1 else None
                if static:
                    return self._send(200, static.read_bytes(), STATIC_FILES[parts[0]])
                if parts[0] != "api" or len(parts) < 2:
                    return self._json({"error": "no encontrado"}, 404)
                route = parts[1]
                if route == "stats":
                    return self._json(dash.stats())
                if route == "hosts":
                    return self._json(dash.hosts())
                if route == "fields":
                    return self._json(dash.fields())
                if route == "assets":
                    return self._guard(dash.assets)
                if route == "system":
                    return self._guard(dash.system)
                if route == "events.csv":
                    try:
                        body = dash.events_csv(q).encode("utf-8-sig")  # BOM: Excel lo abre bien
                    except ValueError as exc:
                        return self._json({"error": str(exc)}, 400)
                    return self._send(200, body, "text/csv; charset=utf-8", {
                        "Content-Disposition": 'attachment; filename="eventos.csv"'})
                if route == "attack" and rules_api is not None:
                    return self._guard(dash.attack, rules_api.m, _int(q.get("days"), 30) or 30)
                if route == "response":
                    if responder is None:
                        return self._json({"enabled": False, "active": [], "history": []})
                    responder.expire()
                    return self._json({**responder.describe(), "active": responder.active(),
                                       "history": responder.history()})
                if route == "blocklist.txt":
                    if responder is None:
                        return self._json({"error": "respuesta no configurada"}, 404)
                    responder.expire()
                    return self._send(200, responder.list_text().encode(), "text/plain; charset=utf-8")
                if route == "inventory" and dash.context.get("assets_file"):
                    from .dataops import inventory_read
                    return self._guard(inventory_read, dash.context["assets_file"])
                if route == "me":
                    return self._json({"writable": writable, "author": self._author(), "version": __version__})
                if route == "notifications" and "cfg" in dash.context:
                    return self._guard(self._notifications)
                if route == "update" and "cfg" in dash.context:
                    return self._guard(self._update)
                if route == "rules" and rules_api is not None:
                    if len(parts) == 2:
                        return self._guard(rules_api.catalog)
                    if parts[2:] == ["file"]:
                        return self._guard(rules_api.file, q.get("key", ""))
                if route in ("alerts", "events", "incidents") and len(parts) == 2:
                    return self._guard(getattr(dash, route), q)
                if route in ("alerts", "events", "incidents") and len(parts) == 3                         and parts[2].isdigit():
                    fn = {"alerts": dash.alert_detail, "incidents": dash.incident_detail,
                          "events": lambda i: dash.detail("events", i)}[route]
                    data = fn(int(parts[2]))
                    return self._json(data) if data else self._json({"error": "no existe"}, 404)
                return self._json({"error": "no encontrado"}, 404)
            except sqlite3.Error as exc:
                log.warning("web: %s", exc)
                return self._json({"error": "base de datos ocupada o no disponible"}, 503)

    return Handler


def make_server(db_path, host: str = "127.0.0.1", port: int = 8080,
                password: str | None = None, manager=None, tz=timezone.utc,
                dedup_seconds: float = 600, context: dict | None = None) -> ThreadingHTTPServer:
    local_only = host in LOOPBACK
    # editar requiere contraseña salvo que el panel solo sea accesible desde este equipo
    writable = bool(password) or local_only
    rules_api = None
    if manager is not None:
        from .webrules import RulesAPI
        rules_api = RulesAPI(manager, str(db_path), writable=writable,
                             tz=tz, dedup_seconds=dedup_seconds)
    server = ThreadingHTTPServer((host, port),
                                 make_handler(Dashboard(db_path, context), password, rules_api, local_only,
                                              writable))
    server.daemon_threads = True
    if not local_only and not password:
        log.warning("panel web expuesto en %s sin contraseña (web.password en config.yaml);"
                    " el panel queda en solo lectura", host)
    return server


def start_in_background(db_path, host="127.0.0.1", port=8080, password=None, manager=None,
                        tz=timezone.utc, dedup_seconds: float = 600,
                        context: dict | None = None) -> ThreadingHTTPServer:
    server = make_server(db_path, host, port, password, manager, tz, dedup_seconds, context)
    threading.Thread(target=server.serve_forever, name="web", daemon=True).start()
    log.info("panel web en http://%s:%s", host, port)
    return server
