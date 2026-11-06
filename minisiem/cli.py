"""Línea de comandos:

    python -m minisiem run     -c config.yaml           # SIEM en tiempo real
    python -m minisiem replay  samples/auth.log -t syslog
    python -m minisiem alerts  -n 20 --level high
    python -m minisiem web                                # solo el panel web
    python -m minisiem rules                              # valida, lista y pasa los tests
    python -m minisiem test-rule mi_regla.yml --days 7    # tests + backtesting
    python -m minisiem notify-test                        # prueba los canales de aviso
    python -m minisiem intel-update                       # descarga las listas de amenazas
    python -m minisiem purge --dry-run                    # qué borraría la retención
    python -m minisiem sigma-import latest                # importa reglas de SigmaHQ
    python -m minisiem update                             # actualiza la app desde GitHub
    python -m minisiem backup                             # copia de seguridad de los datos
    python -m minisiem geoip-update / attack-update       # bases GeoIP y catálogo ATT&CK
    python -m minisiem set-password / tls-cert --ip IP    # seguridad del panel y de syslog
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import sys
import urllib.request
from pathlib import Path

from .config import load_config
from .engine import Engine
from .event import parse_ts
from .ingest import IngestQueue, Pipeline, is_windows, periodic_flush, poll_windows, serve_syslog, tail_file
from .cases import IncidentPolicy
from .outputs import ConsoleSink, JsonlSink, SQLiteStore
from .parsers import KINDS
from .ruleops import RuleManager, backtest, ids_in, run_rule_tests, with_enabled
from .rules import RuleError, parse_timespan

log = logging.getLogger("minisiem")


def _ruleset(cfg):
    try:
        return RuleManager.from_config(cfg).load()
    except RuleError as exc:
        sys.exit(f"error en reglas:\n{exc}")


def _policy(cfg):
    try:
        return IncidentPolicy.from_config(cfg.get("incidents"))
    except (ValueError, RuleError) as exc:
        sys.exit(f"error en incidents: {exc}")


def _notifier(cfg):
    from .notify import Notifier
    try:
        return Notifier.from_config(cfg)
    except ValueError as exc:
        sys.exit(f"error en notifications: {exc}")


def cmd_notify_test(args, cfg):
    notifier = _notifier(cfg)
    if not notifier.channels:
        sys.exit("no hay canales en notifications (mira config.yaml)")
    failed = 0
    for name, ok, err in notifier.test():
        print(f"  {'OK   ' if ok else 'FALLA'} {name}" + (f": {err}" if err else ""))
        failed += not ok
    if failed:
        sys.exit(1)


def _enrichment(cfg):
    from .enrich import EnrichmentManager
    try:
        mgr = EnrichmentManager(cfg)
    except (ValueError, OSError) as exc:
        sys.exit(f"error en enriquecimiento: {exc}")
    d = mgr.enricher.describe()
    log.info("enriquecimiento: GeoIP %s, %d listas de amenazas, %d equipos en inventario",
             ", ".join(d["geoip"]) or "no", len(d["threat_feeds"]), d["assets"])
    return mgr


def _retention(cfg):
    from .retention import RetentionPolicy
    try:
        return RetentionPolicy.from_config(cfg.get("retention"))
    except RuleError as exc:
        sys.exit(f"error en retention: {exc}")


def _wire_enrichment(engine, mgr):
    """El pipeline y el motor usan siempre el enriquecedor vigente (se recarga en caliente)."""
    engine.alert_hooks.append(lambda alert: mgr.enricher.adjust_alert(alert))
    return lambda ev: mgr.enricher.apply(ev)


async def _enrichment_tasks(cfg, mgr, interval=5.0):
    from .enrich import feeds_from_config, update_feeds
    from .maintenance import geoip_outdated, geoip_update
    geoip_files = (cfg.get("enrichment") or {}).get("geoip") or []
    geoip_dir = Path(geoip_files[0]).parent if geoip_files else None
    next_geoip = 3600.0
    every = (cfg.get("enrichment") or {}).get("update_every")
    period = parse_timespan(every) if every else None
    feeds = [f for f in feeds_from_config(cfg) if f.url]
    next_update = 0 if any(not f.path.exists() for f in feeds) else period
    elapsed = 0.0
    while True:
        if feeds and period is not None and next_update is not None and elapsed >= next_update:
            for name, ok, msg in await asyncio.to_thread(update_feeds, feeds):
                (log.info if ok else log.warning)("lista %s: %s", name, msg)
            elapsed, next_update = 0.0, period
        mgr.reload_if_changed()
        await asyncio.sleep(interval)
        elapsed += interval
        next_geoip -= interval
        if next_geoip <= 0:     # DB-IP publica una base cada mes
            next_geoip = 86400.0
            if geoip_dir and (cfg.get("enrichment") or {}).get("geoip_auto_update", True) \
                    and geoip_outdated(geoip_dir):
                try:
                    log.info("GeoIP actualizada: %s", await asyncio.to_thread(geoip_update, geoip_dir))
                except Exception as exc:
                    log.warning("no se pudo actualizar GeoIP: %s", exc)


async def _backup_task(cfg):
    from .maintenance import backup_db, list_backups
    b = cfg["backup"]
    every = parse_timespan(b["every"])
    newest = list_backups(b["dir"])
    wait = 300 if not newest else every   # primera copia poco después de arrancar
    while True:
        await asyncio.sleep(wait)
        wait = every
        try:
            path = await asyncio.to_thread(backup_db, cfg["database"], b["dir"], int(b["keep"]))
            log.info("copia de seguridad: %s", path.name)
        except Exception:
            log.exception("error haciendo la copia de seguridad")


async def _watchdog_task(url: str, every: float):
    """Aviso de vida: un servicio externo (healthchecks.io...) avisa si dejan de llegar."""
    def ping():
        urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "mini-siem"}), timeout=15).close()
    while True:
        try:
            await asyncio.to_thread(ping)
        except OSError as exc:
            log.warning("no se pudo enviar el aviso de vida: %s", exc)
        await asyncio.sleep(every)


async def _windows_state_task(engine, every: float = 60):
    while True:
        await asyncio.sleep(every)
        try:
            engine.save_windows()
        except Exception:
            log.exception("error guardando las ventanas de correlación")


async def _update_task(cfg, restart, first_wait: float = 120):
    from .maintenance import apply_update, update_status
    up = cfg["update"]
    every = parse_timespan(up["every"])
    await asyncio.sleep(first_wait)
    while True:
        st = await asyncio.to_thread(update_status, cfg["repo_dir"], up["branch"])
        if st.get("available"):
            log.info("hay una versión nueva en GitHub (%s commits)", st["behind"])
            if up.get("auto") and os.environ.get("MINISIEM_SUPERVISED"):
                try:
                    res = await asyncio.to_thread(apply_update, cfg["repo_dir"], up["branch"])
                    if res.get("updated"):
                        log.info("actualizado a %s, reiniciando", res["to"])
                        restart()
                except Exception as exc:
                    log.error("no se pudo actualizar: %s", exc)
        await asyncio.sleep(every)


async def _retention_task(db_path, policy):
    import sqlite3
    from .retention import purge

    def run_once():  # la conexión se crea y se usa en el mismo hilo (SQLite lo exige)
        db = sqlite3.connect(db_path, timeout=30)
        try:
            return purge(db, policy)
        finally:
            db.close()

    while True:
        try:
            out = await asyncio.to_thread(run_once)
            if any(out.values()):
                log.info("retención: borrados %d eventos, %d alertas, %d incidentes",
                         out["events"], out["alerts"], out["incidents"])
        except Exception:
            log.exception("error aplicando la retención")
        await asyncio.sleep(policy.every)


def _heartbeat(cfg):
    from .heartbeat import Heartbeat
    try:
        return Heartbeat.from_config(cfg.get("heartbeat"))
    except (ValueError, RuleError) as exc:
        sys.exit(f"error en heartbeat: {exc}")


async def _heartbeat_task(hb, engine, enrichment, every: float = 30):
    while True:
        await asyncio.sleep(every)
        try:
            engine.emit(hb.check(enrichment.enricher))
        except Exception:
            log.exception("error comprobando equipos silenciosos")


async def _ingest_report(queue, every: float = 300):
    """Avisa en el log si se han perdido mensajes UDP por tener la cola llena."""
    last = 0
    while True:
        await asyncio.sleep(every)
        dropped = queue.stats["dropped"]
        if dropped > last:
            log.warning("ingesta: %d mensajes UDP descartados en los últimos %d s (cola llena,"
                        " máx. %d); usa TCP o sube inputs.syslog.queue_size", dropped - last,
                        every, queue.maxsize)
            last = dropped


def cmd_sigma_import(args, cfg):
    from .sigma_import import DEFAULT_URL, Options, run_import
    from .rules import LEVELS
    if args.min_level not in LEVELS:
        sys.exit(f"--min-level debe ser uno de {', '.join(LEVELS)}")
    opts = Options(statuses={s.strip() for s in args.status.split(",") if s.strip()},
                   min_level=args.min_level,
                   products={p.strip() for p in args.product.split(",")} if args.product else None)
    source = DEFAULT_URL if args.source == "latest" else args.source
    try:
        rep = run_import(source, Path(cfg["rules_dir"]), opts, dry_run=args.dry_run)
    except FileNotFoundError as exc:
        sys.exit(str(exc))
    except OSError as exc:
        sys.exit(f"no se pudo leer {source}: {exc}")
    for line in rep.lines():
        print(line)
    if args.dry_run:
        print("\n(simulación: no se ha escrito nada)")
        return
    print(f"\nescritas en {rep.dest}")
    manager = RuleManager.from_config(cfg)
    try:
        rs = manager.load()
    except RuleError as exc:
        sys.exit(f"el conjunto de reglas tiene errores tras importar:\n{exc}")
    print(f"activas: {len(rs.rules)} reglas y {len(rs.correlations)} correlaciones"
          " (si `run` está en marcha, las carga solo)")
    if args.no_backtest:
        return
    ids = {x.id for x in (*rs.rules, *rs.correlations) if x.path.startswith("rules/sigmahq/")}
    res = backtest(rs, cfg["database"], ids, args.days, tz=cfg["tz"], dedup_seconds=cfg["dedup_seconds"])
    if not res.events:
        print("\nbacktesting: no hay eventos guardados todavía")
        return
    noisy = sorted((r for r in res.rules.values() if r["alerts"]), key=lambda r: -r["alerts"])
    print(f"\nbacktesting con {res.events} eventos de los últimos {args.days:g} días:"
          f" {len(noisy)} reglas importadas habrían alertado")
    for r in noisy[:10]:
        print(f"  {r['alerts']:>5} alertas  [{r['level']}] {r['title']}")
    if noisy:
        print("  -> si alguna es ruido, desactívala en el panel o crea una excepción")


def _responder(cfg, enrichment):
    from .response import Responder
    try:
        r = Responder(cfg, cfg["database"], lambda: enrichment.enricher)
    except (ValueError, RuleError) as exc:
        sys.exit(f"error en response: {exc}")
    if r.enabled:
        r.write_list()
        log.info("respuesta: bloqueo de IPs en modo %s (lista en %s)", r.mode, r.list_file)
    return r


async def _expire_blocks(responder, every: float = 60):
    while True:
        await asyncio.sleep(every)
        try:
            n = await asyncio.to_thread(responder.expire)
            if n:
                log.info("respuesta: %d bloqueo(s) caducados", n)
        except Exception:
            log.exception("error quitando bloqueos caducados")


def cmd_backup(args, cfg):
    from .maintenance import backup_db
    print(backup_db(cfg["database"], cfg["backup"]["dir"], int(cfg["backup"]["keep"])))


def cmd_update(args, cfg):
    from .maintenance import apply_update, update_status, version_string
    print("versión:", version_string(cfg["repo_dir"]))
    if args.check:
        st = update_status(cfg["repo_dir"], cfg["update"]["branch"])
        print(st.get("error") or f"{st['behind']} commit(s) nuevos en GitHub")
        return
    try:
        res = apply_update(cfg["repo_dir"], cfg["update"]["branch"])
    except RuntimeError as exc:
        sys.exit(f"no se actualizó: {exc}")
    print(f"actualizado a {res['to']}: reinicia el SIEM" if res.get("updated") else "ya está al día")


def cmd_geoip_update(args, cfg):
    from .maintenance import geoip_update
    files = (cfg.get("enrichment") or {}).get("geoip") or []
    dest = Path(files[0]).parent if files else Path(cfg["repo_dir"]) / "geoip"
    print("actualizadas:", ", ".join(geoip_update(dest)))


def cmd_attack_update(args, cfg):
    from .maintenance import attack_update
    print(attack_update(Path(cfg["intel_dir"]) / "attack.json"), "técnicas de ATT&CK guardadas")


def cmd_set_password(args, cfg):
    from .maintenance import update_local
    pw = getpass.getpass("Contraseña nueva del panel: ")
    if len(pw) < 8:
        sys.exit("usa al menos 8 caracteres")
    if pw != getpass.getpass("Repítela: "):
        sys.exit("no coinciden")
    update_local(cfg["local_config"], {"web": {"password": pw}})
    print("guardada en config.local.yaml (no va a git). Reinicia el SIEM para aplicarla.")


def cmd_tls_cert(args, cfg):
    from .maintenance import make_certificate, update_local
    try:
        res = make_certificate(Path(cfg["repo_dir"]) / "tls", args.ip or [])
    except (RuntimeError, OSError) as exc:
        sys.exit(str(exc))
    update_local(cfg["local_config"], {"inputs": {"syslog": {"tls": {
        "port": args.port, "cert": "tls/siem.crt", "key": "tls/siem.key"}}}})
    print(f"certificado creado; syslog TLS en el puerto {args.port} tras reiniciar el SIEM")
    print("huella para el agente (-CertThumbprint):", res["thumbprint"])


def cmd_reset_data(args, cfg):
    from .dataops import reset_data
    if not args.yes:
        sys.exit("borra eventos, alertas, incidentes, comentarios y bloqueos (no las reglas ni la"
                 " configuración). Para confirmar: python -m minisiem reset-data --yes")
    counts = reset_data(cfg["database"])
    print("borrado: " + ", ".join(f"{n} {t}" for t, n in counts.items()))


def cmd_intel_update(args, cfg):
    from .enrich import feeds_from_config, update_feeds
    feeds = [f for f in feeds_from_config(cfg) if f.url]
    if not feeds:
        sys.exit("no hay listas con url en enrichment.threat_feeds (mira config.yaml)")
    failed = 0
    for name, ok, msg in update_feeds(feeds):
        print(f"  {'OK   ' if ok else 'FALLA'} {name}: {msg}")
        failed += not ok
    if failed:
        sys.exit(1)


def cmd_purge(args, cfg):
    import sqlite3
    from .outputs import init_db
    from .retention import plan, purge, vacuum
    policy = _retention(cfg)
    db = sqlite3.connect(cfg["database"], timeout=30)
    init_db(db)
    d = policy.describe()
    print(f"política: eventos {d['events']}, alertas cerradas {d['alerts']},"
          f" incidentes cerrados {d['incidents']}")
    if args.dry_run:
        p = plan(db, policy)
        print(f"se borrarían {p['events']} eventos, {p['alerts']} alertas y {p['incidents']} incidentes")
    else:
        out = purge(db, policy)
        print(f"borrados {out['events']} eventos, {out['alerts']} alertas,"
              f" {out['incidents']} incidentes y {out['notes']} notas")
        if args.vacuum:
            before = Path(cfg["database"]).stat().st_size
            vacuum(db)
            after = Path(cfg["database"]).stat().st_size
            print(f"VACUUM: {before / 1e6:.1f} MB -> {after / 1e6:.1f} MB")
    db.close()


def cmd_run(args, cfg):
    manager = RuleManager.from_config(cfg)
    ruleset = _ruleset(cfg)
    notifier = _notifier(cfg)
    store = SQLiteStore(cfg["database"], cfg["store_events"], _policy(cfg), [notifier])
    sinks = [ConsoleSink(), JsonlSink(cfg["alerts_file"]), store]
    if notifier.channels:
        log.info("notificaciones: %s", ", ".join(f"{c.name} (desde {c.min_level}, por {c.on})"
                                                for c in notifier.channels))
    from .behavior import StateStore
    engine = Engine(ruleset, cfg["tz"], sinks, cfg["dedup_seconds"],
                    state_store=StateStore(conn=store.db))  # misma conexión: sin bloqueos
    restored = engine.load_windows()
    if restored:
        log.info("recuperadas %d ventanas de correlación abiertas", restored)
    enrichment = _enrichment(cfg)
    retention = _retention(cfg)
    pipeline = Pipeline(engine, store, enrich=_wire_enrichment(engine, enrichment))
    syslog_cfg = cfg["inputs"].get("syslog") or {}
    queue = IngestQueue(pipeline, int(syslog_cfg.get("queue_size", 20000)))
    try:
        queue.set_allow(syslog_cfg.get("allow"))
    except ValueError as exc:
        sys.exit(str(exc))
    responder = _responder(cfg, enrichment)
    from .dataops import Importer
    importer = Importer(cfg, manager, enrichment, queue)
    heartbeat = _heartbeat(cfg)
    if heartbeat:
        def on_event(ev):
            back = heartbeat.seen(ev, enrichment.enricher)
            if back:
                engine.emit([back])
        pipeline.on_event.append(on_event)
    log.info("%d reglas, %d correlaciones cargadas", len(ruleset.rules), len(ruleset.correlations))
    loop_box = {}

    def stop_for_restart():
        """Guarda lo pendiente y sale con el código que hace reiniciar al supervisor."""
        from .maintenance import RESTART_CODE
        engine.save_windows()
        store.flush()
        os._exit(RESTART_CODE)

    def request_restart() -> bool:
        if not os.environ.get("MINISIEM_SUPERVISED") or "loop" not in loop_box:
            return False
        loop_box["loop"].call_soon_threadsafe(stop_for_restart)
        return True

    web = cfg.get("web") or {}
    if web.get("enabled"):
        from .web import start_in_background
        start_in_background(cfg["database"], web.get("host", "127.0.0.1"), web.get("port", 8080),
                            web.get("password"), manager, cfg["tz"], cfg["dedup_seconds"],
                            {"enrichment": enrichment, "retention": retention, "heartbeat": heartbeat,
                             "ingest": queue, "responder": responder, "importer": importer,
                             "assets_file": cfg["assets_file"], "cfg": cfg, "notifier": notifier,
                             "restart": request_restart})

    async def main():
        queue.q = asyncio.Queue(queue.maxsize)  # la cola debe crearse dentro del bucle
        importer.loop = loop_box["loop"] = asyncio.get_running_loop()  # las subidas entran por la cola
        if not cfg["inputs"].get("syslog"):
            asyncio.ensure_future(queue.consume())
        tasks = [periodic_flush(store), manager.watch(engine), _enrichment_tasks(cfg, enrichment),
                 _retention_task(cfg["database"], retention)]
        tasks += [_windows_state_task(engine), _backup_task(cfg), _update_task(cfg, stop_for_restart)]
        wd = cfg.get("watchdog") or {}
        if wd.get("ping_url"):
            tasks.append(_watchdog_task(wd["ping_url"], parse_timespan(wd.get("every", "5m"))))
        if responder:
            tasks.append(_expire_blocks(responder))
        if heartbeat:
            every = parse_timespan((cfg.get("heartbeat") or {}).get("check_every", "30s"))
            tasks.append(_heartbeat_task(heartbeat, engine, enrichment, every))
        sl = cfg["inputs"].get("syslog")
        if sl:
            tasks += [queue.consume(), _ingest_report(queue),
                      serve_syslog(queue, sl.get("host", "0.0.0.0"), sl.get("udp_port"),
                                   sl.get("tcp_port"), sl.get("tls"))]
        for f in cfg["inputs"].get("files") or []:
            tasks.append(tail_file(f["path"], f.get("type", "syslog"), pipeline.handle_line,
                                   f.get("host"), f.get("from_start", False)))
        for w in cfg["inputs"].get("windows") or []:
            if not is_windows():
                log.warning("entrada windows ignorada: no estamos en Windows")
                continue
            tasks.append(poll_windows(pipeline, w.get("channel", "Security"), w.get("remote"),
                                      w.get("interval", 5), cfg["state_file"]))
        await asyncio.gather(*tasks)

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    finally:
        engine.save_windows()
        store.close()
        log.info("parado; %d eventos procesados", pipeline.count)


def cmd_replay(args, cfg):
    ruleset = _ruleset(cfg)
    sinks = [ConsoleSink()]
    store = None
    if args.store:
        store = SQLiteStore(cfg["database"], cfg["store_events"], _policy(cfg))
        sinks.append(store)
    engine = Engine(ruleset, cfg["tz"], sinks, cfg["dedup_seconds"])
    pipeline = Pipeline(engine, store, enrich=_wire_enrichment(engine, _enrichment(cfg)))
    total = 0
    for path in args.files:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        kind = args.type or _guess_kind(path, text)
        chunks = [text] if kind == "winxml" else text.splitlines()
        for chunk in chunks:
            total += len(pipeline.handle_line(chunk, kind, args.host))
    if store:
        store.close()
    print(f"\n{pipeline.count} eventos, {total} alertas"
          f" ({engine.deduplicated} repetidas omitidas)", file=sys.stderr)


def _guess_kind(path: str, text: str) -> str:
    from .dataops import guess_kind
    return guess_kind(path, text)


def cmd_alerts(args, cfg):
    store = SQLiteStore(cfg["database"], store_events=False)
    for ts, level, summary in reversed(store.recent_alerts(args.n, args.level)):
        local = parse_ts(ts).astimezone(cfg["tz"])
        print(f"{local:%Y-%m-%d %H:%M:%S} [{level.upper():>8}] {summary}")


def cmd_web(args, cfg):
    from .web import make_server
    web = cfg.get("web") or {}
    host, port = args.host or web.get("host", "127.0.0.1"), args.port or web.get("port", 8080)
    server = make_server(cfg["database"], host, port, web.get("password"),
                         RuleManager.from_config(cfg), cfg["tz"], cfg["dedup_seconds"],
                         {"enrichment": (enr := _enrichment(cfg)), "retention": _retention(cfg),
                          "responder": _responder(cfg, enr), "assets_file": cfg["assets_file"], "cfg": cfg,
                          "importer": __import__("minisiem.dataops", fromlist=["Importer"]).Importer(
                              cfg, RuleManager.from_config(cfg), enr)})
    print(f"Panel en http://{host}:{port}  (Ctrl+C para salir)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _print_tests(results) -> int:
    failed = [r for r in results if not r.ok]
    for r in failed:
        print(f"  FALLA  {r.title} [{r.case}]: {r.detail}")
    print(f"tests: {len(results) - len(failed)}/{len(results)} correctos")
    return len(failed)


def cmd_rules(args, cfg):
    rs = RuleManager.from_config(cfg).load(strict=False)
    engine = Engine(rs, cfg["tz"])
    for e in rs.catalog:
        if e["kind"] == "exception":
            continue
        flags = []
        if e.get("disabled"):
            flags.append("DESACTIVADA")
        elif not e["enabled"] and not e["error"]:
            flags.append("inactiva: depende de una regla desactivada o con errores")
        if e["name"] in engine.suppressed:
            flags.append("solo para correlación")
        if e["error"]:
            flags.append("ERROR")
        extra = f"  ({', '.join(flags)})" if flags else ""
        print(f"[{e['level'] or '?':>13}] {e['title']}{extra}")
    n_exc = sum(1 for e in rs.catalog if e["kind"] == "exception" and not e["error"])
    print(f"\n{len(rs.rules)} reglas y {len(rs.correlations)} correlaciones activas,"
          f" {n_exc} excepciones, {len(rs.lists)} listas")
    for err in rs.errors:
        print(f"  ERROR  {err}")
    failed = _print_tests(run_rule_tests(rs))
    if rs.errors or failed:
        sys.exit(1)


def cmd_test_rule(args, cfg):
    """Valida un fichero de reglas (nuevo o modificado), pasa sus tests y lo prueba
    contra los eventos guardados sin tocar las reglas en uso."""
    manager = RuleManager.from_config(cfg)
    path = Path(args.file).resolve()
    rules_dir = Path(cfg["rules_dir"]).resolve()
    rel = path.relative_to(rules_dir).as_posix() if path.is_relative_to(rules_dir) else f"_prueba/{path.name}"
    key = f"rules/{rel}"
    try:
        rs = manager.load({key: path.read_text(encoding="utf-8")})
    except RuleError as exc:
        sys.exit(f"error en reglas:\n{exc}")
    ids = ids_in(rs, key)
    if not ids:
        sys.exit("el fichero no define ninguna regla")
    print(f"== {args.file}: {len(ids)} regla(s) válidas")
    failed = _print_tests(run_rule_tests(rs, ids))

    res = backtest(with_enabled(rs, ids), cfg["database"], ids, args.days, args.max_events,
                   cfg["tz"], cfg["dedup_seconds"])
    if not res.events:
        print("\nbacktesting: no hay eventos guardados (usa `run` o `replay --store`)")
    else:
        print(f"\nbacktesting: {res.events} eventos de {res.start[:16]} a {res.end[:16]}"
              + (" (TRUNCADO, sube --max-events)" if res.truncated else ""))
        for r in res.rules.values():
            note = " (solo alimenta correlaciones)" if r["only_for_correlation"] else ""
            print(f"  {r['title']}: {r['matches']} coincidencias, {r['alerts']} alertas,"
                  f" {r['excepted']} descartadas por excepciones{note}")
            for host, n in r["hosts"]:
                print(f"      {host}: {n}")
        for a in res.samples[: args.samples]:
            print(f"  {a['ts'][:19].replace('T', ' ')} [{a['level'].upper():>8}] {a['summary']}")
    if failed:
        sys.exit(1)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="minisiem", description="Mini-SIEM casero")
    ap.add_argument("-c", "--config", default=None, help="config.yaml (por defecto ./config.yaml si existe)")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("run", help="arranca la ingesta en tiempo real")
    rp = sub.add_parser("replay", help="procesa ficheros de log y muestra las alertas")
    rp.add_argument("files", nargs="+")
    rp.add_argument("-t", "--type", choices=KINDS, help="tipo de log (se intenta adivinar)")
    rp.add_argument("--host", help="host por defecto si el log no lo incluye (nginx)")
    rp.add_argument("--store", action="store_true", help="guardar también en la base de datos")
    al = sub.add_parser("alerts", help="últimas alertas guardadas")
    al.add_argument("-n", type=int, default=20)
    al.add_argument("--level", choices=["low", "medium", "high", "critical"])
    sub.add_parser("rules", help="valida y lista las reglas y pasa sus tests")
    sub.add_parser("notify-test", help="envía un mensaje de prueba a cada canal de notificación")
    sub.add_parser("intel-update", help="descarga las listas de amenazas configuradas")
    sub.add_parser("backup", help="copia de seguridad de la base de datos")
    up = sub.add_parser("update", help="actualiza la app desde GitHub")
    up.add_argument("--check", action="store_true", help="solo comprueba si hay versión nueva")
    sub.add_parser("geoip-update", help="descarga las bases DB-IP del mes")
    sub.add_parser("attack-update", help="descarga el catálogo de técnicas de MITRE ATT&CK")
    sub.add_parser("set-password", help="pone contraseña al panel web")
    tc = sub.add_parser("tls-cert", help="crea un certificado para syslog TLS")
    tc.add_argument("--ip", action="append", help="IP del SIEM (repetible)")
    tc.add_argument("--port", type=int, default=6514)
    rd = sub.add_parser("reset-data", help="borra todos los eventos, alertas e incidentes (empezar de cero)")
    rd.add_argument("--yes", action="store_true", help="confirmar")
    si = sub.add_parser("sigma-import", help="importa reglas de SigmaHQ (carpeta, zip, URL o 'latest')")
    si.add_argument("source", help="carpeta del repo, sigma_core.zip, una URL o 'latest'")
    si.add_argument("--status", default="stable,test", help="estados a importar (por defecto stable,test)")
    si.add_argument("--min-level", default="high", help="nivel mínimo (por defecto high)")
    si.add_argument("--product", help="limitar a productos: windows,linux,otros")
    si.add_argument("--dry-run", action="store_true", help="solo cuenta qué se importaría")
    si.add_argument("--days", type=float, default=7, help="días de histórico para el backtesting")
    si.add_argument("--no-backtest", action="store_true")
    pp = sub.add_parser("purge", help="aplica la retención (borra datos antiguos)")
    pp.add_argument("--dry-run", action="store_true", help="solo dice cuánto borraría")
    pp.add_argument("--vacuum", action="store_true", help="después, compacta el fichero")
    tr = sub.add_parser("test-rule", help="tests + backtesting de un fichero de reglas")
    tr.add_argument("file")
    tr.add_argument("--days", type=float, default=7, help="días de histórico (por defecto 7)")
    tr.add_argument("--max-events", type=int, default=200_000)
    tr.add_argument("--samples", type=int, default=15, help="alertas de ejemplo a mostrar")
    wp = sub.add_parser("web", help="arranca solo el panel web")
    wp.add_argument("--host")
    wp.add_argument("--port", type=int)

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = args.config or ("config.yaml" if Path("config.yaml").exists() else None)
    cfg = load_config(config)
    {"run": cmd_run, "replay": cmd_replay, "alerts": cmd_alerts, "rules": cmd_rules,
     "test-rule": cmd_test_rule, "web": cmd_web, "notify-test": cmd_notify_test,
     "intel-update": cmd_intel_update, "purge": cmd_purge, "sigma-import": cmd_sigma_import,
     "reset-data": cmd_reset_data, "backup": cmd_backup, "update": cmd_update,
     "geoip-update": cmd_geoip_update, "attack-update": cmd_attack_update,
     "set-password": cmd_set_password, "tls-cert": cmd_tls_cert}[args.cmd](args, cfg)
