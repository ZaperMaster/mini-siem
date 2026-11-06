"""Operación: configuración local, copias, ventanas persistentes, emisores permitidos,
notificaciones desde el panel, actualización desde git y arranque real de extremo a extremo."""

import gzip
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from minisiem import maintenance as mt
from minisiem.attack import coverage
from minisiem.behavior import StateStore
from minisiem.config import deep_merge, load_config
from minisiem.engine import Engine
from minisiem.ingest import IngestQueue
from minisiem.outputs import SQLiteStore
from minisiem.rules import RuleSet, build_correlation, build_rule
from minisiem.web import make_server

ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc
T0 = datetime(2026, 1, 1, tzinfo=UTC)


# --- configuración local -------------------------------------------------------------------

def test_deep_merge_keeps_sibling_keys():
    assert deep_merge({"a": {"x": 1, "y": 2}, "b": 1}, {"a": {"y": 3}}) == {"a": {"x": 1, "y": 3}, "b": 1}


def test_local_config_overrides_without_touching_the_shared_one(tmp_path):
    main = tmp_path / "config.yaml"
    main.write_text("web:\n  port: 8080\n  host: 127.0.0.1\n", encoding="utf-8")
    mt.update_local(tmp_path / "config.local.yaml", {"web": {"password": "secreto"}})
    cfg = load_config(main)
    assert cfg["web"] == {"port": 8080, "host": "127.0.0.1", "password": "secreto"}
    assert "secreto" not in main.read_text(encoding="utf-8")


def test_local_config_is_ignored_by_git():
    out = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "config.local.yaml"], capture_output=True)
    assert out.returncode == 0


# --- copias de seguridad -------------------------------------------------------------------

def test_backup_is_a_usable_copy_and_rotates(tmp_path, monkeypatch):
    db = tmp_path / "siem.db"
    con = sqlite3.connect(db)
    con.execute("create table t(x)")
    con.execute("insert into t values (42)")
    con.commit()
    stamps = iter(datetime(2026, 1, 1, 0, 0, s) for s in range(4))

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return next(stamps)
    monkeypatch.setattr(mt, "datetime", Clock)
    for _ in range(4):
        last = mt.backup_db(db, tmp_path / "b", keep=2)
    con.close()
    monkeypatch.undo()
    assert len(mt.list_backups(tmp_path / "b")) == 2
    copy = sqlite3.connect(last)
    assert copy.execute("select x from t").fetchone() == (42,)
    copy.close()


# --- ventanas de correlación ---------------------------------------------------------------

def _ruleset():
    base = build_rule({"title": "fallo", "name": "f", "id": "f", "level": "informational",
                       "detection": {"s": {"event.outcome": "failure"}, "condition": "s"}}, "f.yml")
    corr = build_correlation({"title": "fuerza bruta", "id": "c", "level": "high",
                              "correlation": {"type": "event_count", "rules": ["f"], "group-by": ["source.ip"],
                                              "timespan": "10m", "condition": {"gte": 3}}}, "c.yml")
    return RuleSet([base], [corr])


def test_open_window_survives_a_restart(tmp_path):
    store = SQLiteStore(tmp_path / "s.db")
    event = {"@timestamp": T0, "event.outcome": "failure", "source.ip": "1.2.3.4"}
    first = Engine(_ruleset(), UTC, [], state_store=StateStore(conn=store.db))
    first.process(dict(event))
    first.process({**event, "@timestamp": T0 + timedelta(seconds=10)})
    first.save_windows()

    second = Engine(_ruleset(), UTC, [], state_store=StateStore(conn=store.db))
    assert second.load_windows() == 1
    fired = second.process({**event, "@timestamp": T0 + timedelta(seconds=20)})
    assert [a["rule"]["id"] for a in fired if a["rule"]["id"] == "c"] == ["c"]
    store.close()


# --- emisores de syslog --------------------------------------------------------------------

def test_syslog_allowlist():
    q = IngestQueue(10)
    assert q.permitted("8.8.8.8")          # sin lista, todos
    q.set_allow(["127.0.0.1", "192.168.1.0/24"])
    assert q.permitted("192.168.1.50") and q.permitted("127.0.0.1")
    assert not q.permitted("10.0.0.5")
    assert q.stats["rejected_senders"] == 1
    with pytest.raises(ValueError):
        q.set_allow(["no-es-una-ip"])


# --- notificaciones desde el panel ---------------------------------------------------------

@pytest.fixture
def api(tmp_path):
    cfg = {"notifications": [], "local_config": str(tmp_path / "config.local.yaml"),
           "update": {"branch": "main", "auto": True}, "repo_dir": str(tmp_path)}
    server = make_server(tmp_path / "s.db", "127.0.0.1", 0, context={"cfg": cfg})
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(path, body=None):
        req = urllib.request.Request(base + path, method="POST" if body is not None else "GET",
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "Origin": base})
        with urllib.request.urlopen(req) as r:
            return json.load(r)
    yield call, cfg
    server.shutdown()
    server.server_close()


def test_notification_secrets_are_saved_locally_and_never_returned(api):
    call, cfg = api
    res = call("/api/notifications", {"action": "add", "type": "telegram", "bot_token": "TOKEN-SECRETO",
                                      "chat_id": "123", "min_level": "high"})
    assert "TOKEN-SECRETO" not in json.dumps(res)
    assert "TOKEN-SECRETO" not in json.dumps(call("/api/notifications"))
    saved = yaml.safe_load(Path(cfg["local_config"]).read_text(encoding="utf-8"))
    assert saved["notifications"][0]["bot_token"] == "TOKEN-SECRETO"
    call("/api/notifications", {"action": "remove", "index": 0})
    assert call("/api/notifications")["channels"] == []


# --- actualización -------------------------------------------------------------------------

def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(cwd), *args],
                          check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repos(tmp_path):
    """Un `origin` y dos copias: `app` es la instalada y `dev` publica versiones."""
    origin, app, dev = tmp_path / "origin.git", tmp_path / "app", tmp_path / "dev"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(origin)], check=True, capture_output=True)
    subprocess.run(["git", "clone", str(origin), str(dev)], check=True, capture_output=True)
    git(dev, "symbolic-ref", "HEAD", "refs/heads/main")
    shutil.copytree(ROOT / "minisiem", dev / "minisiem", ignore=shutil.ignore_patterns("__pycache__"))
    (dev / "config.yaml").write_text("rules_dir: rules\n", encoding="utf-8")
    (dev / "rules").mkdir()
    (dev / "v.txt").write_text("1", encoding="utf-8")
    git(dev, "add", ".")
    git(dev, "commit", "-m", "v1")
    git(dev, "push", "origin", "main")
    subprocess.run(["git", "clone", str(origin), str(app)], check=True, capture_output=True)
    return app, dev


def publish(dev, name, content, message):
    target = dev / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    git(dev, "add", ".")
    git(dev, "commit", "-m", message)
    git(dev, "push", "origin", "main")


def test_update_detects_and_applies_a_new_version(repos):
    app, dev = repos
    assert mt.update_status(app)["available"] is False
    publish(dev, "v.txt", "2", "versión 2")
    st = mt.update_status(app)
    assert st["available"] and st["behind"] == 1 and st["changes"] == ["versión 2"]
    assert (app / "v.txt").read_text(encoding="utf-8") == "1"      # comprobar no cambia nada
    assert mt.apply_update(app)["updated"] is True
    assert (app / "v.txt").read_text(encoding="utf-8") == "2"
    assert mt.apply_update(app)["updated"] is False


def test_broken_version_is_rolled_back(repos):
    app, dev = repos
    before = git(app, "rev-parse", "HEAD")
    publish(dev, "minisiem/__main__.py", "raise SystemExit(1)\n", "rompe el arranque")
    with pytest.raises(RuntimeError, match="anterior"):
        mt.apply_update(app)
    assert git(app, "rev-parse", "HEAD") == before


def test_update_refuses_to_overwrite_local_edits(repos):
    app, dev = repos
    (app / "v.txt").write_text("mi cambio", encoding="utf-8")
    publish(dev, "v.txt", "2", "choca")
    with pytest.raises(RuntimeError):
        mt.apply_update(app)
    assert (app / "v.txt").read_text(encoding="utf-8") == "mi cambio"


def test_update_status_reports_network_failure_without_raising(tmp_path):
    st = mt.update_status(tmp_path)
    assert st["ok"] is False and st["available"] is False


# --- ATT&CK y GeoIP ------------------------------------------------------------------------

STIX = {"objects": [
    {"type": "attack-pattern", "name": "PowerShell",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
    {"type": "attack-pattern", "name": "Retirada", "revoked": True,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
    {"type": "malware", "name": "x"}]}


def test_parse_attack_skips_revoked():
    assert mt.parse_attack(STIX) == {"T1059.001": {"name": "PowerShell", "tactics": ["execution"]}}


def test_attack_update_rejects_a_truncated_download(tmp_path):
    def fake(url, target):
        Path(target).write_text(json.dumps(STIX), encoding="utf-8")
    with pytest.raises(RuntimeError):
        mt.attack_update(tmp_path / "attack.json", download=fake)
    assert not (tmp_path / "attack.json").exists()


def test_coverage_lists_uncovered_techniques():
    class R:
        id, title, level, tags, enabled = "r", "r", "high", ["attack.execution", "attack.t1059.001"], True
    catalog = {"T1059.001": {"name": "PowerShell", "tactics": ["execution"]},
               "T1003": {"name": "OS Credential Dumping", "tactics": ["credential_access"]}}
    res = coverage([R()], {}, catalog)
    assert res["catalog"] and res["missing"] == 1
    gaps = [t["id"] for c in res["columns"] for t in c["techniques"] if not t["rules"]]
    assert gaps == ["T1003"]


def test_geoip_falls_back_to_last_month_and_keeps_the_old_db_when_invalid(tmp_path):
    asked = []

    def not_published(url, target):
        asked.append(url)
        raise OSError("404")
    (tmp_path / "dbip-country-lite.mmdb").write_bytes(b"vieja")
    with pytest.raises(RuntimeError):
        mt.geoip_update(tmp_path, today=date(2026, 3, 1), download=not_published)
    assert "2026-03" in asked[0] and "2026-02" in asked[1]

    def garbage(url, target):
        with gzip.open(target, "wb") as fh:
            fh.write(b"no soy una base")
    with pytest.raises(Exception):
        mt.geoip_update(tmp_path, today=date(2026, 3, 1), download=garbage)
    assert (tmp_path / "dbip-country-lite.mmdb").read_bytes() == b"vieja"


# --- extremo a extremo ---------------------------------------------------------------------

def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_run_end_to_end_from_udp_to_alert_in_the_api(tmp_path):
    """El programa real: arranca `run`, recibe syslog por UDP y la alerta aparece en el panel."""
    port, web = free_port(socket.SOCK_DGRAM), free_port()
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "prueba.yml").write_text(yaml.safe_dump({
        "title": "Prueba extremo a extremo", "id": "e2e", "level": "high",
        "detection": {"s": {"message|contains": "CANARIO-E2E"}, "condition": "s"}}), encoding="utf-8")
    (tmp_path / "config.yaml").write_text(yaml.safe_dump({
        "web": {"enabled": True, "host": "127.0.0.1", "port": web},
        "update": {"auto": False}, "backup": {"every": "24h"},
        "enrichment": {"geoip": [], "threat_feeds": [], "geoip_auto_update": False},
        "inputs": {"syslog": {"host": "127.0.0.1", "udp_port": port, "tcp_port": None,
                              "allow": ["127.0.0.1"]}, "files": [], "windows": []}}), encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"}
    proc = subprocess.Popen([sys.executable, "-m", "minisiem", "-c", str(tmp_path / "config.yaml"), "run"],
                            cwd=tmp_path, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace")
    try:
        url = f"http://127.0.0.1:{web}/api/alerts"
        deadline = time.time() + 30
        found = False
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            while time.time() < deadline and not found and proc.poll() is None:
                s.sendto(b"<13>Jan  1 10:00:00 host1 app: CANARIO-E2E", ("127.0.0.1", port))
                time.sleep(0.5)
                try:
                    with urllib.request.urlopen(url, timeout=2) as r:
                        found = "Prueba extremo a extremo" in r.read().decode("utf-8")
                except OSError:
                    pass
    finally:
        proc.terminate()
        try:
            out = proc.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            proc.kill()
            out = proc.communicate()[0]
    assert found, out[-1500:]
