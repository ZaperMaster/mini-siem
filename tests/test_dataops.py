"""Gestión de datos desde el panel: importar logs, inventario y empezar de cero."""

import base64
import json
import sqlite3
import threading
import urllib.error
import urllib.request
from datetime import timezone
from pathlib import Path

import pytest
import yaml

from minisiem.dataops import Importer, guess_kind, inventory_read, inventory_save, reset_data
from minisiem.enrich import load_assets
from minisiem.outputs import SQLiteStore
from minisiem.ruleops import RuleManager
from minisiem.rules import Sources
from minisiem.web import make_server

ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc


@pytest.fixture
def env(tmp_path):
    cfg = {"database": str(tmp_path / "siem.db"), "tz": UTC, "dedup_seconds": 600, "store_events": True,
           "assets_file": str(tmp_path / "assets.yml")}
    (tmp_path / "assets.yml").write_text("# cabecera que se conserva\n\n- name: viejo\n", encoding="utf-8")
    mgr = RuleManager(Sources(ROOT / "rules", ROOT / "lists", ROOT / "exceptions"))
    SQLiteStore(cfg["database"]).close()
    return cfg, mgr, tmp_path


def test_guess_kind():
    assert guess_kind("x.xml", "<?xml?><Events><Event>") == "winxml"
    assert guess_kind("x.json", '{"EventID": 1}') == "winjson"
    assert guess_kind("access.log", '1.2.3.4 - - [..] "GET /"') == "nginx"
    assert guess_kind("auth.log", "Oct 23 10:00:00 h sshd[1]: x") == "syslog"


def test_import_standalone(env):
    cfg, mgr, _ = env
    imp = Importer(cfg, mgr)
    r = imp.run("auth.log", (ROOT / "samples" / "auth.log").read_text(encoding="utf-8"))
    assert r["kind"] == "syslog" and r["events"] == 19 and r["alerts"] >= 5 and not r["live"]
    xml = (ROOT / "samples" / "windows_security.xml").read_text(encoding="utf-8")
    assert imp.run("export.xml", xml)["events"] == 12
    db = sqlite3.connect(cfg["database"])
    assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 31
    assert db.execute("SELECT count(*) FROM incidents").fetchone()[0] >= 2
    with pytest.raises(ValueError, match="vacío"):
        imp.run("x.log", "\n\n")


def test_import_host_for_nginx(env):
    cfg, mgr, _ = env
    line = '1.2.3.4 - - [23/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n'
    Importer(cfg, mgr).run("pegado.log", line, "nginx", "mi-web")
    assert sqlite3.connect(cfg["database"]).execute("SELECT host FROM events").fetchone() == ("mi-web",)


def test_inventory_roundtrip_and_validation(env):
    _, _, tmp = env
    path = tmp / "assets.yml"
    n = inventory_save(path, [
        {"name": "nas", "ips": "192.168.1.10, 192.168.1.11", "criticality": "critical", "tags": "a,b",
         "silence_after": "30m", "hosts": "nas"},
        {"name": "  ", "role": "", "ips": ""},          # fila vacía del formulario: se ignora
    ])
    assert n == 1
    with pytest.raises(ValueError, match="nº 1 tiene datos pero no tiene nombre"):
        inventory_save(path, [{"name": "", "role": "algo escrito"}])
    text = path.read_text(encoding="utf-8")
    assert text.startswith("# cabecera que se conserva")
    item = inventory_read(path)["items"][0]
    assert item == {"name": "nas", "ips": ["192.168.1.10", "192.168.1.11"], "criticality": "critical",
                    "tags": ["a", "b"], "silence_after": "30m"}           # hosts == name se omite
    assert load_assets(path)[0].silence_after == 1800
    before = path.read_text(encoding="utf-8")
    for bad, why in (([{"name": "x", "criticality": "urgente"}], "criticality"),
                     ([{"name": "x", "ips": "no-ip"}], "IP no válida"),
                     ([{"name": "x"}, {"name": "X"}], "repetidos"),
                     ([{"name": "x", "silence_after": "mañana"}], "silence_after")):
        with pytest.raises(ValueError, match=why):
            inventory_save(path, bad)
        assert path.read_text(encoding="utf-8") == before              # no se toca si no valida
    assert inventory_save(path, []) == 0 and load_assets(path) == []


def test_reset_data(env):
    cfg, mgr, _ = env
    Importer(cfg, mgr).run("auth.log", (ROOT / "samples" / "auth.log").read_text(encoding="utf-8"))
    counts = reset_data(cfg["database"])
    assert counts["events"] == 19 and counts["alerts"] > 0
    db = sqlite3.connect(cfg["database"])
    assert [db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("events", "alerts", "incidents")] == [0, 0, 0]


def test_data_api(env):
    cfg, mgr, tmp = env
    ctx = {"importer": Importer(cfg, mgr), "assets_file": cfg["assets_file"]}
    server = make_server(cfg["database"], "127.0.0.1", 0, "clave", mgr, UTC, 600, ctx)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    auth = "Basic " + base64.b64encode(b"ana:clave").decode()

    def call(path, data, headers):
        req = urllib.request.Request(base + path, data, {"Authorization": auth, **headers}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")
    try:
        log = (ROOT / "samples" / "auth.log").read_bytes()
        up = {"Content-Type": "application/octet-stream"}
        # sin la cabecera propia (lo que podría mandar una web ajena) se rechaza
        assert call("/api/import?name=auth.log", log, up)[0] == 403
        assert call("/api/import?name=auth.log", log, {**up, "X-MiniSIEM-Upload": "1",
                                                        "Origin": "http://evil.example"})[0] == 403
        code, r = call("/api/import?name=auth.log", log, {**up, "X-MiniSIEM-Upload": "1"})
        assert code == 200 and r["events"] == 19
        js = {"Content-Type": "application/json"}
        code, r = call("/api/inventory", json.dumps({"items": [{"name": "pc1", "criticality": "low"}]}).encode(), js)
        assert code == 200 and r["items"] == 1
        assert call("/api/inventory", json.dumps({"items": [{"name": "x", "criticality": "rara"}]}).encode(), js)[0] == 400
        req = urllib.request.Request(base + "/api/inventory", headers={"Authorization": auth})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert json.loads(resp.read())["items"] == [{"name": "pc1", "criticality": "low"}]
        assert call("/api/data/reset", json.dumps({"confirm": "borrar"}).encode(), js)[0] == 400
        code, r = call("/api/data/reset", json.dumps({"confirm": "BORRAR"}).encode(), js)
        assert code == 200 and r["deleted"]["events"] == 19
    finally:
        server.shutdown()
