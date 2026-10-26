"""Fase 5: comportamiento (first_seen, volume_spike, impossible_travel), respuesta y cobertura ATT&CK."""

import json
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from minisiem.attack import coverage
from minisiem.behavior import StateStore, haversine_km
from minisiem.engine import Engine
from minisiem.enrich import Enricher, load_assets
from minisiem.outputs import SQLiteStore
from minisiem.response import Responder, ResponseError
from minisiem.rules import RuleSet, build_correlation, build_rule
from minisiem.web import make_server

UTC = timezone.utc
T0 = datetime(2026, 1, 1, tzinfo=UTC)

BASE = {"title": "fallo", "name": "f", "id": "f", "level": "informational",
        "detection": {"s": {"event.outcome": "failure"}, "condition": "s"}}


def corr(**c):
    return build_correlation({"title": "c", "id": "c", "level": "high", "correlation": {"rules": ["f"], **c}})


def engine(c, store=None):
    return Engine(RuleSet([build_rule(BASE)], [c]), UTC, dedup_seconds=0, state_store=store)


def ev(minutes, **kw):
    e = {"@timestamp": T0 + timedelta(minutes=minutes), "event.outcome": "failure"}
    e.update({k.replace("__", "."): v for k, v in kw.items()})
    return e


def fired(eng, e):
    return [a for a in eng.process(e) if a["rule"]["id"] == "c"]


# --- comportamiento -----------------------------------------------------------------------

def test_volume_spike():
    eng = engine(corr(type="volume_spike", **{"group-by": ["host.name"]}, timespan="1h", history="3h",
                      factor=3, min=5))
    out = []
    for hour in range(3):                     # historia: 2 eventos/hora
        for m in (0, 30):
            out += fired(eng, ev(hour * 60 + m, host__name="h"))
    assert out == []                          # sin historia suficiente aún
    for m in range(6):                        # hora 3: 6 eventos >= max(5, 3 * 2)
        out += fired(eng, ev(180 + m, host__name="h"))
    assert len(out) == 1 and out[0]["summary"].endswith("eventos=6 media=2.0 x=3.0")
    assert fired(eng, ev(190, host__name="h")) == []     # una alerta por hora


def test_first_seen_learning_and_persistence(tmp_path):
    c = corr(type="first_seen", **{"group-by": ["user.name"]}, field="country", learning="1d", max_values=3)
    db = tmp_path / "s.db"
    eng = engine(c, StateStore(str(db)))
    assert fired(eng, ev(0, user__name="ana", country="ES")) == []
    assert fired(eng, ev(60, user__name="ana", country="FR")) == []          # aprendiendo
    eng2 = engine(c, StateStore(str(db)))                                       # reinicio: recuerda
    assert fired(eng2, ev(2000, user__name="ana", country="FR")) == []
    a = fired(eng2, ev(2001, user__name="ana", country="CN"))
    assert len(a) == 1 and "country=CN" in a[0]["summary"] and "conocidos=fr, es" in a[0]["summary"]
    for i, cc in enumerate(("A1", "A2", "A3")):                                # max_values olvida lo viejo
        fired(eng2, ev(2100 + i, user__name="ana", country=cc))
    assert len(fired(eng2, ev(2200, user__name="ana", country="ES"))) == 1


def test_impossible_travel_with_coordinates():
    assert round(haversine_km(40.4168, -3.7038, 40.7128, -74.0060)) in range(5750, 5790)
    eng = engine(corr(type="impossible_travel", **{"group-by": ["user.name"]}))
    assert fired(eng, ev(0, user__name="u", **{"source.ip": "1.1.1.1", "source.geo.location.lat": 40.4,
                                                 "source.geo.location.lon": -3.7})) == []
    a = fired(eng, ev(60, user__name="u", **{"source.ip": "2.2.2.2", "source.geo.location.lat": 35.7,
                                               "source.geo.location.lon": 139.7}))
    assert len(a) == 1 and "km/h=" in a[0]["summary"]
    # misma IP no cuenta aunque cambie el país
    assert fired(eng, ev(61, user__name="u", **{"source.ip": "2.2.2.2", "source.geo.country_iso_code": "XX"})) == []


def test_behavior_param_validation():
    with pytest.raises(Exception, match="field"):
        corr(type="first_seen", **{"group-by": ["u"]})
    with pytest.raises(Exception, match="group-by"):
        corr(type="impossible_travel")
    with pytest.raises(Exception, match="factor"):
        corr(type="volume_spike", factor=1)


# --- respuesta --------------------------------------------------------------------------------

def responder(tmp_path, **conf):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "a.yml").write_text("- name: vps\n  ips: [198.51.100.20]\n", encoding="utf-8")
    enr = Enricher(assets=load_assets(tmp_path / "a.yml"))
    SQLiteStore(tmp_path / "r.db").close()
    clock = SimpleNamespace(now=datetime(2026, 10, 1, tzinfo=UTC))
    cfg = {"intel_dir": str(tmp_path / "intel"),
           "response": {"block_ip": {"allow": ["8.8.8.0/24"], **conf}}}
    return Responder(cfg, str(tmp_path / "r.db"), lambda: enr, clock=lambda: clock.now), clock


def test_block_checks(tmp_path):
    r, _ = responder(tmp_path)
    for ip, why in (("192.168.1.5", "private"), ("127.0.0.1", "loopback"), ("8.8.8.8", "allow"),
                    ("198.51.100.20", "reserved"), ("no-ip", "válida"), ("1.2.3.4; reboot", "válida")):
        with pytest.raises(ResponseError, match=why):
            r.check(ip)
    assert r.check("::ffff:9.9.9.9") == "9.9.9.9"


def test_block_list_and_expiry(tmp_path):
    r, clock = responder(tmp_path)
    st = SQLiteStore(tmp_path / "r.db")
    st.emit({"@timestamp": clock.now, "rule": {"id": "x", "title": "X", "level": "high", "tags": [],
                                              "type": "detection"},
             "host.name": "h", "summary": "X", "count": 1, "events": [{"host.name": "h"}]})
    st.close()
    b = r.block("9.9.9.9", "1h", "escaneo", "ana", alert_id=1)
    assert "9.9.9.9" in (tmp_path / "intel" / "bloqueadas.txt").read_text()
    with pytest.raises(ResponseError, match="ya está bloqueada"):
        r.block("9.9.9.9", "1h", "otra vez", "ana")
    with pytest.raises(ResponseError, match="motivo"):
        r.block("9.9.9.10", "1h", " ", "ana")
    with pytest.raises(ResponseError, match="máxima"):
        r.block("9.9.9.10", "60d", "x", "ana")
    import sqlite3
    notes = sqlite3.connect(tmp_path / "r.db").execute("SELECT kind, text FROM notes WHERE kind = 'response'").fetchall()
    assert notes == [("response", "IP 9.9.9.9 bloqueada 1h: escaneo")]
    clock.now += timedelta(hours=2)
    assert r.expire() == 1 and r.active() == []
    assert "9.9.9.9" not in (tmp_path / "intel" / "bloqueadas.txt").read_text()
    assert r.history()[0]["status"] == "expired" and b["ip"] == "9.9.9.9"


def test_command_mode_runs_without_shell(tmp_path):
    marker = tmp_path / "ejecutado.txt"
    cmd = [sys.executable, "-c", f"open(r'{marker}', 'a').write('{{ip}} {{seconds}}\\n')"]
    r, _ = responder(tmp_path, mode="command", command=cmd,
                     unblock_command=[sys.executable, "-c", "print('quitado {ip}')"])
    b = r.block("9.9.9.9", "2h", "prueba", "ana")
    assert marker.read_text().strip() == "9.9.9.9 7200"
    r.unblock(b["id"], "ana")
    assert "quitado 9.9.9.9" in r.history()[0]["output"]
    bad, _ = responder(tmp_path / "b", mode="command", command=[sys.executable, "-c", "raise SystemExit(3)"])
    with pytest.raises(ResponseError, match="código 3"):
        bad.block("9.9.9.8", "1h", "x", "ana")
    assert bad.active() == []                       # si el comando falla, no queda registrado
    with pytest.raises(ValueError):
        responder(tmp_path / "c", mode="command")   # modo comando sin comando


def test_response_api(tmp_path):
    r, _ = responder(tmp_path, list_token="tok123")
    server = make_server(tmp_path / "r.db", "127.0.0.1", 0, "clave", None, UTC, 600, {"responder": r})
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    auth = "Basic " + __import__("base64").b64encode(b"ana:clave").decode()

    def call(path, body=None, headers=None):
        h = {"Content-Type": "application/json", "Authorization": auth, **(headers or {})}
        req = urllib.request.Request(base + path, json.dumps(body).encode() if body is not None else None, h)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if resp.headers["Content-Type"].startswith("application/json") else raw.decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")
    try:
        assert call("/api/response/check", {"ip": "10.0.0.1"})[1]["ok"] is False
        assert call("/api/response/block", {"ip": "9.9.9.9", "confirm": "9.9.9.8", "reason": "x"})[0] == 400
        code, b = call("/api/response/block", {"ip": "9.9.9.9", "confirm": "9.9.9.9", "reason": "x", "duration": "1h"})
        assert code == 200 and b["ip"] == "9.9.9.9"
        assert call("/api/response")[1]["active"][0]["author"] == "ana"
        # el firewall descarga la lista con el token, sin la contraseña del panel
        req = urllib.request.Request(base + "/api/blocklist.txt?token=tok123")
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert "9.9.9.9" in resp.read().decode()
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(base + "/api/blocklist.txt?token=malo", timeout=5)
        assert exc.value.code == 401
        assert call("/api/response/unblock", {"id": b["id"]})[0] == 200
    finally:
        server.shutdown()


# --- ATT&CK ---------------------------------------------------------------------------------------

def test_attack_coverage():
    R = lambda i, tags, en=True: SimpleNamespace(id=i, title=i, level="high", tags=tags, enabled=en)
    cov = coverage([
        R("a", ["attack.credential_access", "attack.t1110.001"]),
        R("b", ["attack.credential-access", "attack.t1110.001", "attack.t1003"]),   # guiones = guiones bajos
        R("c", ["attack.defense-impairment", "attack.t1685.005"]),                   # táctica nueva/desconocida
        R("d", ["attack.execution", "attack.t1059"], en=False),
        R("e", ["cve.2021-44228"]),
    ], hits={"a": 4})
    cols = {c["tactic"]: c for c in cov["columns"]}
    ca = {t["id"]: t for t in cols["credential_access"]["techniques"]}
    assert ca["T1110.001"]["active"] == 2 and ca["T1110.001"]["alerts"] == 4
    assert ca["T1110.001"]["url"] == "https://attack.mitre.org/techniques/T1110/001/"
    assert cols["defense_impairment"]["name"] == "Debilitamiento de defensas"
    assert cov["covered"] == 3 and cov["techniques"] == 4 and cov["untagged_rules"] == 1
    assert [c["tactic"] for c in cov["columns"]][:2] == ["reconnaissance", "resource_development"]
    assert cols["execution"]["techniques"][0]["active"] == 0       # solo reglas desactivadas


def test_attack_on_repo_rules():
    from minisiem.rules import Sources, load_rules
    root = Path(__file__).resolve().parent.parent
    rs = load_rules(Sources(root / "rules", root / "lists", root / "exceptions"))
    items = [SimpleNamespace(id=x.id, title=x.title, level=x.level, tags=x.tags, enabled=True)
             for x in (*rs.all_rules, *rs.all_correlations)]
    cov = coverage(items)
    assert cov["covered"] >= 10
    assert any(t["id"].startswith("T1110") for c in cov["columns"] for t in c["techniques"])


def test_behavior_state_shares_store_connection(tmp_path):
    """Regresión: en `run` el estado aprendido usaba otra conexión a la misma base y se
    quedaba esperando al bloqueo de los eventos sin confirmar, parando la ingesta."""
    import time
    from minisiem.rules import Sources, load_rules
    root = Path(__file__).resolve().parent.parent
    store = SQLiteStore(tmp_path / "s.db")
    eng = Engine(load_rules(Sources(root / "rules", root / "lists", root / "exceptions")), UTC, [store],
                 state_store=StateStore(conn=store.db))
    t = time.perf_counter()
    for i in range(5):
        e = ev(i, host__name="srv", user__name=f"u{i}", **{"event.category": "authentication",
                                                           "event.action": "logon", "source.ip": "192.168.1.19"})
        eng.process(e)
        store.add_event(e)                       # deja una transacción de eventos abierta
    assert time.perf_counter() - t < 5           # antes: ~10 s de espera por evento
    store.flush()
    assert store.db.execute("SELECT count(*) FROM behavior_state").fetchone()[0] > 0
    titles = [r[0] for r in store.db.execute("SELECT title FROM alerts")]
    assert "Fuerza bruta - muchos fallos desde la misma IP" in titles
    store.close()
