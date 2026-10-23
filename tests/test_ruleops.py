import json
import shutil
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from minisiem.engine import Engine
from minisiem.ingest import Pipeline
from minisiem.outputs import SQLiteStore
from minisiem.ruleops import RuleManager, backtest, run_rule_tests, with_enabled
from minisiem.rules import RuleError, Sources, load_rules
from minisiem.web import make_server

ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc
T0 = datetime(2026, 10, 21, 12, 0, tzinfo=UTC)

RULE = """\
title: Login SSH
id: r-ssh
name: ssh_ok
level: medium
detection:
    sel:
        event.action: logon
        event.outcome: success
    confianza:
        source.ip|expand|cidr: '%confianza%'
    condition: sel and not confianza
tests:
    match:
        - {event.action: logon, event.outcome: success, source.ip: 8.8.8.8}
    nomatch:
        - {event.action: logon, event.outcome: success, source.ip: 10.1.2.3}
"""


@pytest.fixture
def src(tmp_path):
    for d in ("rules", "lists", "exceptions"):
        (tmp_path / d).mkdir()
    (tmp_path / "rules" / "ssh.yml").write_text(RULE, encoding="utf-8")
    (tmp_path / "lists" / "confianza.txt").write_text("# comentario\n10.0.0.0/8\n", encoding="utf-8")
    return Sources(tmp_path / "rules", tmp_path / "lists", tmp_path / "exceptions")


def ev(**kw):
    base = {"@timestamp": T0, "event.action": "logon", "event.outcome": "success"}
    base.update({k.replace("__", "."): v for k, v in kw.items()})
    return base


# --- listas y excepciones ---------------------------------------------------------

def test_expand_list(src):
    rs = load_rules(src)
    eng = Engine(rs, UTC)
    assert eng.process(ev(source__ip="8.8.8.8"))
    assert not eng.process(ev(source__ip="10.9.9.9"))


def test_missing_list_is_an_error(src):
    (Path(src.lists_dir) / "confianza.txt").unlink()
    with pytest.raises(RuleError, match="lista 'confianza' no existe"):
        load_rules(src)


def test_empty_list_never_matches(src):
    (Path(src.lists_dir) / "confianza.txt").write_text("# vacía\n", encoding="utf-8")
    assert Engine(load_rules(src), UTC).process(ev(source__ip="10.1.1.1"))


def test_exception_with_expiry(src):
    (Path(src.exceptions_dir) / "e.yml").write_text(
        "- rule: ssh_ok\n  reason: backup\n  match:\n      user.name: backup\n  expires: 2026-10-21\n",
        encoding="utf-8")
    eng = Engine(load_rules(src), UTC)
    assert not eng.process(ev(source__ip="8.8.8.8", user__name="backup"))       # aplica
    assert eng.excepted["r-ssh"] == 1
    later = ev(source__ip="8.8.8.8", user__name="backup")
    later["@timestamp"] = T0 + timedelta(days=1)
    assert eng.process(later)                                                    # caducada


def test_exception_unknown_rule(src):
    (Path(src.exceptions_dir) / "e.yml").write_text("- rule: nope\n  match: {a: 1}\n", encoding="utf-8")
    with pytest.raises(RuleError, match="'nope' no existe"):
        load_rules(src)


def test_exception_on_correlation(src):
    (Path(src.rules_dir) / "c.yml").write_text("""\
title: Muchos logins
id: c1
correlation: {type: event_count, rules: [ssh_ok], group-by: [source.ip], timespan: 5m, condition: {gte: 2}}
""", encoding="utf-8")
    (Path(src.exceptions_dir) / "e.yml").write_text("- rule: c1\n  match: {source.ip: 8.8.4.4}\n",
                                                    encoding="utf-8")
    eng = Engine(load_rules(src), UTC)
    out = [a["rule"]["id"] for ip in ("8.8.4.4", "8.8.4.4", "1.1.1.1", "1.1.1.1")
           for a in eng.process(ev(source__ip=ip))]
    assert out.count("c1") == 1 and eng.excepted["c1"] == 1


# --- desactivar ---------------------------------------------------------------------

def test_disable_rule_and_dependent_correlation(src):
    (Path(src.rules_dir) / "c.yml").write_text("""\
title: Muchos logins
id: c1
correlation: {type: event_count, rules: [ssh_ok], timespan: 5m, condition: {gte: 2}}
""", encoding="utf-8")
    m = RuleManager(src)
    m.set_enabled("r-ssh", False)
    rs = m.load()
    assert rs.rules == [] and rs.correlations == []          # c1 depende de ssh_ok
    assert {e["id"]: e["enabled"] for e in rs.catalog} == {"r-ssh": False, "c1": False}
    m.set_enabled("r-ssh", True)
    assert len(m.load().correlations) == 1
    with pytest.raises(RuleError):
        m.set_enabled("no-existe", False)


# --- tests embebidos ------------------------------------------------------------------

def test_rule_tests_pass_and_fail(src):
    rs = load_rules(src)
    assert all(r.ok for r in run_rule_tests(rs))
    bad = RULE.replace("source.ip: 8.8.8.8}", "source.ip: 10.0.0.1}")
    rs = load_rules(src, {"rules/ssh.yml": bad})
    results = run_rule_tests(rs)
    assert [r.ok for r in results] == [False, True]
    assert results[0].detail == "no coincide"


def test_repo_rules_and_their_tests():
    rs = load_rules(Sources(ROOT / "rules", ROOT / "lists", ROOT / "exceptions"))
    results = run_rule_tests(rs)
    assert len(results) >= 20
    assert [f"{r.title} {r.case}: {r.detail}" for r in results if not r.ok] == []


# --- recarga y escritura ------------------------------------------------------------------

def test_hot_reload_keeps_old_rules_on_error(src):
    m = RuleManager(src)
    eng = Engine(m.load(), UTC)
    m._fingerprint = m.fingerprint()
    assert not m.reload_if_changed(eng)

    p = Path(src.rules_dir) / "ssh.yml"
    p.write_text(RULE.replace("level: medium", "level: high"), encoding="utf-8")
    assert m.reload_if_changed(eng)
    assert eng.ruleset.rules[0].level == "high"

    p.write_text("title: rota\ndetection: {condition: nada}\n", encoding="utf-8")
    assert not m.reload_if_changed(eng)
    assert m.last_error and eng.ruleset.rules[0].level == "high"   # siguen las anteriores


def test_hot_reload_keeps_correlation_windows(src):
    (Path(src.rules_dir) / "c.yml").write_text("""\
title: Muchos logins
id: c1
correlation: {type: event_count, rules: [ssh_ok], timespan: 5m, condition: {gte: 2}}
""", encoding="utf-8")
    m = RuleManager(src)
    eng = Engine(m.load(), UTC)
    assert not eng.process(ev(source__ip="8.8.8.8"))[1:]
    eng.set_ruleset(m.load())                       # misma definición: no se pierde la ventana
    assert any(a["rule"]["id"] == "c1" for a in eng.process(ev(source__ip="8.8.8.8")))


def test_write_validates_before_touching_disk(src):
    m = RuleManager(src)
    with pytest.raises(RuleError):
        m.write("rules/ssh.yml", "title: x\n")
    assert "Login SSH" in m.read("rules/ssh.yml")
    for bad in ("rules/../x.yml", "rules/a.txt", "lists/x.yml", "config.yaml", "rules/disabled.txt"):
        with pytest.raises(RuleError):
            m.path_for(bad)


def test_delete_moves_to_trash_and_checks_references(src):
    m = RuleManager(src)
    (Path(src.exceptions_dir) / "e.yml").write_text("- rule: ssh_ok\n  match: {a: 1}\n", encoding="utf-8")
    with pytest.raises(RuleError):
        m.delete("rules/ssh.yml")                    # la excepción la usa
    m.delete("exceptions/e.yml")
    m.delete("rules/ssh.yml")
    assert not (Path(src.rules_dir) / "ssh.yml").exists()
    assert len(list((Path(src.rules_dir) / ".papelera").iterdir())) == 1
    assert load_rules(src).rules == []               # la papelera no se carga


# --- backtesting -----------------------------------------------------------------------------

@pytest.fixture
def db(tmp_path, src):
    path = tmp_path / "siem.db"
    store = SQLiteStore(path)
    pipeline = Pipeline(Engine(load_rules(src), UTC), store)
    for line in (ROOT / "samples" / "auth.log").read_text(encoding="utf-8").splitlines():
        pipeline.handle_line(line, "syslog")
    store.close()
    return path


def test_backtest_counts(src, db):
    m = RuleManager(src)
    rs = m.load()
    res = backtest(rs, db, {"r-ssh"}, days=30)
    assert res.events == 19
    # dos "Accepted" en auth.log, ambos desde 192.168.x (no está en la lista 10/8)
    assert res.rules["r-ssh"]["matches"] == 2 and res.rules["r-ssh"]["alerts"] == 2
    # una regla desactivada también se puede probar
    m.set_enabled("r-ssh", False)
    rs = m.load()
    assert backtest(with_enabled(rs, {"r-ssh"}), db, {"r-ssh"}, days=30).rules["r-ssh"]["alerts"] == 2


def test_backtest_without_db(src, tmp_path):
    assert backtest(load_rules(src), tmp_path / "nada.db", days=1).events == 0


# --- API web ----------------------------------------------------------------------------------

@pytest.fixture
def api(src, db):
    server = make_server(db, "127.0.0.1", 0, None, RuleManager(src))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        h = {"Content-Type": "application/json", **(headers or {})}
        req = urllib.request.Request(base + path, data, h, method="POST" if data else "GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")
    yield call
    server.shutdown()


def test_api_catalog_validate_save_toggle(api, src):
    code, cat = api("/api/rules")
    assert code == 200 and cat["writable"] and cat["active"]["rules"] == 1
    assert {f["key"] for f in cat["files"]} == {"rules/ssh.yml", "lists/confianza.txt"}

    code, v = api("/api/rules/validate", {"key": "rules/ssh.yml", "content": RULE})
    assert v["ok"] and len(v["tests"]) == 2
    code, v = api("/api/rules/validate", {"key": "rules/ssh.yml", "content": "title: x\n"})
    assert not v["ok"] and "condition" in v["errors"][0]

    new = RULE.replace("r-ssh", "r-2").replace("ssh_ok", "ssh_ok2").replace("Login SSH", "Otra")
    assert api("/api/rules/save", {"key": "rules/propias/otra.yml", "content": new, "create": True})[0] == 200
    assert (Path(src.rules_dir) / "propias" / "otra.yml").exists()
    assert api("/api/rules/save", {"key": "rules/propias/otra.yml", "content": new, "create": True})[0] == 409
    assert api("/api/rules/save", {"key": "rules/propias/otra.yml", "content": "roto: ["})[0] == 400

    assert api("/api/rules/toggle", {"id": "r-2", "enabled": False})[0] == 200
    assert api("/api/rules")[1]["active"]["rules"] == 1

    code, bt = api("/api/rules/backtest", {"key": "rules/ssh.yml", "content": RULE, "days": 30})
    assert code == 200 and bt["rules"][0]["alerts"] == 2


def test_api_csrf_and_readonly(api, src, db):
    assert api("/api/rules/toggle", {"id": "r-ssh", "enabled": False},
               {"Origin": "http://evil.example"})[0] == 403
    assert api("/api/rules/toggle", {"id": "r-ssh"}, {"Content-Type": "text/plain"})[0] == 415
    assert api("/api/rules", headers={"Host": "evil.example"})[0] == 403

    # expuesto en la LAN sin contraseña -> el editor queda en solo lectura
    from minisiem.webrules import RulesAPI
    ro = RulesAPI(RuleManager(src), str(db), writable=False)
    assert ro.catalog()["writable"] is False
    for action, body in (("save", {"key": "rules/ssh.yml", "content": RULE}),
                         ("toggle", {"id": "r-ssh", "enabled": False}),
                         ("delete", {"key": "rules/ssh.yml"})):
        with pytest.raises(PermissionError):
            getattr(ro, action)(body)
