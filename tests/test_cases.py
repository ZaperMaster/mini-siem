import json
import sqlite3
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from minisiem import cases
from minisiem.cases import IncidentPolicy, alert_entities, exception_draft
from minisiem.engine import Engine
from minisiem.ingest import Pipeline
from minisiem.outputs import SQLiteStore
from minisiem.rules import Sources, load_rules
from minisiem.web import make_server

ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc
T0 = datetime(2026, 10, 21, 12, 0, tzinfo=UTC)


def alert(level="high", title="Regla", minutes=0, group=None, **ev):
    event = {"@timestamp": (T0 + timedelta(minutes=minutes)).isoformat()}
    event.update({k.replace("__", "."): v for k, v in ev.items()})
    return {"@timestamp": T0 + timedelta(minutes=minutes),
            "rule": {"id": title, "title": title, "level": level, "tags": [], "type": "detection"},
            "host.name": event.get("host.name"), "summary": title, "group": group,
            "count": 1, "events": [event]}


@pytest.fixture
def store(tmp_path):
    s = SQLiteStore(tmp_path / "siem.db", incidents=IncidentPolicy())
    yield s
    s.close()


def incidents(store):
    return store.db.execute("SELECT id, level, alert_count, status FROM incidents ORDER BY id").fetchall()


def test_entities_from_group_and_events():
    a = alert(group={"source.ip": "1.2.3.4", "user.name": "a, b"}, host__name="srv")
    assert alert_entities(a, ["host.name", "source.ip", "user.name"]) == ["host.name=srv", "source.ip=1.2.3.4"]


def test_grouping_by_shared_entity_and_escalation(store):
    up1 = store.emit(alert("medium", "A", 0, host__name="srv1", source__ip="9.9.9.9"))
    up2 = store.emit(alert("high", "B", 10, host__name="srv2", source__ip="9.9.9.9"))  # misma IP
    up3 = store.emit(alert("low", "C", 20, host__name="srv2"))                           # mismo host
    assert up1["created"] and not up2["created"] and not up3["created"]
    assert up2["escalated"] and up2["previous_level"] == "medium" and not up3["escalated"]
    assert incidents(store) == [(1, "high", 3, "new")]
    inc = cases.get_incident_row(store.db, 1)
    assert inc["rules"] == ["A", "B", "C"]
    assert set(inc["entities"]) == {"host.name=srv1", "source.ip=9.9.9.9", "host.name=srv2"}


def test_new_incident_after_window_or_when_closed(store):
    store.emit(alert("high", "A", 0, host__name="srv"))
    store.emit(alert("high", "A", 120, host__name="srv"))          # 2 h después: ventana de 1 h
    assert [r[0] for r in incidents(store)] == [1, 2]
    cases.set_status(store.db, "incident", 2, "closed", "yo")
    store.emit(alert("high", "A", 125, host__name="srv"))          # el 2 está cerrado
    assert [r[0] for r in incidents(store)] == [1, 2, 3]


def test_max_age_and_min_level(tmp_path):
    s = SQLiteStore(tmp_path / "x.db", incidents=IncidentPolicy(window=3600, max_age=7200,
                                                                 min_level="medium"))
    for m in range(0, 200, 50):                                     # cada 50 min, sin cortar la ventana
        s.emit(alert("high", "A", m, host__name="srv"))
    assert [r[2] for r in incidents(s)] == [3, 1]                    # a los 150 min supera max_age
    assert s.emit(alert("low", "B", 210, host__name="srv")) is None  # por debajo de min_level
    s.close()


def test_status_cascade_and_notes(store):
    store.emit(alert("high", "A", 0, host__name="srv"))
    store.emit(alert("high", "B", 1, host__name="srv"))
    n = cases.set_status(store.db, "incident", 1, "false_positive", "ana", "era yo", cascade=True)
    assert n == 2
    assert {r[0] for r in store.db.execute("SELECT status FROM alerts")} == {"false_positive"}
    notes = cases.notes_for(store.db, "incident", 1)
    assert [(x["kind"], x["author"]) for x in notes][-2:] == [("status", "ana"), ("comment", "ana")]
    with pytest.raises(ValueError):
        cases.set_status(store.db, "alert", 1, "borrado", "ana")
    with pytest.raises(LookupError):
        cases.set_status(store.db, "alert", 999, "closed", "ana")


def test_migrates_old_database(tmp_path):
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.executescript("CREATE TABLE alerts (id INTEGER PRIMARY KEY, ts TEXT, rule_id TEXT, title TEXT,"
                     " level TEXT, host TEXT, summary TEXT, data TEXT);"
                     "INSERT INTO alerts (ts, level, summary, data) VALUES ('2026', 'high', 'x', '{}');")
    db.commit()
    db.close()
    s = SQLiteStore(path)
    assert s.db.execute("SELECT status, incident_id FROM alerts").fetchone() == ("new", None)
    s.close()


def test_exception_draft_prefers_identity_fields():
    a = alert(host__name="web01", source__ip="1.2.3.4", url__path="/x")
    text = exception_draft({**a, "@timestamp": a["@timestamp"].isoformat()}, 7, "mi escáner")
    entry = __import__("yaml").safe_load(text)[0]
    assert entry["match"] == {"source.ip": "1.2.3.4", "host.name": "web01"}
    assert entry["reason"] == "mi escáner" and entry["rule"] == "Regla"
    only_url = alert(url__path="/admin")
    entry = __import__("yaml").safe_load(exception_draft(only_url, 8))[0]
    assert entry["match"] == {"url.path": "/admin"}
    corr = alert(group={"source.ip": "5.5.5.5", "user.name": "a, b, c"})
    assert __import__("yaml").safe_load(exception_draft(corr, 9))[0]["match"] == {"source.ip": "5.5.5.5"}


def test_draft_is_a_valid_exception(tmp_path):
    """El borrador generado debe cargarse como excepción sin tocarlo."""
    src = Sources(ROOT / "rules", ROOT / "lists", tmp_path)
    rs = load_rules(src)
    rule = next(r for r in rs.rules if r.title.startswith("Escáner"))
    a = {"@timestamp": T0.isoformat(), "rule": {"id": rule.id, "title": rule.title},
         "events": [{"source.ip": "1.2.3.4", "host.name": "web01"}]}
    (tmp_path / "fp.yml").write_text(exception_draft(a, 1), encoding="utf-8")
    rs = load_rules(src)
    assert len(next(r for r in rs.rules if r.id == rule.id).exceptions) == 1


# --- API ---------------------------------------------------------------------------------

@pytest.fixture
def api(tmp_path):
    path = tmp_path / "siem.db"
    st = SQLiteStore(path)
    rs = load_rules(Sources(ROOT / "rules", ROOT / "lists", ROOT / "exceptions"))
    pipe = Pipeline(Engine(rs, UTC, [st]), st)
    for line in (ROOT / "samples" / "auth.log").read_text(encoding="utf-8").splitlines():
        pipe.handle_line(line, "syslog")
    st.close()
    server = make_server(path, "127.0.0.1", 0, "clave")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    auth = "Basic " + __import__("base64").b64encode(b"ana:clave").decode()

    def call(p, body=None):
        req = urllib.request.Request(base + p, json.dumps(body).encode() if body is not None else None,
                                     {"Content-Type": "application/json", "Authorization": auth})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")
    yield call
    server.shutdown()


def test_api_incident_flow(api):
    code, lst = api("/api/incidents?status=open")
    assert code == 200 and lst["total"] >= 2
    nas = next(i for i in lst["items"] if "nas01" in i["title"])
    assert nas["level"] == "critical" and nas["alert_count"] >= 4

    assert api(f"/api/incidents/{nas['id']}/status", {"status": "investigating", "comment": "mirando"})[0] == 200
    code, inc = api(f"/api/incidents/{nas['id']}")
    assert inc["status"] == "investigating"
    assert all(a["status"] == "investigating" for a in inc["alerts"])
    assert [n["author"] for n in inc["notes"] if n["kind"] != "system"] == ["ana", "ana"]

    aid = inc["alerts"][0]["id"]
    assert api(f"/api/alerts/{aid}/comment", {"text": "  "})[0] == 400
    assert api(f"/api/alerts/{aid}/comment", {"text": "era alejandro"})[0] == 200
    code, al = api(f"/api/alerts/{aid}")
    assert al["incident"]["id"] == nas["id"] and al["notes"][-1]["text"] == "era alejandro"
    code, d = api(f"/api/alerts/{aid}/exception-draft", {})
    assert "era alejandro" in d["snippet"]                       # usa el último comentario

    assert api("/api/alerts?status=investigating")[1]["total"] == len(inc["alerts"])
    assert api("/api/stats")[1]["incidents_open"] == lst["total"]
    assert api("/api/incidents/9999/status", {"status": "closed"})[0] == 404
    assert api(f"/api/incidents/{nas['id']}/status", {"status": "raro"})[0] == 400
    me = api("/api/me")[1]
    assert me["writable"] is True and me["author"] == "ana"
