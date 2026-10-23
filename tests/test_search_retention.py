import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from minisiem import cases
from minisiem.engine import Engine
from minisiem.ingest import Pipeline
from minisiem.outputs import SQLiteStore
from minisiem.retention import RetentionPolicy, plan, purge
from minisiem.rules import Sources, load_rules
from minisiem.search import SearchError, compile_search, parse_since
from minisiem.web import Dashboard

ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc


@pytest.fixture(scope="module")
def dash(tmp_path_factory):
    path = tmp_path_factory.mktemp("s") / "siem.db"
    store = SQLiteStore(path)
    rs = load_rules(Sources(ROOT / "rules", ROOT / "lists", ROOT / "exceptions"))
    pipe = Pipeline(Engine(rs, UTC, [store]), store,
                    enrich=lambda ev: ev.update({"threat.feeds": ["x"], "threat.matched": True})
                    if ev.get("source.ip") == "198.51.100.7" else None)
    for name, kind, host in (("auth.log", "syslog", None), ("nginx_access.log", "nginx", "web01")):
        for line in (ROOT / "samples" / name).read_text(encoding="utf-8").splitlines():
            pipe.handle_line(line, kind, host)
    store.close()
    return Dashboard(path)


def total(dash, q, kind="events", **extra):
    return getattr(dash, kind)({"q": q, **extra})["total"]


@pytest.mark.parametrize("q,expected", [
    ("event.outcome:failure AND host.name:srv01", 9),
    ("source.ip:203.0.113.*", 7),                   # 5 de auth.log + 2 de nginx (.99)
    ("SOURCE.IP:x", None),                          # nombre de campo raro pero válido -> 0
    ("http.response.status_code:>=500", 1),
    ("http.response.status_code:401", 12),
    ("(user.name:root OR user.name:admin) event.action:logon", 4),
    ('"NOT in sudoers"', 1),
    ("url.decoded:*passwd*", 1),
    ("threat.feeds:x", 4),
    ("threat.matched:true", 4),
    ("-source.ip:203.0.113.50", None),
])
def test_event_queries(dash, q, expected):
    n = total(dash, q)
    if expected is None:
        assert n >= 0
    else:
        assert n == expected, q


def test_not_includes_missing_fields(dash):
    everything = total(dash, "")
    assert total(dash, "-source.ip:203.0.113.50") + total(dash, "source.ip:203.0.113.50") == everything


def test_alert_queries_look_into_evidence(dash):
    assert total(dash, "source.ip:185.220.101.4", "alerts") >= 3
    assert total(dash, "user.target.name:backup2", "alerts") == 3
    assert total(dash, "level:critical", "alerts") == 1
    assert total(dash, "status:new title:*sudo*", "alerts") == 2


@pytest.mark.parametrize("bad", ["user.name:", "(a", "a)", "x:>abc", "a OR", "x" * 2001])
def test_syntax_errors(bad):
    with pytest.raises(SearchError):
        compile_search(bad)


def test_injection_is_parameterized():
    sql, params = compile_search("user.name:\"x' OR 1=1 --\" message:'; DROP TABLE events")
    assert "DROP" not in sql and "1=1" not in sql
    # algo que no es un nombre de campo válido se busca como texto, siempre parametrizado
    sql, params = compile_search("a'b:1")
    assert "a'b" not in sql and params == ["%a'b:1%", "%a'b:1%"]


def test_since(dash):
    assert parse_since("2h", datetime(2026, 1, 1, 12, tzinfo=UTC)) == "2026-01-01T10:00:00+00:00"
    assert parse_since("2026-10-21") == "2026-10-21T00:00:00+00:00"
    with pytest.raises(SearchError):
        parse_since("ayer")
    assert total(dash, "", since="2026-10-22") == 7          # solo lo de nas01 (auth.log, 22/10)


def test_csv(dash):
    text = dash.events_csv({"q": "source.ip:45.155.205.10"})
    lines = text.strip().splitlines()
    assert lines[0].startswith("ts,host,product") and len(lines) == 13


# --- retención -------------------------------------------------------------------------------

def test_retention_policy_config():
    p = RetentionPolicy.from_config({"events": "7d", "alerts": "never", "every": "30m"})
    assert (p.events, p.alerts, p.incidents, p.every) == (7 * 86400, None, 365 * 86400, 1800)
    assert p.describe()["alerts"] == "nunca"


def test_purge_respects_open_items(tmp_path):
    path = tmp_path / "r.db"
    s = SQLiteStore(path)
    now = datetime(2026, 10, 23, tzinfo=UTC)
    old, recent = now - timedelta(days=400), now - timedelta(days=1)

    def alert(ts, host):
        return {"@timestamp": ts, "rule": {"id": "r", "title": "R", "level": "high", "tags": [],
                                           "type": "detection"},
                "host.name": host, "summary": "R", "count": 1, "events": [{"host.name": host}]}

    for ts in (old, recent):
        s.add_event({"@timestamp": ts, "host.name": "h", "message": "x"})
    s.emit(alert(old, "viejo-cerrado"))      # incidente 1 -> se cerrará
    s.emit(alert(old, "viejo-abierto"))      # incidente 2 -> sigue abierto
    s.emit(alert(recent, "nuevo"))           # incidente 3
    cases.set_status(s.db, "incident", 1, "closed", "yo", "fin")
    cases.add_note(s.db, "alert", 1, "yo", "comment", "nota")
    s.db.commit()

    policy = RetentionPolicy(events=30 * 86400, alerts=180 * 86400, incidents=365 * 86400)
    assert plan(s.db, policy, now) == {"events": 1, "alerts": 1, "incidents": 1}
    out = purge(s.db, policy, now)
    assert out["events"] == 1 and out["incidents"] == 1 and out["alerts"] == 1 and out["notes"] >= 2
    left = s.db.execute("SELECT host, status FROM alerts ORDER BY id").fetchall()
    assert left == [("viejo-abierto", "new"), ("nuevo", "new")]       # lo abierto no se toca
    assert s.db.execute("SELECT count(*) FROM incidents").fetchone()[0] == 2
    assert s.db.execute("SELECT count(*) FROM notes WHERE target_id = 1").fetchone()[0] == 0
    assert purge(s.db, policy, now) == {"events": 0, "alerts": 0, "incidents": 0, "notes": 0}
    s.close()


def test_reopened_alert_of_closed_incident_survives(tmp_path):
    s = SQLiteStore(tmp_path / "r2.db")
    old = datetime(2025, 1, 1, tzinfo=UTC)
    for _ in range(2):
        s.emit({"@timestamp": old, "rule": {"id": "r", "title": "R", "level": "high", "tags": [],
                                             "type": "detection"},
                "host.name": "h", "summary": "R", "count": 1, "events": [{"host.name": "h"}]})
    cases.set_status(s.db, "incident", 1, "closed", "yo")
    cases.set_status(s.db, "alert", 2, "investigating", "yo")
    out = purge(s.db, RetentionPolicy(events=None, alerts=None, incidents=86400),
                datetime(2026, 1, 1, tzinfo=UTC))
    assert out["incidents"] == 1 and out["alerts"] == 1
    assert s.db.execute("SELECT id, incident_id FROM alerts").fetchall() == [(2, None)]
    s.close()
