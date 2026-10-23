import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from minisiem.cases import IncidentPolicy
from minisiem.config import load_config
from minisiem.notify import KINDS, Notifier, Ntfy, Telegram, Webhook, _in_quiet, _parse_quiet
from minisiem.outputs import SQLiteStore

UTC = timezone.utc
T0 = datetime(2026, 10, 21, 12, 0, tzinfo=UTC)
NOON = lambda tz=None: datetime(2026, 10, 21, 12, 0)
NIGHT = lambda tz=None: datetime(2026, 10, 21, 3, 0)


class Sink(BaseHTTPRequestHandler):
    received: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Sink.received.append((self.path, dict(self.headers), body))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


@pytest.fixture
def http():
    Sink.received = []
    srv = HTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def alert(level="high", title="Fuerza bruta", minutes=0, host="srv"):
    return {"@timestamp": T0 + timedelta(minutes=minutes),
            "rule": {"id": title, "title": title, "level": level, "tags": [], "type": "detection"},
            "host.name": host, "summary": f"{title} | host.name={host}", "count": 1,
            "events": [{"host.name": host}]}


def make(channels, clock=NOON, **kw):
    return Notifier([KINDS[c["type"]](c) for c in channels], clock=clock, synchronous=True, **kw)


def run(tmp_path, notifier, alerts):
    store = SQLiteStore(tmp_path / "n.db", incidents=IncidentPolicy(), listeners=[notifier])
    for a in alerts:
        store.emit(a)
    store.close()


def test_incident_mode_notifies_new_and_escalation_only(tmp_path, http):
    n = make([{"type": "webhook", "url": http + "/hook", "min_level": "medium"}],
             public_url="http://siem.casa:8080/")
    run(tmp_path, n, [alert("medium", "A", 0), alert("medium", "B", 1), alert("critical", "C", 2),
                      alert("high", "D", 3)])
    bodies = [json.loads(b) for _, _, b in Sink.received]
    assert [b["level"] for b in bodies] == ["medium", "critical"]       # nuevo + escalado
    assert "Nuevo incidente #1" in bodies[0]["title"]
    assert "sube de medio a crítico" in bodies[1]["title"]
    assert bodies[1]["link"] == "http://siem.casa:8080/#incidente/1"
    assert bodies[1]["data"]["incident"]["alert_count"] == 3


def test_alert_mode_and_min_level(tmp_path, http):
    n = make([{"type": "discord", "url": http + "/d", "min_level": "high", "on": "alerts"}])
    run(tmp_path, n, [alert("medium", "A"), alert("high", "B"), alert("critical", "C")])
    assert [json.loads(b)["content"].split("\n")[0] for _, _, b in Sink.received] == [
        "🟠 [ALTO] B", "🔴 [CRÍTICO] C"]


def test_quiet_hours(tmp_path, http):
    cfg = {"type": "slack", "url": http + "/s", "min_level": "medium", "on": "alerts",
           "quiet_hours": "23:00-07:30"}
    run(tmp_path, make([cfg], clock=NIGHT), [alert("high", "A"), alert("critical", "B")])
    assert len(Sink.received) == 1 and "CRÍTICO" in json.loads(Sink.received[0][2])["text"]
    q = _parse_quiet("23:00-07:30")
    assert _in_quiet(datetime(2026, 1, 1, 23, 5), q) and _in_quiet(datetime(2026, 1, 1, 7, 0), q)
    assert not _in_quiet(datetime(2026, 1, 1, 7, 30), q) and not _in_quiet(datetime(2026, 1, 1, 12, 0), q)
    assert _in_quiet(datetime(2026, 1, 1, 13, 0), _parse_quiet("12:00-14:00"))


def test_rate_limit_reports_dropped(tmp_path, http):
    n = make([{"type": "webhook", "url": http, "min_level": "low", "on": "alerts", "max_per_hour": 2}])
    ch = n.channels[0]
    run(tmp_path, n, [alert("high", f"R{i}") for i in range(4)])
    assert len(Sink.received) == 2 and ch.dropped == 2
    ch.sent.clear()                                                    # pasa la hora
    n(alert("high", "R9") | {"id": 9}, None)
    assert "+2 avisos omitidos" in json.loads(Sink.received[-1][2])["text"]


def test_ntfy_headers(tmp_path, http):
    n = make([{"type": "ntfy", "url": http + "/siem", "token": "tk", "on": "alerts", "min_level": "low"}],
             public_url="http://x")
    run(tmp_path, n, [alert("critical", "Usuario añadido")])
    path, headers, body = Sink.received[0]
    assert path == "/siem" and headers["Priority"] == "5" and headers["Authorization"] == "Bearer tk"
    assert headers["Title"].startswith("=?UTF-8?B?") and headers["Click"].startswith("http://x/#alerta/")
    assert "host.name=srv" in body.decode()


def test_telegram_payload(monkeypatch):
    sent = {}
    monkeypatch.setattr("minisiem.notify._post", lambda url, data, h: sent.update(url=url, body=json.loads(data)))
    n = make([{"type": "telegram", "bot_token": "123:ABC", "chat_id": "42", "on": "alerts", "min_level": "low"}])
    n(alert("high") | {"id": 1}, None)
    assert sent["url"] == "https://api.telegram.org/bot123:ABC/sendMessage"
    assert sent["body"]["chat_id"] == "42" and "Fuerza bruta" in sent["body"]["text"]


def test_failures_are_reported_not_raised(tmp_path):
    n = make([{"type": "webhook", "url": "http://127.0.0.1:9/nada", "on": "alerts", "min_level": "low"}])
    n(alert() | {"id": 1}, None)                                        # no lanza
    assert "webhook" in n.errors
    assert n.test() == [("webhook", False, n.errors["webhook"])]


def test_channel_validation():
    with pytest.raises(ValueError, match="falta bot_token"):
        Telegram({"type": "telegram", "chat_id": "1"})
    with pytest.raises(ValueError, match="variable de entorno"):
        Ntfy({"type": "ntfy", "url": "${NTFY_URL}"})
    with pytest.raises(ValueError):
        Webhook({"type": "webhook", "url": "http://x", "min_level": "urgente"})
    with pytest.raises(ValueError):
        Notifier.from_config({"notifications": [{"type": "paloma"}]})


def test_config_env_and_legacy_webhook(tmp_path, monkeypatch):
    monkeypatch.setenv("TG_TOKEN", "999:XYZ")
    (tmp_path / "c.yaml").write_text(
        "webhook:\n  url: http://viejo\n  min_level: high\n"
        "notifications:\n  - type: telegram\n    bot_token: ${TG_TOKEN}\n    chat_id: '1'\n",
        encoding="utf-8")
    cfg = load_config(tmp_path / "c.yaml")
    kinds = {c["type"]: c for c in cfg["notifications"]}
    assert kinds["telegram"]["bot_token"] == "999:XYZ"
    assert kinds["webhook"] == {"type": "webhook", "url": "http://viejo", "on": "alerts", "min_level": "high"}
    assert len(Notifier.from_config(cfg).channels) == 2
