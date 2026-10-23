import base64
import json
import threading
import urllib.error
import urllib.request
from datetime import timezone
from pathlib import Path

import pytest

from minisiem.engine import Engine
from minisiem.ingest import Pipeline
from minisiem.outputs import SQLiteStore
from minisiem.rules import Sources, load_rules
from minisiem.web import make_server

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def db(tmp_path_factory):
    path = tmp_path_factory.mktemp("web") / "siem.db"
    store = SQLiteStore(path)
    pipeline = Pipeline(Engine(load_rules(Sources(ROOT / "rules", ROOT / "lists", ROOT / "exceptions")), timezone.utc, [store]), store)
    for line in (ROOT / "samples" / "auth.log").read_text(encoding="utf-8").splitlines():
        pipeline.handle_line(line, "syslog")
    store.close()
    return path


def serve(db, password=None):
    server = make_server(db, "127.0.0.1", 0, password)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture(scope="module")
def base(db):
    server, url = serve(db)
    yield url
    server.shutdown()


def get(url, auth=None):
    req = urllib.request.Request(url)
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(req, timeout=5) as r:
        body = r.read()
        return json.loads(body) if r.headers["Content-Type"].startswith("application/json") else body


def test_index(base):
    assert b"Mini-SIEM" in get(base + "/")


def test_stats(base):
    s = get(base + "/api/stats")
    assert len(s["hourly"]) == 24
    assert s["alerts"] == sum(h["alerts"] for h in s["hourly"]) > 0
    assert s["levels"]["critical"] == 1
    assert s["top_ips"][0]["src_ip"] == "203.0.113.50"


def test_alert_filters_and_detail(base):
    crit = get(base + "/api/alerts?level=critical")
    assert crit["total"] == 1
    detail = get(f"{base}/api/alerts/{crit['items'][0]['id']}")
    assert detail["rule"]["type"] == "temporal"
    assert len(detail["events"]) == 2
    high_up = get(base + "/api/alerts?level=high")["total"]
    assert high_up > crit["total"]
    assert get(base + "/api/alerts?q=pepe")["total"] == 1
    assert get(base + "/api/alerts?q=100%25")["total"] == 0  # el % se escapa


def test_events_pagination_and_hosts(base):
    page = get(base + "/api/events?limit=5&offset=0")
    assert len(page["items"]) == 5 and page["total"] == 19
    fails = get(base + "/api/events?outcome=failure&host=srv01")
    assert fails["total"] > 0 and all(e["outcome"] == "failure" for e in fails["items"])
    assert get(base + "/api/hosts") == ["nas01", "srv01"]


def test_not_found(base):
    with pytest.raises(urllib.error.HTTPError) as exc:
        get(base + "/api/alerts/999999")
    assert exc.value.code == 404


def test_password(db):
    server, url = serve(db, password="s3creto")
    try:
        with pytest.raises(urllib.error.HTTPError) as exc:
            get(url + "/api/stats")
        assert exc.value.code == 401
        with pytest.raises(urllib.error.HTTPError):
            get(url + "/api/stats", auth="siem:malo")
        assert "hourly" in get(url + "/api/stats", auth="cualquiera:s3creto")
    finally:
        server.shutdown()
