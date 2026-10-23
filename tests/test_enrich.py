import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from mmdb_writer import write_mmdb  # noqa: E402

from minisiem.engine import Engine  # noqa: E402
from minisiem.enrich import (Enricher, EnrichmentManager, GeoIP, IPSet, ThreatIntel, Feed,  # noqa: E402
                             ip_type, load_assets, parse_feed, update_feeds)
from minisiem.ingest import Pipeline  # noqa: E402
from minisiem.mmdb import InvalidDatabaseError, Reader  # noqa: E402
from minisiem.rules import Sources, load_rules  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc

CITY = {
    "1.2.3.0/24": {"country": {"iso_code": "AU", "names": {"en": "Australia", "es": "Australia"}},
                   "city": {"names": {"en": "Sydney"}}, "location": {"latitude": -33.5, "longitude": 151.25},
                   "flags": [True, False], "big": 2 ** 40, "neg": -7},
    "81.33.0.0/16": {"country": {"iso_code": "ES", "names": {"en": "Spain", "es": "España"}}},
    "2001:db8::/32": {"country": {"iso_code": "DE", "names": {"en": "Germany"}}},
}
ASN = {"1.2.3.0/24": {"autonomous_system_number": 13335, "autonomous_system_organization": "Cloudflare"}}


@pytest.mark.parametrize("record_size", [24, 28, 32])
@pytest.mark.parametrize("pointers", [True, False])
def test_mmdb_reader_roundtrip(tmp_path, record_size, pointers):
    path = tmp_path / "t.mmdb"
    write_mmdb(path, CITY, record_size=record_size, use_pointers=pointers)
    r = Reader(path)
    assert r.metadata["node_count"] > 0 and r.database_type == "Test-DB"
    rec = r.get("1.2.3.4")
    assert rec["country"]["iso_code"] == "AU" and rec["city"]["names"]["en"] == "Sydney"
    assert rec["location"] == {"latitude": -33.5, "longitude": 151.25}
    assert rec["flags"] == [True, False] and rec["big"] == 2 ** 40 and rec["neg"] == -7
    assert r.get("81.33.200.1")["country"]["names"]["es"] == "España"
    assert r.get("2001:db8::1")["country"]["iso_code"] == "DE"
    assert r.get("8.8.8.8") is None and r.get("2001:db9::1") is None
    r.close()


def test_mmdb_ipv4_only_tree(tmp_path):
    path = tmp_path / "v4.mmdb"
    write_mmdb(path, {"10.0.0.0/8": {"x": "y"}}, ip_version=4)
    r = Reader(path)
    assert r.get("10.1.2.3") == {"x": "y"} and r.get("11.0.0.1") is None and r.get("::1") is None


def test_mmdb_rejects_garbage(tmp_path):
    (tmp_path / "bad.mmdb").write_bytes(b"hola" * 100)
    with pytest.raises(InvalidDatabaseError):
        Reader(tmp_path / "bad.mmdb")


def test_country_names_are_readable():
    from minisiem.enrich import _country_name
    assert _country_name("RU", {"es": "Rusia, (la) Federación de"}) == "Rusia"
    assert _country_name("SD", {"es": "Sudán (el)"}) == "Sudán"
    assert _country_name("XX", {"en": "Somewhere"}) == "Somewhere"
    assert _country_name("XX", {}) is None


def test_geoip_merges_country_and_asn(tmp_path):
    write_mmdb(tmp_path / "c.mmdb", CITY)
    write_mmdb(tmp_path / "a.mmdb", ASN)
    g = GeoIP([tmp_path / "c.mmdb", tmp_path / "a.mmdb", tmp_path / "no-existe.mmdb"])
    assert len(g.readers) == 2
    assert g.lookup("1.2.3.9") == {
        "source.geo.country_iso_code": "AU", "source.geo.country_name": "Australia",
        "source.geo.city_name": "Sydney", "source.as.number": 13335,
        "source.geo.location.lat": -33.5, "source.geo.location.lon": 151.25,
        "source.as.organization.name": "Cloudflare"}
    assert g.lookup("81.33.1.1")["source.geo.country_name"] == "España"   # prefiere el nombre en español


# --- IPs, listas e inventario ------------------------------------------------------------------

def test_ip_type():
    assert [ip_type(x) for x in ("192.168.1.1", "8.8.8.8", "127.0.0.1", "fe80::1", "::ffff:10.0.0.1",
                                 "224.0.0.1", "203.0.113.5", "100.64.1.1", "fd00::1", "nope", None)] == [
        "private", "public", "loopback", "link_local", "private", "multicast", "reserved",
        "private", "private", None, None]


def test_ipset_and_feed_parsing():
    text = "# comentario\n1.2.3.4\n10.0.0.0/8 ; SBL123\n2001:db8::/32\nbasura\n5.6.7.8,extra\n"
    tokens = parse_feed(text)
    assert tokens == ["1.2.3.4", "10.0.0.0/8", "2001:db8::/32", "5.6.7.8"]
    s = IPSet()
    for t in tokens:
        s.add(t)
    assert "1.2.3.4" in s and "10.200.0.1" in s and "2001:db8:1::5" in s and "5.6.7.8" in s
    assert "1.2.3.5" not in s and "11.0.0.1" not in s and "::ffff:10.1.1.1" in s and "x" not in s


def test_update_feeds_only_replaces_with_valid_content(tmp_path, monkeypatch):
    f = Feed("x", tmp_path / "x.txt", "http://ejemplo/lista")
    f.path.write_text("9.9.9.9\n")

    class Resp:
        def __init__(self, body): self.body = body
        def read(self, n=-1): return self.body
        def __enter__(self): return self
        def __exit__(self, *a): pass

    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout: Resp(b"<html>error</html>"))
    assert update_feeds([f])[0][1] is False and f.path.read_text() == "9.9.9.9\n"
    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout: Resp(b"1.1.1.1\n2.2.2.0/24\n"))
    assert update_feeds([f])[0] == ("x", True, "2 entradas")
    assert "2.2.2.9" in ThreatIntel([f]).sets["x"]


def test_assets_loading_and_validation(tmp_path):
    p = tmp_path / "a.yml"
    p.write_text("- name: nas\n  ips: [192.168.1.35]\n  criticality: critical\n"
                 "- name: web\n  hosts: ['web-*']\n", encoding="utf-8")
    assets = load_assets(p)
    assert [a.name for a in assets] == ["nas", "web"] and assets[1].criticality == "medium"
    p.write_text("- name: x\n  criticality: urgente\n", encoding="utf-8")
    with pytest.raises(ValueError, match="criticality"):
        load_assets(p)
    p.write_text("- name: x\n  ips: [no-es-ip]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="IP no válida"):
        load_assets(p)


def make_enricher(tmp_path):
    write_mmdb(tmp_path / "c.mmdb", CITY)
    (tmp_path / "bad.txt").write_text("1.2.3.0/24\n")
    (tmp_path / "a.yml").write_text(
        "- name: nas01\n  ips: [192.168.1.35]\n  criticality: critical\n  role: nas\n"
        "- name: web\n  hosts: ['web*']\n  criticality: low\n", encoding="utf-8")
    return Enricher(GeoIP([tmp_path / "c.mmdb"]), ThreatIntel([Feed("mala", tmp_path / "bad.txt")]),
                    load_assets(tmp_path / "a.yml"))


def test_enricher_apply(tmp_path):
    e = make_enricher(tmp_path)
    ev = e.apply({"source.ip": "1.2.3.4", "host.name": "NAS01"})
    assert ev["source.ip_type"] == "public" and ev["source.geo.country_iso_code"] == "AU"
    assert ev["threat.matched"] is True and ev["threat.feeds"] == ["mala"]
    assert ev["host.known"] is True and ev["host.criticality"] == "critical" and ev["host.role"] == "nas"
    ev = e.apply({"source.ip": "192.168.1.35", "host.name": "desconocido"})
    assert ev["source.ip_type"] == "private" and "source.geo.country_iso_code" not in ev
    assert ev["source.asset.name"] == "nas01" and ev["host.known"] is False
    assert e.apply({"host.name": "web-02"})["host.criticality"] == "low"


def test_alert_level_adjust(tmp_path):
    e = make_enricher(tmp_path)
    a = {"rule": {"level": "high"}, "events": [{"host.criticality": "critical"}]}
    e.adjust_alert(a)
    assert a["rule"] == {"level": "critical", "base_level": "high"}
    a = {"rule": {"level": "critical"}, "events": [{"host.criticality": "critical"}]}
    e.adjust_alert(a)
    assert a["rule"] == {"level": "critical"}                          # no pasa de crítico
    a = {"rule": {"level": "low"}, "events": [{"host.criticality": "low"}]}
    e.adjust_alert(a)
    assert a["rule"] == {"level": "low"}                               # nunca baja de low
    a = {"rule": {"level": "medium"}, "events": [{"host.criticality": "low"}]}
    e.adjust_alert(a)
    assert a["rule"]["level"] == "low" and "criticidad low" in a["level_reason"]


def test_threat_rules_fire_end_to_end(tmp_path):
    e = make_enricher(tmp_path)
    rs = load_rules(Sources(ROOT / "rules", ROOT / "lists", ROOT / "exceptions"))
    eng = Engine(rs, UTC)
    eng.alert_hooks.append(e.adjust_alert)
    pipe = Pipeline(eng, enrich=e.apply)
    alerts = pipe.handle_line("Oct 21 03:00:00 nas01 sshd[1]: Accepted password for root from 1.2.3.4"
                              " port 22 ssh2", "syslog",
                              now=None) if False else pipe.handle_line(
        "2026-10-21T12:00:00Z nas01 sshd[1]: Accepted password for root from 1.2.3.4 port 22 ssh2", "syslog")
    titles = {a["rule"]["title"]: a for a in alerts}
    hit = titles["Login correcto desde IP en lista de amenazas"]
    assert hit["rule"]["level"] == "critical" and "amenaza=mala" in hit["summary"] and "país=AU" in hit["summary"]
    # medium + equipo crítico -> high
    assert titles["Actividad con IP en lista de amenazas"]["rule"]["level"] == "high"


def test_enrichment_manager_hot_reload(tmp_path):
    (tmp_path / "assets.yml").write_text("- name: a\n", encoding="utf-8")
    cfg = {"assets_file": str(tmp_path / "assets.yml"), "intel_dir": str(tmp_path), "enrichment": {}}
    m = EnrichmentManager(cfg)
    assert len(m.enricher.assets) == 1 and not m.reload_if_changed()
    time.sleep(0.01)
    (tmp_path / "assets.yml").write_text("- name: a\n- name: b\n", encoding="utf-8")
    os.utime(tmp_path / "assets.yml", None)
    assert m.reload_if_changed() and len(m.enricher.assets) == 2
    (tmp_path / "assets.yml").write_text("- name: a\n  criticality: rara\n", encoding="utf-8")
    assert not m.reload_if_changed() and m.last_error and len(m.enricher.assets) == 2


REAL = ROOT / "geoip"


@pytest.mark.skipif(not (REAL / "dbip-country-lite.mmdb").exists(), reason="sin bases DB-IP reales en geoip/")
def test_real_dbip_databases():
    """Comprobación con las bases reales de DB-IP (si están descargadas)."""
    g = GeoIP([REAL / "dbip-country-lite.mmdb", REAL / "dbip-asn-lite.mmdb"])
    assert g.lookup("8.8.8.8")["source.as.organization.name"] == "Google LLC"
    assert g.lookup("81.33.0.1")["source.geo.country_iso_code"] == "ES"
    assert g.lookup("1.1.1.1")["source.as.number"] == 13335
    assert "(los)" not in g.lookup("8.8.8.8")["source.geo.country_name"]
    assert g.lookup("2001:4860:4860::8888")["source.as.number"] == 15169
    assert g.lookup("192.168.1.1") == {}
