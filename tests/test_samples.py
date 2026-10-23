"""Prueba de extremo a extremo: los logs de samples/ deben disparar las reglas de rules/."""

from datetime import timezone
from pathlib import Path

import pytest

from minisiem.engine import Engine
from minisiem.ingest import Pipeline
from minisiem.rules import Sources, load_rules

ROOT = Path(__file__).resolve().parent.parent
UTC = timezone.utc


@pytest.fixture(scope="module")
def ruleset():
    return load_rules(Sources(ROOT / "rules", ROOT / "lists", ROOT / "exceptions"))


def replay(ruleset, name, kind, host=None, tz=UTC):
    pipeline = Pipeline(Engine(ruleset, tz))
    text = (ROOT / "samples" / name).read_text(encoding="utf-8")
    chunks = [text] if kind == "winxml" else text.splitlines()
    alerts = []
    for chunk in chunks:
        alerts += pipeline.handle_line(chunk, kind, host)
    return [a["rule"]["title"] for a in alerts], alerts


def test_linux_auth_log(ruleset):
    titles, alerts = replay(ruleset, "auth.log", "syslog")
    assert "Fuerza bruta - muchos fallos desde la misma IP" in titles
    assert "Password spraying - muchos usuarios distintos desde la misma IP" in titles
    assert "Uso de sudo denegado" in titles
    assert "Usuario recién creado y convertido en administrador (Linux)" in titles
    assert titles.count("Usuario añadido a un grupo de administradores") == 1
    # solo el SSH de las 03:12 (el de las 09:02 está en horario)
    assert titles.count("Login exitoso fuera de horario") == 1
    bf = next(a for a in alerts if a["rule"]["title"].startswith("Fuerza bruta - muchos"))
    assert bf["group"]["source.ip"] == "203.0.113.50"


def test_nginx_access_log(ruleset):
    titles, _ = replay(ruleset, "nginx_access.log", "nginx", host="web01")
    assert "Fuerza bruta contra login web" in titles
    assert "Enumeración de rutas web (muchas URLs 404 distintas)" in titles
    assert titles.count("Ataque web en la URL (traversal, SQLi, XSS, RCE)") == 4
    assert titles.count("Escáner de vulnerabilidades (User-Agent)") == 1  # deduplicado


def test_windows_security_xml(ruleset):
    titles, _ = replay(ruleset, "windows_security.xml", "winxml")
    assert "Fuerza bruta - muchos fallos desde la misma IP" in titles
    assert "Usuario recién creado y convertido en administrador (Windows)" in titles
    assert "Registro de auditoría de Windows borrado" in titles
    # solo el RDP de las 01:30 UTC, no el logon de servicio de SYSTEM ni el de las 08:45
    assert titles.count("Login exitoso fuera de horario") == 1
