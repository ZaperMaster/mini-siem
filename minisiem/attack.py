"""Mapa de cobertura MITRE ATT&CK a partir de las etiquetas de las reglas.

Las reglas Sigma llevan etiquetas como `attack.credential_access` (táctica) y
`attack.t1110.001` (técnica). Aquí se cruzan para ver, por táctica, qué técnicas
cubren tus reglas activas y cuáles han generado alertas recientemente.

No se incluye la base de datos de ATT&CK: las técnicas se muestran por su ID con
enlace a attack.mitre.org. Las tácticas se ordenan como en la matriz Enterprise;
las que no se reconozcan (versiones nuevas de ATT&CK) se añaden al final con su nombre.
"""

from __future__ import annotations

import re
from collections import defaultdict

# orden de la matriz Enterprise; se aceptan guiones o guiones bajos
TACTICS = [
    ("reconnaissance", "Reconocimiento"), ("resource_development", "Desarrollo de recursos"),
    ("initial_access", "Acceso inicial"), ("execution", "Ejecución"), ("persistence", "Persistencia"),
    ("privilege_escalation", "Escalada de privilegios"), ("defense_evasion", "Evasión de defensas"),
    # tácticas de versiones recientes de ATT&CK que ya usan las reglas de SigmaHQ
    ("stealth", "Sigilo"), ("defense_impairment", "Debilitamiento de defensas"),
    ("credential_access", "Acceso a credenciales"), ("discovery", "Descubrimiento"),
    ("lateral_movement", "Movimiento lateral"), ("collection", "Recolección"),
    ("command_and_control", "Mando y control"), ("exfiltration", "Exfiltración"), ("impact", "Impacto"),
]
_TECH = re.compile(r"^attack\.(t\d{4})(?:\.(\d{3}))?$", re.I)


def _slug(tag: str) -> str | None:
    t = tag.lower()
    if not t.startswith("attack.") or _TECH.match(t) or re.match(r"^attack\.(g|s|m|ds)\d{4}$", t):
        return None   # técnicas, grupos, software, mitigaciones...
    return t[len("attack."):].replace("-", "_")


def coverage(rules, hits: dict[str, int] | None = None, catalog: dict | None = None) -> dict:
    """`rules`: objetos con id, title, level, tags y `enabled`. `hits`: alertas por id de regla.
    `catalog` (minisiem attack-update): nombres y técnicas que ninguna regla cubre."""
    catalog = catalog or {}
    hits = hits or {}
    known = dict(TACTICS)
    tech: dict[str, dict] = {}
    by_tactic: dict[str, set] = defaultdict(set)
    untagged = 0
    for r in rules:
        tags = [str(t) for t in (r.tags or [])]
        techs = []
        for t in tags:
            m = _TECH.match(t)
            if m:
                techs.append(m[1].upper() + (f".{m[2]}" if m[2] else ""))
        tactics = {s for t in tags if (s := _slug(t))}
        if not techs and not tactics:
            untagged += 1
            continue
        for tid in techs or [None]:
            if tid is None:
                continue
            entry = tech.setdefault(tid, {"id": tid, "rules": [], "active": 0, "alerts": 0, "tactics": set()})
            entry["rules"].append({"id": r.id, "title": r.title, "level": r.level, "enabled": r.enabled})
            entry["active"] += bool(r.enabled)
            entry["alerts"] += hits.get(r.id, 0)
            entry["tactics"] |= tactics
            for ta in tactics or {"sin_tactica"}:
                by_tactic[ta].add(tid)
    missing = 0
    for tid, info in catalog.items():
        if tid not in tech:
            missing += 1
            tech[tid] = {"id": tid, "rules": [], "active": 0, "alerts": 0, "tactics": set(info["tactics"])}
            for ta in info["tactics"]:
                by_tactic[ta].add(tid)
    for tid, e in tech.items():
        e["name"] = (catalog.get(tid) or {}).get("name")
    order = [s for s, _ in TACTICS] + sorted(set(by_tactic) - set(known) - {"sin_tactica"}) + \
        (["sin_tactica"] if "sin_tactica" in by_tactic else [])
    columns = []
    for slug in order:
        ids = sorted(by_tactic.get(slug, ()), key=lambda t: (-tech[t]["active"], t))
        columns.append({
            "tactic": slug,
            "name": known.get(slug, "Sin táctica" if slug == "sin_tactica" else slug.replace("_", " ").capitalize()),
            "techniques": [{**{k: v for k, v in tech[t].items() if k != "tactics"},
                            "url": "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"}
                           for t in ids],
        })
    covered = {t for t, e in tech.items() if e["active"]}
    return {"columns": columns, "techniques": len(tech), "covered": len(covered),
            "disabled_only": len(tech) - len(covered) - missing, "missing": missing,
            "catalog": bool(catalog),
            "parents_covered": len({t.split(".")[0] for t in covered}),
            "with_alerts": sum(1 for e in tech.values() if e["alerts"]), "untagged_rules": untagged}
