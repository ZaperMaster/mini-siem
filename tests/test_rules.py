from datetime import datetime, timedelta, timezone

import pytest
import yaml

from minisiem.engine import Engine
from minisiem.rules import RuleError, RuleSet, build_correlation, build_rule

UTC = timezone.utc
T0 = datetime(2026, 10, 21, 12, 0, tzinfo=UTC)


def rule(text):
    return build_rule(yaml.safe_load(text))


def ev(**kw):
    base = {"@timestamp": T0, "log.product": "linux"}
    base.update({k.replace("__", "."): v for k, v in kw.items()})
    return base


@pytest.mark.parametrize("value,expected", [
    ("/usr/bin/bash", True), ("/USR/BIN/BASH", True), ("/bin/sh", False), (None, False)])
def test_endswith_case_insensitive(value, expected):
    r = rule("""
title: t
detection:
  sel:
    process.command_line|endswith: bash
  condition: sel
""")
    assert r.matches(ev(process__command_line=value)) is expected


def test_wildcards_lists_and_not():
    r = rule("""
title: t
detection:
  sel:
    user.name:
      - adm*
      - r??t
  filter:
    source.ip|cidr: 192.168.0.0/16
  condition: sel and not filter
""")
    assert r.matches(ev(user__name="administrator", source__ip="8.8.8.8"))
    assert r.matches(ev(user__name="ROOT", source__ip="1.1.1.1"))
    assert not r.matches(ev(user__name="root", source__ip="192.168.1.4"))
    assert not r.matches(ev(user__name="rooot", source__ip="1.1.1.1"))


def test_all_modifier_numeric_and_one_of():
    r = rule("""
title: t
detection:
  sel_a:
    msg|contains|all: [foo, bar]
  sel_b:
    hour|gte: 22
  condition: 1 of sel_*
""")
    assert r.matches(ev(msg="xx bar yy foo"))
    assert not r.matches(ev(msg="only foo"))
    assert r.matches(ev(hour=23))
    assert not r.matches(ev(hour="7"))


def test_null_regex_keywords_and_parens():
    r = rule("""
title: t
detection:
  sin_usuario:
    user.name: null
  sqli:
    q|re|i: union\\s+select
  kw:
    - "segfault"
  condition: (sin_usuario and sqli) or kw
""")
    assert r.matches(ev(q="1 UNION  SELECT"))
    assert not r.matches(ev(q="1 UNION SELECT", user__name="bob"))
    assert r.matches(ev(log__original="kernel: app segfault at 0"))


def test_logsource_product_filter():
    r = rule("""
title: t
logsource: {product: windows}
detection:
  sel: {EventID: 1102}
  condition: sel
""")
    assert r.matches(ev(log__product="windows", EventID=1102))
    assert not r.matches(ev(EventID=1102))


def test_bad_rules_raise():
    with pytest.raises(RuleError):
        rule("title: t\ndetection:\n  sel: {a|base64offset: x}\n  condition: sel\n")
    with pytest.raises(RuleError):
        rule("title: t\ndetection:\n  sel: {a: 1}\n  condition: sel and nope\n")


BASE = """
title: fallo
name: fail
detection:
  sel: {event.outcome: failure}
  condition: sel
"""


def engine_with(corr_text, dedup=600):
    rs = RuleSet([rule(BASE)], [build_correlation(yaml.safe_load(corr_text))])
    return Engine(rs, UTC, dedup_seconds=dedup)


def test_event_count_window_and_reset():
    eng = engine_with("""
title: bf
correlation: {type: event_count, rules: [fail], group-by: [source.ip], timespan: 1m,
              condition: {gte: 3}}
""")
    fire = lambda t, ip="1.1.1.1": eng.process(ev(**{"@timestamp": T0 + timedelta(seconds=t)},
                                                  event__outcome="failure", source__ip=ip))
    assert fire(0) == [] and fire(10) == []
    assert fire(20, ip="2.2.2.2") == []          # otra IP, otra ventana
    assert fire(90) == []                         # 0 y 10 ya caducaron
    assert fire(100) == []
    alerts = fire(110)
    assert len(alerts) == 1 and alerts[0]["count"] == 3
    assert fire(115) == []                        # la ventana se reinicia tras alertar


def test_value_count():
    eng = engine_with("""
title: spray
correlation: {type: value_count, rules: [fail], group-by: [source.ip], timespan: 10m,
              condition: {field: user.name, gte: 3}}
""")
    users = ["a", "a", "b", "a", "c"]
    results = [eng.process(ev(event__outcome="failure", source__ip="9.9.9.9", user__name=u))
               for u in users]
    assert [len(r) for r in results] == [0, 0, 0, 0, 1]


def test_referenced_rule_is_suppressed_unless_generate():
    eng = engine_with("""
title: bf
correlation: {type: event_count, rules: [fail], timespan: 1m, condition: {gte: 99}}
""")
    assert eng.process(ev(event__outcome="failure")) == []
    eng = engine_with("""
title: bf
correlation: {type: event_count, rules: [fail], timespan: 1m, condition: {gte: 99}, generate: true}
""")
    assert len(eng.process(ev(event__outcome="failure"))) == 1


def test_dedup_window():
    eng = Engine(RuleSet([rule(BASE)], []), UTC, dedup_seconds=60)
    at = lambda s: eng.process(ev(**{"@timestamp": T0 + timedelta(seconds=s)},
                                  event__outcome="failure", source__ip="1.1.1.1"))
    assert len(at(0)) == 1
    assert at(30) == []
    assert len(at(61)) == 1
    assert eng.deduplicated == 1


def test_sigma_transform_modifiers():
    import base64
    from minisiem.rules import compile_field
    wd = compile_field("CommandLine|windash|contains|all", ["-nop", "-w hidden"])
    assert wd({"CommandLine": "powershell /nop /w hidden"}) and wd({"CommandLine": "pwsh –nop -w hidden"})
    assert not wd({"CommandLine": "powershell -nop"})            # all: hacen falta los dos
    b64 = compile_field("CommandLine|base64offset|contains", "IEX(")
    for pre in (b"", b"a", b"ab"):
        assert b64({"CommandLine": base64.b64encode(pre + b"IEX(x)").decode()})
    wide = compile_field("CommandLine|utf16le|base64offset|contains", "Invoke-Mimikatz")
    assert wide({"CommandLine": base64.b64encode("x; Invoke-Mimikatz".encode("utf-16-le")).decode()})
    assert compile_field("a|base64", "hola")({"a": "aG9sYQ=="})
    assert compile_field("a|fieldref", "b")({"a": "X", "b": "x"})
    assert not compile_field("a|fieldref", "b")({"a": "X"})
    assert compile_field("a|re|i|m", "^fin$")({"a": "uno\nFIN"})
    with pytest.raises(RuleError):
        compile_field("a|base64offset", "x")                       # sin contains no tiene sentido
