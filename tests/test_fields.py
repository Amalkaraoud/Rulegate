"""Field and log-source validation (audit point 8: a misspelt field used to be silent)."""

from pathlib import Path

import pytest
from conftest import ROOT
from sigma.collection import SigmaCollection

from rulegate.fields import check_rule_fields, schema_for


def rule(detection: str, logsource: str = "    category: process_access\n    product: windows\n"):
    text = ("title: t\nlogsource:\n" + logsource + "detection:\n" + detection)
    return SigmaCollection.from_yaml(text).rules[0]


def test_repository_rules_are_valid():
    for path in sorted((ROOT / "rules").rglob("*.yml")):
        report = check_rule_fields(SigmaCollection.from_yaml(path.read_text(encoding="utf-8")).rules[0])
        assert report.ok, (path, report.errors)
        assert report.event_id == 10


def test_typo_is_an_unknown_field():
    r = check_rule_fields(rule("    sel:\n        TargetImagee|endswith: '\\lsass.exe'\n    condition: sel\n"))
    assert not r.ok and r.unknown == ["TargetImagee"]
    assert "silently never match" in r.errors[0]
    assert r.as_dict()["ok"] is False


def test_sigmahq_source_command_line_is_not_in_the_sysmon_eid10_schema():
    """SigmaHQ proc_access_win_lsass_uncommon_access_flag (modified 2023-11-30) filters on
    SourceCommandLine, which Sysmon EID 10 does not carry: that filter can never apply."""
    r = check_rule_fields(rule("    sel:\n        TargetImage|endswith: '\\lsass.exe'\n"
                               "    filter:\n        SourceCommandLine|contains: 'WerFault'\n"
                               "    condition: sel and not filter\n"))
    assert r.unknown == ["SourceCommandLine"]


def test_case_mismatch_is_a_note_and_extra_fields_are_allowed():
    r = check_rule_fields(rule("    sel:\n        grantedaccess: '0x1010'\n        Custom_Tag: x\n"
                               "    condition: sel\n"), extra_fields=["Custom_Tag"])
    assert r.ok
    assert r.case_mismatch == [{"field": "grantedaccess", "schema": "GrantedAccess"}]
    assert r.fields == ["grantedaccess", "Custom_Tag"]


def test_envelope_fields_are_allowed():
    assert check_rule_fields(rule("    sel:\n        Computer: a\n        EventID: 10\n    condition: sel\n")).ok


def test_keyword_detection_is_an_error():
    r = check_rule_fields(rule("    keywords:\n        - mimikatz\n    condition: keywords\n"))
    assert not r.ok and r.keyword_detections == ["keywords"]


@pytest.mark.parametrize("logsource, ok", [
    ("    category: process_creation\n    product: windows\n", True),
    ("    category: process_access\n    product: windows\n    service: sysmon\n", True),
    ("    category: process_access\n    product: windows\n    service: security\n", False),
    ("    category: dns_query\n    product: windows\n", False),
    ("    category: process_access\n    product: linux\n", False),
])
def test_log_sources(logsource, ok):
    detection = "    sel:\n        Image|endswith: '\\x.exe'\n    condition: sel\n"
    if "process_access" in logsource:
        detection = "    sel:\n        TargetImage|endswith: '\\x.exe'\n    condition: sel\n"
    r = check_rule_fields(rule(detection, logsource))
    assert r.ok is ok
    if not ok:
        assert r.errors[0].startswith("unsupported log source") and r.event_id is None


def test_schema_lookup():
    assert schema_for(rule("    sel:\n        TargetImage: x\n    condition: sel\n"))[0] == 10
    assert Path(__file__).exists()
