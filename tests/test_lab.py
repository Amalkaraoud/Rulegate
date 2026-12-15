"""Lab files (Sysmon configuration, PowerShell scripts) and the P0 gate `lab-check`."""

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET

import pytest
from conftest import ROOT

from rulegate.__main__ import main
from rulegate.datasets import DatasetError
from rulegate.export import Pseudonymizer
from rulegate.lab import LabError, check_lab, load_host_record, pilot_manifest, render_lab
from rulegate.sizing import load_pilot_manifest

LAB = ROOT / "lab"
CONFIG = LAB / "sysmon" / "rulegate-lsass.xml"
SCRIPTS = sorted(LAB.glob("*.ps1"))
KEY = b"test-key-not-a-secret"
OTHER_EVENT_TYPES = {
    "ProcessCreate", "FileCreateTime", "NetworkConnect", "ProcessTerminate", "DriverLoad", "ImageLoad",
    "CreateRemoteThread", "RawAccessRead", "FileCreate", "RegistryEvent", "FileCreateStreamHash", "PipeEvent",
    "WmiEvent", "DnsQuery", "FileDelete", "ClipboardChange", "ProcessTampering", "FileDeleteDetected",
    "FileBlockExecutable", "FileBlockShredding", "FileExecutableDetected",
}


# --- Sysmon configuration ------------------------------------------------------------

def test_sysmon_config_logs_lsass_access_without_grantedaccess_filter():
    root = ET.parse(CONFIG).getroot()
    assert root.tag == "Sysmon" and root.get("schemaversion") == "4.90"
    filtering = root.find("EventFiltering")
    types = {child.tag: child for child in filtering}
    assert set(types) == OTHER_EVENT_TYPES | {"ProcessAccess"}
    access = types.pop("ProcessAccess")
    assert access.get("onmatch") == "include"
    assert [(c.tag, c.get("condition"), c.text) for c in access] == [("TargetImage", "end with", "\\lsass.exe")]
    for name, element in types.items():          # every other event type is switched off
        assert element.get("onmatch") == "include" and len(element) == 0, name
    assert not root.findall(".//GrantedAccess")
    assert not [e for e in root.iter() if e.get("onmatch") == "exclude"]


def test_sysmon_config_hash_is_pinned_and_never_converted():
    digest = hashlib.sha256(CONFIG.read_bytes()).hexdigest()
    assert digest in (LAB / "README.md").read_text(encoding="utf-8"), "update the pinned SHA-256 in lab/README.md"
    if shutil.which("git") and (ROOT / ".git").exists():  # a source archive has no Git metadata
        out = subprocess.run(["git", "check-attr", "text", "--", "lab/sysmon/rulegate-lsass.xml"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        assert out.strip().endswith("text: unset"), out  # no CRLF conversion on checkout


# --- PowerShell scripts ----------------------------------------------------------------

def test_lab_scripts_exist():
    assert [p.name for p in SCRIPTS] == ["check-host.ps1", "collect.ps1", "workload.ps1"]


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_lab_scripts_are_ascii(script):
    """Windows PowerShell 5.1 reads a script without BOM in the ANSI code page."""
    script.read_bytes().decode("ascii")


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_lab_scripts_use_no_offensive_tooling(script):
    text = script.read_text(encoding="ascii").lower()
    for word in ("procdump", "mimikatz", "minidump", "comsvcs", "sekurlsa", "rundll32", "-ma "):
        assert word not in text, word


@pytest.mark.skipif(shutil.which("powershell") is None, reason="Windows PowerShell not available")
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_lab_scripts_parse_in_windows_powershell(script):
    command = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
               "$env:RULEGATE_PS1, [ref]$null, [ref]$e); $e | ForEach-Object { $_.Message }; exit $e.Count")
    run = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                         env={**os.environ, "RULEGATE_PS1": str(script)}, capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stdout + run.stderr


@pytest.mark.skipif(shutil.which("powershell") is None, reason="Windows PowerShell not available")
def test_workload_dry_run_changes_nothing(tmp_path):
    work = tmp_path / "work"
    run = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                          str(LAB / "workload.ps1"), "-DryRun", "-WorkDir", str(work)],
                         capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stdout + run.stderr
    planned = re.findall(r"\tplan\t(\S+)", run.stdout)
    assert sorted(planned) == sorted(["task-manager", "process-explorer", "admin-queries", "document", "browse",
                                      "backup", "defender-quick-scan", "windows-update-search", "gpupdate"])
    assert not work.exists()


# --- lab-check -------------------------------------------------------------------------------

RULES = "a" * 64
CONFIG_SHA = "b" * 64
BINARY = "c" * 64


def record(computer, split):
    rec = {
        "record": "rulegate-host-check", "version": 1, "script": "rulegate-check-host/1",
        "checked_utc": "2027-01-03T10:00:00.000Z", "computer": computer,
        "machine_sid": f"S-1-5-21-100-200-{computer}", "part_of_domain": False, "split": split,
        "os": {"caption": "Windows 11", "build": "26300.10248"},
        "sysmon": {"service": "Sysmon64", "state": "Running", "version": "15.15", "binary_sha256": BINARY,
                   "rules_sha256": RULES, "config_dump": []},
        "config_file": {"name": "rulegate-lsass.xml", "sha256": CONFIG_SHA},
        "security_products": [{"name": "Windows Defender", "source": "SecurityCenter2"}],
        "checks": [{"name": "sysmon-service", "status": "pass", "detail": ""}],
    }
    return rec


def changed(rec, changes):
    """Apply {"field": v} or {"section__field": v} to a record."""
    for key, value in changes.items():
        section, _, field = key.partition("__")
        if field:
            rec[section][field] = value
        else:
            rec[section] = value
    return rec


def lab(**per_host):
    names = [("RG-LAB01", "dev"), ("RG-LAB02", "dev"), ("RG-LAB03", "test"), ("RG-LAB04", "test")]
    return [changed(record(n, s), per_host.get(n, {})) for n, s in names]


def write_records(folder, records):
    folder.mkdir(parents=True, exist_ok=True)
    for rec in records:
        (folder / f"{rec['computer']}.host.json").write_text(json.dumps(rec), encoding="utf-8")
    return folder


def test_four_consistent_hosts_pass_the_gate():
    p = Pseudonymizer(KEY)
    result = check_lab(lab(), p)
    assert result["ok"] and result["problems"] == [] and result["warnings"] == []
    assert [h["split"] for h in result["hosts"]] == ["dev", "dev", "test", "test"]
    assert {h["token"] for h in result["hosts"]} == {p.host(f"RG-LAB0{i}") for i in range(1, 5)}
    assert result["provenance"] == {"sysmon_version": "15.15", "sysmon_binary_sha256": BINARY,
                                    "sysmon_config_sha256": CONFIG_SHA, "sysmon_rules_sha256": RULES,
                                    "os_builds": ["26300.10248"], "key_id": p.key_id()}
    text = render_lab(result)
    assert "P0 gate: PASS" in text
    assert "rg-lab0" not in text.lower() and "S-1-5-21" not in text


def test_too_few_hosts_or_hosts_per_split_fail():
    three = check_lab(lab()[:3], Pseudonymizer(KEY))
    assert not three["ok"]
    assert any("3 host record(s)" in m for m in three["problems"])
    assert any("1 test host(s)" in m for m in three["problems"])
    lopsided = check_lab(lab(**{"RG-LAB03": {"split": "dev"}}), Pseudonymizer(KEY))
    assert any("1 test host(s)" in m for m in lopsided["problems"])


def test_two_hosts_with_one_name_fail():
    """Clones left with the same name would merge on (Computer, EventRecordID)."""
    result = check_lab(lab(**{"RG-LAB04": {"computer": "rg-lab03.corp.example"}}), Pseudonymizer(KEY))
    assert not result["ok"]
    assert any("2 records share the host name" in m and "merge" in m for m in result["problems"])


@pytest.mark.parametrize("change, label", [
    ({"sysmon__rules_sha256": "d" * 64}, "active Sysmon rules fingerprint differs"),
    ({"config_file__sha256": "e" * 64}, "configuration file SHA-256 differs"),
    ({"sysmon__version": "15.0"}, "Sysmon version differs"),
    ({"sysmon__binary_sha256": "f" * 64}, "Sysmon binary SHA-256 differs"),
    ({"sysmon__rules_sha256": None}, "active Sysmon rules fingerprint unknown"),
])
def test_sysmon_must_be_identical_everywhere(change, label):
    result = check_lab(lab(**{"RG-LAB02": change}), Pseudonymizer(KEY))
    assert not result["ok"]
    assert any(label in m for m in result["problems"]), result["problems"]


def test_failed_host_check_blocks_and_names_the_host():
    checks = [{"name": "sysmon-log", "status": "fail", "detail": "too small"}]
    p = Pseudonymizer(KEY)
    result = check_lab(lab(**{"RG-LAB03": {"checks": checks}}), p)
    assert not result["ok"]
    assert f"{p.host('RG-LAB03')}: failed host check(s): sysmon-log" in result["problems"]


def test_shared_machine_sid_and_missing_products_only_warn():
    result = check_lab(lab(**{"RG-LAB01": {"machine_sid": "S-1-5-21-9-9-9"},
                              "RG-LAB02": {"machine_sid": "S-1-5-21-9-9-9", "security_products": []}}),
                       Pseudonymizer(KEY))
    assert result["ok"]
    assert any("machine SID" in w for w in result["warnings"])
    assert any("no security product" in w for w in result["warnings"])


def test_one_product_unwrapped_by_convertto_json_is_read():
    result = check_lab(lab(**{"RG-LAB01": {"security_products": {"name": "Windows Defender"}}}), Pseudonymizer(KEY))
    assert result["ok"] and result["hosts"][0]["security_products"] == ["Windows Defender"]


@pytest.mark.parametrize("change, message", [
    ({"record": "something-else"}, "not a rulegate-host-check record"),
    ({"version": 2}, "unsupported record version"),
    ({"split": "train"}, "split must be one of"),
    ({"computer": " "}, "computer name missing"),
])
def test_invalid_records_are_refused(tmp_path, change, message):
    path = tmp_path / "x.host.json"
    path.write_text(json.dumps({**record("RG-LAB01", "dev"), **change}), encoding="utf-8")
    with pytest.raises(LabError, match=message):
        load_host_record(path)


def test_record_with_bom_is_read(tmp_path):
    path = tmp_path / "x.host.json"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(record("RG-LAB01", "dev")).encode("utf-8"))
    assert load_host_record(path)["computer"] == "RG-LAB01"


def written_placeholder(path):
    return path.read_text(encoding="utf-8").count('sha256: "fill-in-after-export"')


def test_pilot_manifest_fixes_the_split_and_waits_for_hashes(tmp_path):
    result = check_lab(lab(), Pseudonymizer(KEY))
    path = tmp_path / "pilot.yaml"
    path.write_text(pilot_manifest(result), encoding="utf-8")
    with pytest.raises(DatasetError, match="sha256 is not a 64-char hex digest"):
        load_pilot_manifest(path)             # `size` refuses it until the exports exist
    assert written_placeholder(path) == 4
    filled = path.read_text(encoding="utf-8").replace("fill-in-after-export", "0" * 64)
    path.write_text(filled, encoding="utf-8")
    hosts = load_pilot_manifest(path)
    assert [(h.host, h.split, h.path.name) for h in hosts] == \
           [(h["token"], h["split"], f"{h['token']}.jsonl") for h in result["hosts"]]
    assert "rg-lab0" not in filled.lower()
    failed = copy.deepcopy(result)
    failed["ok"] = False
    with pytest.raises(LabError):
        pilot_manifest(failed)


def test_lab_check_cli(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("RULEGATE_PSEUDO_KEY", raising=False)
    key = tmp_path / "campaign.key"
    key.write_bytes(KEY)
    good = write_records(tmp_path / "good", lab())
    pilot = tmp_path / "datasets" / "pilot.yaml"

    assert main(["lab-check", str(good)]) == 2                       # no key
    assert "campaign key" in capsys.readouterr().err
    assert main(["lab-check", str(good), "--key-file", str(key), "--write-pilot", str(pilot)]) == 0
    out = capsys.readouterr().out
    assert "P0 gate: PASS" in out and "rg-lab0" not in out.lower()
    written = pilot.read_text(encoding="utf-8")
    assert main(["lab-check", str(good / "*.host.json"), "--key-file", str(key), "--write-pilot", str(pilot)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert pilot.read_text(encoding="utf-8") == written                # the fixed split is never replaced

    bad = write_records(tmp_path / "bad", lab()[:3])
    other = tmp_path / "other.yaml"
    assert main(["lab-check", str(bad), "--key-file", str(key), "--write-pilot", str(other)]) == 1
    assert "P0 gate: FAIL" in capsys.readouterr().out and not other.exists()
    assert main(["lab-check", str(tmp_path / "empty-folder"), "--key-file", str(key)]) == 2
