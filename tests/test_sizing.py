"""Pilot sizing on synthetic pilot exports."""

import hashlib
import json

import pytest
import yaml

import rulegate.engine
from rulegate.__main__ import main
from rulegate.benign import load_benign_manifest
from rulegate.sizing import load_pilot_manifest, render_sizing, size_pilot, sizing_exit_code

from benign_factory import DEFENDER, config, lsass_event
from conftest import ROOT


def host_events(host, eligible, with_control=False):
    events = [lsass_event(i + 1, host) for i in range(eligible)]
    if with_control and events:
        events[0] = lsass_event(1, host, source=DEFENDER)
    noise = [lsass_event(10_000 + i, host, EventID=1) for i in range(25)]   # never counted
    dups = [dict(e) for e in events[:3]]                                   # removed
    return events + noise + dups


def write_pilot(tmp_path, hosts):
    """hosts: (name, split, hours, eligible) tuples."""
    data = tmp_path / "pilot"
    data.mkdir(parents=True)
    control_host = next((name for name, _, _, eligible in hosts if eligible), None)
    entries = []
    for name, split, hours, eligible in hosts:
        f = data / f"{name}.jsonl"
        events = host_events(name, eligible, with_control=name == control_host)
        f.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        entries.append({"host": name, "split": split, "file": f.name, "hours": hours,
                        "sha256": hashlib.sha256(f.read_bytes()).hexdigest()})
    manifest = tmp_path / "pilot.yaml"
    manifest.write_text(yaml.safe_dump({"data_dir": str(data), "hosts": entries}), encoding="utf-8")
    return manifest


STANDARD = [("host-a", "dev", 24, 600), ("host-b", "dev", 24, 400),
            ("host-c", "test", 12, 200), ("host-d", "test", 24, 400)]


def test_duration_from_pilot_rates(tmp_path):
    result = size_pilot(config(None, tmp_path, tmp_path), write_pilot(tmp_path, STANDARD))
    rates = {h["host"]: h["rate_per_24h"] for h in result["hosts"]}
    assert rates == {"host-a": 600, "host-b": 400, "host-c": 400, "host-d": 400}  # 12 h scaled to 24 h
    assert result["R_dev"] == 1000 and result["R_test"] == 800
    assert result["days"] == 23          # max(7, ceil(1.2 x 15000 / 800)) = ceil(22.5)
    assert result["valid"], result["invalid_reasons"]
    assert sizing_exit_code(result) == 0
    assert "= 23 days" in render_sizing(result)


@pytest.mark.parametrize("split, names", [("dev", "host-a, host-b"), ("test", "host-c, host-d")])
def test_zero_rate_makes_duration_undetermined_and_names_group(tmp_path, split, names):
    hosts = [(n, s, h, 0 if s == split else e) for n, s, h, e in STANDARD]
    result = size_pilot(config(None, tmp_path, tmp_path), write_pilot(tmp_path, hosts))
    assert result["days"] is None
    assert result[f"R_{split}"] == 0
    assert result["undetermined"] == [f"R_{split} = 0 (no eligible event on {split} hosts: {names})"]
    text = render_sizing(result)
    assert f"Duration cannot be determined: R_{split} = 0 (no eligible event on {split} hosts: {names})" in text
    assert sizing_exit_code(result) == 1


def test_both_groups_at_zero_are_both_named(tmp_path):
    hosts = [(n, s, h, 0) for n, s, h, _ in STANDARD]
    result = size_pilot(config(None, tmp_path, tmp_path), write_pilot(tmp_path, hosts))
    assert result["undetermined"] == ["R_dev = 0 (no eligible event on dev hosts: host-a, host-b)",
                                      "R_test = 0 (no eligible event on test hosts: host-c, host-d)"]


def test_missing_group_is_undetermined(tmp_path):
    hosts = [("host-a", "dev", 24, 500), ("host-b", "dev", 24, 500)]
    result = size_pilot(config(None, tmp_path, tmp_path), write_pilot(tmp_path, hosts))
    assert result["undetermined"] == ["no test host in the pilot"]
    assert sizing_exit_code(result) == 1


def test_minimum_and_maximum_duration(tmp_path):
    cfg = config(None, tmp_path, tmp_path)
    fast = [("a", "dev", 24, 5000), ("b", "dev", 24, 5000), ("c", "test", 24, 5000), ("d", "test", 24, 5000)]
    assert size_pilot(cfg, write_pilot(tmp_path / "fast", fast))["days"] == 7   # ceil(18000/10000)=2 -> 7
    slow = [("a", "dev", 24, 200), ("b", "dev", 24, 200), ("c", "test", 24, 100), ("d", "test", 24, 100)]
    result = size_pilot(cfg, write_pilot(tmp_path / "slow", slow))
    assert result["days"] == 90 and result["too_long"]        # ceil(18000 / 200)
    assert "add dev or test hosts" in render_sizing(result)


def test_pilot_validity_checks(tmp_path):
    hosts = [("host-a", "dev", 24, 500), ("host-b", "dev", 24, 500),
             ("host-c", "test", 24, 900), ("host-d", "test", 24, 100)]
    result = size_pilot(config(None, tmp_path, tmp_path), write_pilot(tmp_path, hosts))
    assert not result["valid"]
    assert any("test host host-c provides 90.0% of R_test" in r for r in result["invalid_reasons"])
    assert sizing_exit_code(result) == 1


def test_events_named_after_another_host_are_not_counted(tmp_path):
    """A clone inherits the Sysmon log of its source. In the short lab collection, each test
    host's export began with the dev source host's history (its name, its record ids): those
    events are not the test host's and must not raise its rate, whatever their record ids."""
    manifest = write_pilot(tmp_path, STANDARD)
    f = tmp_path / "pilot" / "host-d.jsonl"
    inherited = [lsass_event(i + 1, "host-a") for i in range(300)]          # dev host's history
    renamed = [lsass_event(20_000 + i, "HOST-D.lab.example") for i in range(2)]  # same host, other spelling
    f.write_text("".join(json.dumps(e) + "\n" for e in inherited + renamed) + f.read_text(encoding="utf-8"),
                 encoding="utf-8")
    doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    next(h for h in doc["hosts"] if h["host"] == "host-d")["sha256"] = hashlib.sha256(f.read_bytes()).hexdigest()
    manifest.write_text(yaml.safe_dump(doc), encoding="utf-8")

    result = size_pilot(config(None, tmp_path, tmp_path), manifest)
    d = next(h for h in result["hosts"] if h["host"] == "host-d")
    assert d["eligible"] == 402 and d["other_host"] == 300 and d["other_hosts"] == ["host-a"]
    assert result["R_test"] == 802
    assert "host-d: 300 event(s) named after another host (host-a) not counted" in render_sizing(result)


def test_sizing_never_runs_rules(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("the size command must not match rules on pilot data")
    for name in ("load_events", "run_rule", "run_query", "convert_rule"):
        monkeypatch.setattr(rulegate.engine, name, forbidden)
    result = size_pilot(config(None, tmp_path, tmp_path), write_pilot(tmp_path, STANDARD))
    assert result["days"] == 23


def test_size_cli_exit_codes(tmp_path, capsys):
    cfg_path = tmp_path / "rulegate.yaml"
    cfg_path.write_text(yaml.safe_dump(config(None, tmp_path, tmp_path)), encoding="utf-8")
    assert main(["--config", str(cfg_path), "size", "--pilot", str(write_pilot(tmp_path, STANDARD))]) == 0
    assert "= 23 days" in capsys.readouterr().out


def test_example_manifests_parse():
    assert len(load_pilot_manifest(ROOT / "datasets" / "benign" / "pilot.example.yaml")) == 4
    splits = {d.split for d in load_benign_manifest(ROOT / "datasets" / "benign" / "manifest.example.yaml")}
    assert splits == {"dev", "test"}
