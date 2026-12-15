"""v0.3.1: data shared between the tuning part and the verdict part is refused.

v0.3.0 had no such check: the repository manifests happened to be disjoint, but a
manifest edit could put one file, cluster or benign host in both parts without notice.
"""

import pytest
import yaml
from benign_factory import benign_events, config, write_corpus, write_rule
from conftest import ROOT

from rulegate.benign import load_corpus
from rulegate.cli import UsageError, _load_cfg
from rulegate.corpora import check_benign_splits
from rulegate.datasets import DatasetError, check_disjoint_splits, load_manifest
from rulegate.evaluate import attack_scenarios, config_problems, rule_files
from rulegate.gate import all_scenarios, load_benign_corpora

SHA_A, SHA_B = "a" * 64, "b" * 64


def _attack_manifest(tmp_path, entries, name="attack.yaml"):
    scenarios = [{"id": ident, "file": f"{ident}.zip", "sha256": sha, "split": split, "source_type": "synthetic",
                  "technique": "T1003.001", "expected": [{"TargetImage|endswith": "\\lsass.exe"}], **extra}
                 for ident, sha, split, extra in entries]
    path = tmp_path / name
    path.write_text(yaml.safe_dump({"base_url": "https://example.org/", "scenarios": scenarios}), encoding="utf-8")
    return str(path)


def test_repository_manifests_are_disjoint():
    cfg = yaml.safe_load((ROOT / "rulegate.yaml").read_text(encoding="utf-8"))
    cfg["manifests"] = [str(ROOT / m) for m in cfg["manifests"]]
    cfg["benign"]["public_manifests"] = [str(ROOT / m) for m in cfg["benign"]["public_manifests"]]
    assert {s.split for s in all_scenarios(cfg)} == {"dev", "heldout"}
    check_benign_splits(cfg)


@pytest.mark.parametrize(("entries", "message"), [
    ([("d1", SHA_A, "dev", {}), ("h1", SHA_A, "heldout", {})], r"attack data file .*sha256 aaaaaaaaaaaa \(d1, h1\)"),
    ([("d1", SHA_A, "dev", {"cluster": "c"}), ("h1", SHA_B, "heldout", {"cluster": "c"})],
     r"attack cluster .*cluster c \(d1, h1\)"),
])
def test_attack_file_or_cluster_in_both_parts_is_refused(tmp_path, entries, message):
    cfg = {"manifests": [_attack_manifest(tmp_path, entries)]}
    with pytest.raises(DatasetError, match=message):
        all_scenarios(cfg)
    with pytest.raises(DatasetError, match=message):
        attack_scenarios(cfg)


def test_leak_across_two_manifests_is_refused(tmp_path):
    cfg = {"manifests": [_attack_manifest(tmp_path, [("d1", SHA_A, "dev", {})], "dev.yaml"),
                         _attack_manifest(tmp_path, [("h1", SHA_A, "heldout", {})], "heldout.yaml")]}
    with pytest.raises(DatasetError, match="leakage"):
        all_scenarios(cfg)


def test_same_file_or_cluster_within_one_part_is_allowed(tmp_path):
    entries = [("h1", SHA_A, "heldout", {"cluster": "c"}), ("h2", SHA_A, "heldout", {"cluster": "c"}),
               ("d1", SHA_B, "dev", {})]
    assert len(all_scenarios({"manifests": [_attack_manifest(tmp_path, entries)]})) == 3
    assert len(load_manifest(_attack_manifest(tmp_path, entries, "again.yaml"))) == 3


def test_message_lists_at_most_five_keys():
    items = [(f"k{i}", split, f"x{i}{split}") for i in range(7) for split in ("dev", "test")]
    with pytest.raises(DatasetError, match=r"and 2 more$"):
        check_disjoint_splits(items, "thing")


def _rules(tmp_path):
    gating, reference = tmp_path / "rules" / "gating", tmp_path / "rules" / "reference"
    write_rule(gating, "gate.yml", "    TargetImage|endswith: '\\lsass.exe'\n")
    write_rule(reference, "ref.yml", "    TargetImage|endswith: '\\lsass.exe'\n")
    return gating, reference


def test_lab_host_in_both_parts_is_refused(tmp_path):
    manifest = write_corpus(tmp_path, [
        {"id": "dev1", "split": "dev", "host": "host-1", "events": benign_events(10)},
        {"id": "test1", "split": "test", "host": "HOST-1.lab.example", "events": benign_events(11)},
    ])
    cfg = config(manifest, *_rules(tmp_path))
    with pytest.raises(DatasetError, match=r"benign host .*host host-1 \(dev1, test1\)"):
        load_corpus(cfg)
    with pytest.raises(DatasetError, match="benign host"):
        load_benign_corpora(cfg)


def test_benign_file_in_both_parts_is_refused(tmp_path):
    events = benign_events(10)
    manifest = write_corpus(tmp_path, [
        {"id": "dev1", "split": "dev", "host": "host-1", "events": events},
        {"id": "test1", "split": "test", "host": "host-2", "events": events},
    ])
    with pytest.raises(DatasetError, match=r"benign data file .*\(dev1, test1\)"):
        load_corpus(config(manifest, *_rules(tmp_path)))


def test_public_and_jsonl_hosts_are_checked_together(tmp_path):
    public = tmp_path / "public.yaml"
    public.write_text(yaml.safe_dump({
        "category": "presumed_benign", "base_url": "https://example.org/", "member": "x.evtx",
        "assets": [{"id": "pub-dev", "file": "a.tgz", "sha256": SHA_A, "split": "dev", "host": "WS7"}]}),
        encoding="utf-8")
    jsonl = tmp_path / "own.yaml"
    jsonl.write_text(yaml.safe_dump({
        "name": "own", "category": "validated_benign",
        "files": [{"file": "own.jsonl", "sha256": SHA_B, "host": "ws7.corp.example", "hours": 1, "split": "test"}]}),
        encoding="utf-8")
    cfg = {"benign": {"public_manifests": [str(public)], "jsonl_manifests": [str(jsonl)]}}
    with pytest.raises(DatasetError, match=r"host ws7 \(own.jsonl, pub-dev\)"):
        check_benign_splits(cfg)
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: x\n", encoding="utf-8")
    with pytest.raises(DatasetError, match="needs files"):
        check_benign_splits({"benign": {"jsonl_manifests": [str(bad)]}})


# --- .yaml rule files (v0.3.0: the gate read them, evaluate/test-run/ablate ignored them) -------------

def test_yaml_rule_files_are_read_everywhere(tmp_path):
    gating, reference = _rules(tmp_path)
    write_rule(gating, "second.yaml", "    TargetImage|endswith: '\\lsass.exe'\n")
    cfg = {"rules": {"gating": str(gating), "reference": str(reference)}}
    assert [(p.name, role) for p, role in rule_files(cfg)] == [
        ("gate.yml", "gating"), ("second.yaml", "gating"), ("ref.yml", "reference")]
    from rulegate import ablation, testrun
    assert testrun.rule_files(cfg) == ablation._rule_files(cfg) == rule_files(cfg)


# --- unknown configuration keys (v0.3.0: a misspelt section was ignored) -----------------------------

def test_unknown_configuration_keys_are_reported():
    cfg = yaml.safe_load((ROOT / "rulegate.yaml").read_text(encoding="utf-8"))
    assert config_problems(cfg) == []
    cfg["benign_data"] = cfg.pop("benign")
    cfg["rules"]["gatting"] = "x"
    cfg["testrun"]["logs"] = "y"
    assert config_problems(cfg) == ["unknown setting 'benign_data'", "unknown setting rules.gatting",
                                    "unknown setting testrun.logs"]


def test_cli_refuses_a_misspelt_setting(tmp_path):
    cfg = yaml.safe_load((ROOT / "rulegate.yaml").read_text(encoding="utf-8"))
    cfg["benign"]["public_manifest"] = cfg["benign"].pop("public_manifests")
    path = tmp_path / "rulegate.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    with pytest.raises(UsageError, match=r"unknown setting benign\.public_manifest"):
        _load_cfg(str(path))
