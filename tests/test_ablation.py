"""Ablations on the dev part only, on synthetic benign corpora."""

import shutil

import pytest
import yaml

import rulegate.benign as benign_mod
from rulegate.__main__ import main
from rulegate.ablation import render_ablation, run_ablation
from rulegate.benign import SplitError, build_corpus, load_benign_manifest

from benign_factory import AGENT, benign_events, config, lsass_event, write_corpus, write_rule
from conftest import OWN_RULE
from test_benign import _real_data_available

TWO_VALUES = (
    "    TargetImage|endswith: '\\lsass.exe'\n"
    "    GrantedAccess:\n"
    "      - '0x1010'\n"
    "      - '0x1410'\n"
)
OTHER = "C:\\Tools\\other.exe"


def dev_events():
    """60 eligible dev events: 3 x 0x1010 by the agent, 1 x 0x1410 by another tool,
    plus a duplicate and an out-of-scope event that must stay out of N."""
    events = benign_events(60, matches=3, match_access="0x1010")
    events[10] = lsass_event(11, "host-b", source=OTHER, access="0x1410")
    return events + [dict(events[0]), lsass_event(900, "host-a", Channel="Security")]


@pytest.fixture
def setup(tmp_path):
    gating, reference = tmp_path / "gating", tmp_path / "reference"
    write_rule(gating, "two_values.yml", TWO_VALUES)
    write_rule(reference, "filtered.yml", TWO_VALUES,
               extra_detection="  filter_agent:\n    SourceImage|endswith: '\\agent.exe'\n",
               condition="selection and not filter_agent")
    manifest = write_corpus(tmp_path, [{"id": "dev1", "split": "dev", "events": dev_events()}])
    return config(None, gating, reference), manifest, gating, reference


def by_file(result):
    return {r["file"]: r for r in result["rules"]}


# --- the seal: test entries are refused, test files are never opened --------------------

@pytest.mark.parametrize("order", ["test_last", "test_first"])
def test_ablation_refuses_test_entries_without_reading_any_file(tmp_path, setup, monkeypatch, order):
    cfg, _, _, _ = setup
    sets = [{"id": "dev1", "split": "dev", "events": dev_events()},
            {"id": "sealed", "split": "test", "events": benign_events(30)}]
    manifest = write_corpus(tmp_path, sets if order == "test_last" else sets[::-1])
    opened = []
    monkeypatch.setattr(benign_mod.BenignDataset, "verified_path",
                        lambda self: opened.append(self.id) or self.path)
    monkeypatch.setattr(benign_mod, "iter_events", lambda path: opened.append(str(path)) or iter(()))
    monkeypatch.setattr(benign_mod, "sha256_file", lambda path: opened.append(str(path)) or "")
    with pytest.raises(SplitError, match="refused test dataset\\(s\\): sealed"):
        run_ablation(cfg, manifest)
    assert opened == []  # neither the test file nor any dev file was read


def test_ablation_cli_refuses_test_entries(tmp_path, setup, capsys):
    cfg, _, _, _ = setup
    manifest = write_corpus(tmp_path, [{"id": "dev1", "split": "dev", "events": dev_events()},
                                       {"id": "sealed", "split": "test", "events": benign_events(30)}])
    cfg_file = tmp_path / "rulegate.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    report = tmp_path / "abl.md"
    assert main(["--config", str(cfg_file), "ablate", "--manifest", str(manifest), "--report", str(report)]) == 2
    assert "refused test dataset(s): sealed" in capsys.readouterr().err
    assert not report.exists()


def test_test_measurement_still_excludes_dev(tmp_path, setup):
    """The split parameter keeps the test path unchanged: dev data stays out of N."""
    cfg, _, _, _ = setup
    manifest = write_corpus(tmp_path, [{"id": "dev1", "split": "dev", "events": dev_events()},
                                       {"id": "t", "split": "test", "events": benign_events(30)}])
    corpus = build_corpus(load_benign_manifest(manifest), cfg)
    assert corpus.n == 30 and corpus.exclusions["dev_split"] == len(dev_events())


# --- measurements ----------------------------------------------------------------------------

def test_dev_denominator_uses_the_common_definition(setup):
    cfg, manifest, _, _ = setup
    result = run_ablation(cfg, manifest)
    assert result["split"] == "dev"
    assert result["dev_n"] == 60
    assert result["exclusions"]["duplicate"] == 1 and result["exclusions"]["other_channel"] == 1


def test_per_value_and_leave_one_out(setup):
    cfg, manifest, _, _ = setup
    rule = by_file(run_ablation(cfg, manifest))["two_values.yml"]
    assert rule["dev_matches"] == 4 and rule["dev_per_10k"] == pytest.approx(4 * 10_000 / 60)
    values = {v["value"]: v for v in rule["values"]}
    assert set(values) == {"0x1010", "0x1410"}
    assert values["0x1010"]["only_dev_matches"] == 3 and values["0x1010"]["without_dev_matches"] == 1
    assert values["0x1410"]["only_dev_matches"] == 1 and values["0x1410"]["without_dev_matches"] == 3
    assert values["0x1010"]["without_recall"] == "n/a"  # no attack data in this test


def test_per_filter_shows_noise_removed(setup):
    cfg, manifest, _, _ = setup
    rule = by_file(run_ablation(cfg, manifest))["filtered.yml"]
    assert rule["dev_matches"] == 1                      # the agent's 3 matches are filtered
    assert rule["filters"] == [{"filter": "filter_agent", "without_dev_matches": 4,
                                "noise_removed": 3, "without_recall": "n/a"}]


def test_top_noise_tuples(setup):
    cfg, manifest, _, _ = setup
    top = by_file(run_ablation(cfg, manifest))["two_values.yml"]["top_noise"]
    assert top[0] == {"source_image": AGENT, "granted_access": "0x1010",
                      "first_calltrace_module": "C:\\Windows\\SYSTEM32\\ntdll.dll", "matches": 3}
    assert top[1]["source_image"] == OTHER and top[1]["matches"] == 1


def test_variants_are_never_written_to_rule_folders(setup):
    cfg, manifest, gating, reference = setup
    before = {p: p.read_bytes() for d in (gating, reference) for p in d.iterdir()}
    text = render_ablation(run_ablation(cfg, manifest))
    after = {p: p.read_bytes() for d in (gating, reference) for p in d.iterdir()}
    assert before == after
    assert "never affect any exit code" in text and "Dev denominator N = **60**" in text


def test_ablation_cli_exit_code_is_zero_even_with_noisy_rules(tmp_path, setup, capsys):
    cfg, manifest, _, _ = setup
    cfg_file = tmp_path / "rulegate.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    assert main(["--config", str(cfg_file), "ablate", "--manifest", str(manifest)]) == 0
    assert "# Ablation (dev part only)" in capsys.readouterr().out


@pytest.mark.skipif(not _real_data_available(), reason="run `python -m rulegate fetch` first")
def test_real_recall_value_only_detecting_empire(tmp_path):
    """On the OTRF data, 0x1010 is the only value of the gating rule that detects
    the Empire scenario (protocol 7.1)."""
    gating, reference = tmp_path / "gating", tmp_path / "reference"
    gating.mkdir()
    reference.mkdir()
    shutil.copy(OWN_RULE, gating)
    manifest = write_corpus(tmp_path, [{"id": "dev1", "split": "dev", "events": benign_events(60, matches=3)}])
    rule = run_ablation(config(None, gating, reference, attack=True), manifest)["rules"][0]
    assert rule["recall"] == "3/3 (100.0%)"
    values = {v["value"]: v for v in rule["values"]}
    assert values["0x1010"]["only_through_value"] == ["otrf-empire-mimikatz-logonpasswords"]
    assert values["0x1010"]["without_recall"] == "2/3 (66.7%)"
    assert values["0x1fffff"]["only_through_value"] == ["otrf-cmd-lsass-dumpert-syscalls",
                                                        "otrf-rdp-taskmanager-lsass-dump"]
    assert values["0x1438"]["only_through_value"] == []
