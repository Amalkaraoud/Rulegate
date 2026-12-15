"""The v0.2 `evaluate` path end to end on the committed public EVTX fixture.

The fixture (EVTX-to-MITRE-Attack, CC0, a dev scenario) keeps this path covered in CI,
where the public datasets are not downloaded. The benign corpus is synthetic and only
exercises the denominator and the report; it is never evidence.
"""

import shutil

import yaml
from benign_factory import benign_events, config, write_corpus, write_rule
from conftest import FIXTURES, OWN_RULE, ROOT

from rulegate.evaluate import evaluate
from rulegate.report import render_markdown

FIXTURE = FIXTURES / "evtx" / "e2m-lsassy-comsvcs.evtx"


def _fixture_config(tmp_path, benign_matches: int):
    cache = tmp_path / "cache"
    cache.mkdir()
    shutil.copy(FIXTURE, cache / FIXTURE.name)
    dev = yaml.safe_load((ROOT / "datasets" / "attack" / "dev_evtx_to_mitre.yaml").read_text(encoding="utf-8"))
    dev["scenarios"] = [s for s in dev["scenarios"] if s["file"] == FIXTURE.name]
    manifest = tmp_path / "attack.yaml"
    manifest.write_text(yaml.safe_dump(dev, sort_keys=False), encoding="utf-8")

    gating, reference = tmp_path / "gating", tmp_path / "reference"
    gating.mkdir()
    shutil.copy(OWN_RULE, gating)
    write_rule(reference, "a_noisy.yml", "    TargetImage|endswith: '\\lsass.exe'\n")
    write_rule(reference, "b_broken.yml", "    TargetImage|nosuchmodifier: 'x'\n")
    other = write_rule(reference, "c_other_technique.yml", "    TargetImage|endswith: '\\lsass.exe'\n")
    other.write_text(other.read_text(encoding="utf-8").replace("t1003.001", "t1055"), encoding="utf-8")

    benign = write_corpus(tmp_path, [{"id": "t", "split": "test",
                                      "events": benign_events(15_000, matches=benign_matches)}])
    cfg = config(benign, gating, reference)
    cfg["manifests"] = [str(manifest)]
    cfg["cache_dir"] = str(cache)
    return cfg


def test_evaluate_on_the_public_fixture(tmp_path):
    ev = evaluate(_fixture_config(tmp_path, benign_matches=0))
    rules = {r["file"].rsplit("/", 1)[-1]: r for r in ev["rules"]}

    own = rules[OWN_RULE.name]
    assert own["error"] is None
    real = own["by_source"]["public_attack"]
    assert real["recall_display"] == "1/1 (100.0%)"
    assert real["recall_status"] == "INCONCLUSIVE"  # one scenario cannot reach 0.85
    assert own["fp"]["status"] == "PASS"
    assert ev["exit_code"] == 3

    assert rules["a_noisy.yml"]["by_source"]["public_attack"]["recall_display"] == "1/1 (100.0%)"
    assert rules["b_broken.yml"]["error"]
    assert rules["b_broken.yml"]["fp"]["status"] == "INCONCLUSIVE (invalid corpus: rule error)"
    assert rules["c_other_technique.yml"]["by_source"] == {}  # tag does not match the scenario
    assert [s["id"] for s in ev["scenarios"]] == ["e2m-lsassy-comsvcs"]
    assert ev["scenarios"][0]["license"] == "CC0 1.0 Universal"

    md = render_markdown(ev)
    assert "(public_attack)" in md
    assert "detected (1 expected / 1 alerts)" in md
    assert "## Rule errors" in md and "b_broken.yml" in md
    assert "**Gate: INCONCLUSIVE** (exit code 3)" in md


def test_evaluate_fixture_fp_fail_blocks(tmp_path):
    ev = evaluate(_fixture_config(tmp_path, benign_matches=8))
    own = next(r for r in ev["rules"] if r["role"] == "gating")
    assert own["fp"]["status"] == "FAIL"
    assert ev["exit_code"] == 1
