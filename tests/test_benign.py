"""Common denominator, option A verdict and exit code, on synthetic benign corpora."""

import shutil

import pytest
from benign_factory import (
    AGENT,
    HOSTS,
    benign_events,
    config,
    lsass_event,
    write_corpus,
    write_rule,
)
from conftest import OWN_RULE, ROOT

from rulegate.benign import Denominator, build_corpus, classify, load_benign_manifest, load_corpus
from rulegate.evaluate import (
    compute_exit_code,
    evaluate,
    finalize_recall,
    measure_benign,
    prepare_rules,
)
from rulegate.report import render_markdown

GATING_SELECTION = (
    "    TargetImage|endswith: '\\lsass.exe'\n"
    "    GrantedAccess: '0x1010'\n"
)


def fp_by_file(cfg):
    """Run the FP part only (no attack data) and return (corpus, {file name: fp dict})."""
    rules = prepare_rules(cfg)
    corpus = load_corpus(cfg)
    measure_benign(corpus, rules, cfg["thresholds"])
    return corpus, {r["file"].rsplit("/", 1)[-1]: r["fp"] for r in rules}


@pytest.fixture
def rules_dirs(tmp_path):
    gating, reference = tmp_path / "gating", tmp_path / "reference"
    write_rule(gating, "gate.yml", GATING_SELECTION)
    reference.mkdir()
    return gating, reference


# --- verdict boundaries ---------------------------------------------------------

def test_14999_eligible_events_is_inconclusive(tmp_path, rules_dirs):
    manifest = write_corpus(tmp_path, [{"id": "t", "split": "test", "events": benign_events(14_999)}])
    corpus, fp = fp_by_file(config(manifest, *rules_dirs))
    assert corpus.valid, corpus.invalid_reasons
    assert corpus.n == 14_999
    assert fp["gate.yml"]["status"] == "INCONCLUSIVE (N=14999 < 15000)"


def test_15000_events_0_matches_is_pass_by_the_rule_of_three(tmp_path, rules_dirs):
    """Upper bound 2.996 x 10,000 / 15,000 = 1.997 per 10k, within the 2 per 10k budget."""
    manifest = write_corpus(tmp_path, [{"id": "t", "split": "test", "events": benign_events(15_000)}])
    corpus, fp = fp_by_file(config(manifest, *rules_dirs))
    assert corpus.valid and corpus.n == 15_000
    assert fp["gate.yml"]["alerts"] == 0
    assert fp["gate.yml"]["upper_bound_per_10k"] == pytest.approx(1.99715, abs=1e-4)
    assert fp["gate.yml"]["status"] == "PASS"


def test_15000_events_3_matches_is_inconclusive_not_pass(tmp_path, rules_dirs):
    """Audit point 6: v0.2 passed 3 matches (point estimate exactly 2 per 10k) although
    the upper bound is 5.17 per 10k. The bounds straddle the budget: INCONCLUSIVE."""
    manifest = write_corpus(tmp_path, [{"id": "t", "split": "test", "events": benign_events(15_000, matches=3)}])
    _corpus, fp = fp_by_file(config(manifest, *rules_dirs))
    assert fp["gate.yml"]["alerts"] == 3
    assert fp["gate.yml"]["per_10k"] == 2.0
    assert fp["gate.yml"]["upper_bound_per_10k"] == pytest.approx(5.169, abs=1e-3)
    assert fp["gate.yml"]["status"].startswith("INCONCLUSIVE")


@pytest.mark.parametrize("matches, expected", [(6, "INCONCLUSIVE"), (7, "FAIL")])
def test_fail_needs_the_lower_bound_above_the_budget(tmp_path, rules_dirs, matches, expected):
    """Lower bound x 10,000 / 15,000 > 2 needs L(A) > 3: L(6) = 2.61, L(7) = 3.29."""
    manifest = write_corpus(tmp_path, [{"id": "t", "split": "test",
                                        "events": benign_events(15_000, matches=matches)}])
    _, fp = fp_by_file(config(manifest, *rules_dirs))
    assert fp["gate.yml"]["alerts"] == matches
    assert fp["gate.yml"]["status"].startswith(expected)


# --- exit code ------------------------------------------------------------------

def _entry(role, fp_status, recall_status="PASS"):
    return {"role": role, "error": None, "fp": {"status": fp_status},
            "by_source": {"public_attack": {"recall_status": recall_status}}}


def test_exit_code_fp_fail_blocks_only_gating_rules():
    assert compute_exit_code([_entry("gating", "FAIL")]) == 1
    assert compute_exit_code([_entry("gating", "PASS"), _entry("reference", "FAIL")]) == 0
    assert compute_exit_code([_entry("gating", "PASS", recall_status="FAIL")]) == 1


def test_exit_code_inconclusive_is_3_and_never_a_silent_pass():
    """v0.2 exited 0 on FP INCONCLUSIVE (audit point 6); it now exits 3."""
    assert compute_exit_code([_entry("gating", "INCONCLUSIVE (N=14999 < 15000)")]) == 3
    assert compute_exit_code([_entry("gating", "INCONCLUSIVE (no benign corpus)")]) == 3
    assert compute_exit_code([_entry("gating", "PASS", recall_status="INCONCLUSIVE")]) == 3
    assert compute_exit_code([_entry("gating", "INCONCLUSIVE (no benign corpus)"),
                              _entry("gating", "FAIL")]) == 1


def test_exit_code_error_or_missing_recall_is_2():
    assert compute_exit_code([dict(_entry("gating", "PASS"), error="bad YAML")]) == 2
    assert compute_exit_code([{"role": "gating", "error": None, "fp": {"status": "PASS"},
                               "by_source": {}}]) == 2
    assert compute_exit_code([_entry("gating", "PASS", recall_status="N/A")]) == 2
    assert compute_exit_code([dict(_entry("gating", "FAIL")), dict(_entry("gating", "PASS"), error="x")]) == 2


def test_exit_code_from_synthetic_fp_fail_without_attack_data(tmp_path, rules_dirs):
    """The same FP FAIL (15,000 events, 8 matches) blocks as gating, not as reference.

    Recall is set to PASS by hand to isolate the FP decision; the real-data test
    below covers the full path with measured recall.
    """
    manifest = write_corpus(tmp_path, [{"id": "t", "split": "test", "events": benign_events(15_000, matches=8)}])
    gating, reference = rules_dirs
    shutil.copy(gating / "gate.yml", reference / "ref.yml")
    empty = tmp_path / "empty"
    empty.mkdir()

    def run(gating_dir, reference_dir):
        cfg = config(manifest, gating_dir, reference_dir)
        rules = prepare_rules(cfg)
        measure_benign(load_corpus(cfg), rules, cfg["thresholds"])
        finalize_recall(rules, cfg["thresholds"])
        for r in rules:
            r["by_source"]["public_attack"] = {"recall_status": "PASS"}
        assert [r["fp"]["status"] for r in rules] == ["FAIL"]
        return compute_exit_code(rules)

    assert run(gating, empty) == 1      # gating rule with FP FAIL
    assert run(empty, reference) == 0   # same rule as SigmaHQ-style reference


def _real_data_available() -> bool:
    """Every scenario of the dev manifest is cached (a v0.2 cache holds only three of them)."""
    from rulegate.datasets import load_manifest
    return all((ROOT / "data" / "cache" / s.file).exists()
               for s in load_manifest(ROOT / "datasets" / "attack" / "manifest.yaml"))


@pytest.mark.skipif(not _real_data_available(), reason="run `python -m rulegate fetch` first")
@pytest.mark.parametrize("matches, expected_status, expected_exit", [(0, "PASS", 3), (8, "FAIL", 1)])
def test_full_evaluate_real_recall_and_synthetic_benign(tmp_path, matches, expected_status, expected_exit):
    """Real gating rule, real OTRF recall, synthetic benign corpus. A SigmaHQ-style
    reference rule matching all the background noise fails FP but never blocks.

    Four detected scenarios give a Clopper-Pearson lower bound of 0.47, below the 0.85
    minimum: recall is INCONCLUSIVE, so even an FP PASS exits 3, never 0."""
    gating, reference = tmp_path / "gating", tmp_path / "reference"
    gating.mkdir()
    shutil.copy(OWN_RULE, gating)
    write_rule(reference, "noisy_reference.yml", "    TargetImage|endswith: '\\lsass.exe'\n")
    manifest = write_corpus(tmp_path, [{"id": "t", "split": "test",
                                        "events": benign_events(15_000, matches=matches)}])
    ev = evaluate(config(manifest, gating, reference, attack=True))
    own = next(r for r in ev["rules"] if r["role"] == "gating")
    noisy = next(r for r in ev["rules"] if r["role"] == "reference")
    assert own["by_source"]["public_attack"]["recall_display"] == "4/4 (100.0%)"
    assert own["by_source"]["public_attack"]["recall_status"] == "INCONCLUSIVE"
    assert own["fp"]["status"] == expected_status
    assert noisy["fp"]["status"] == "FAIL"
    assert ev["exit_code"] == expected_exit
    assert "Common denominator N = **15000**" in render_markdown(ev)


# --- common denominator ---------------------------------------------------------

def test_duplicates_and_out_of_scope_events_are_excluded(tmp_path):
    base = benign_events(30)
    dup = dict(base[0], Computer=base[0]["Computer"].upper())       # same host, other case
    test_events = [
        *base,
        dup, dict(base[1]),                                              # 2 duplicates
        lsass_event(1001, "host-a", EventID=1),                         # other EventID
        lsass_event(1002, "host-a", Channel="Security"),                # other channel
        lsass_event(1003, "host-a", TargetImage="C:\\Windows\\explorer.exe"),  # non-LSASS
        lsass_event(1004, "host-a", GrantedAccess="4096"),              # invalid base field
        lsass_event(1005, "host-b", UtcTime="2026-12-01 00:00:00.000"),  # outside window
        {k: v for k, v in lsass_event(1006, "host-c").items() if k != "Computer"},  # invalid
    ]
    manifest = write_corpus(tmp_path, [
        {"id": "test", "split": "test", "events": test_events},
        {"id": "dev", "split": "dev", "events": benign_events(5, matches=5)},
        {"id": "bad", "split": "test", "events": benign_events(3), "discarded": True},
    ])
    cfg = config(manifest, tmp_path, tmp_path)
    corpus = build_corpus(load_benign_manifest(manifest), cfg)
    assert corpus.n == 30
    assert dict(corpus.exclusions) == {
        "dev_split": 5, "discarded_session": 3, "other_event_id": 1, "other_channel": 1,
        "non_lsass_target": 1, "invalid_base_fields": 2, "outside_window": 1, "duplicate": 2,
    }


def test_classify_is_case_insensitive_and_strict_on_types():
    d = Denominator()
    ok = lsass_event(1, "host-a")
    assert classify(ok, d) is None
    assert classify({k.lower(): v for k, v in ok.items()}, d) is None
    assert classify(dict(ok, EventID="10"), d) is None
    assert classify(dict(ok, EventID=True), d) == "other_event_id"
    assert classify(dict(ok, TargetImage="C:\\WINDOWS\\SYSTEM32\\LSASS.EXE"), d) is None
    assert classify(dict(ok, GrantedAccess="0x1FFFFF"), d) is None
    assert classify(dict(ok, GrantedAccess=""), d) == "invalid_base_fields"
    assert classify(dict(ok, EventRecordID="12a"), d) == "invalid_base_fields"


def test_rule_filter_changes_numerator_but_not_denominator(tmp_path):
    events = benign_events(15_000, matches=8, match_sources=(AGENT,))
    manifest = write_corpus(tmp_path, [
        {"id": "t", "split": "test", "events": events},
        # Dev data with many matches must never reach the test measurement.
        {"id": "d", "split": "dev", "events": benign_events(50, matches=50)},
    ])
    gating, reference = tmp_path / "gating", tmp_path / "reference"
    write_rule(gating, "broad.yml", GATING_SELECTION)
    write_rule(reference, "filtered.yml", GATING_SELECTION,
               extra_detection="  filter_agent:\n    SourceImage|endswith: '\\agent.exe'\n",
               condition="selection and not filter_agent")
    corpus, fp = fp_by_file(config(manifest, gating, reference))
    assert fp["broad.yml"]["events"] == fp["filtered.yml"]["events"] == corpus.n == 15_000
    assert fp["broad.yml"]["alerts"] == 8
    assert fp["filtered.yml"]["alerts"] == 0
    assert fp["broad.yml"]["status"] == "FAIL"
    assert fp["filtered.yml"]["status"] == "PASS"


def test_alerts_on_excluded_events_are_reported_outside_denominator(tmp_path, rules_dirs):
    events = [*benign_events(100),
              lsass_event(5000, "host-a", source=AGENT, access="0x1010", UtcTime="2026-12-01 00:00:00.000")]
    manifest = write_corpus(tmp_path, [{"id": "t", "split": "test", "events": events}])
    _corpus, fp = fp_by_file(config(manifest, *rules_dirs))
    assert fp["gate.yml"]["alerts"] == 0
    assert fp["gate.yml"]["alerts_outside_denominator"] == 1


# --- corpus validity ------------------------------------------------------------

@pytest.mark.parametrize("case, expected", [
    ("one_host", "host host-a provides 100.0% of the test denominator"),
    ("no_control", "positive control absent"),
    ("short_window", "collection spans 2.0 days (< 7)"),
    ("no_window", "collection window not declared for t"),
    ("invalid_share", "of EID 10 LSASS events have invalid base fields"),
])
def test_invalid_corpus_is_inconclusive(tmp_path, rules_dirs, case, expected):
    events, window = benign_events(15_000), {"start": "2026-11-01T00:00:00Z", "end": "2026-11-08T00:00:00Z"}
    if case == "one_host":
        events = [dict(e, Computer="host-a") for e in events]
    elif case == "no_control":
        events = [dict(e, SourceImage="C:\\Tools\\monitor.exe") for e in events]
    elif case == "short_window":
        window = {"start": "2026-11-01T00:00:00Z", "end": "2026-11-03T00:00:00Z"}
        events = [dict(e, UtcTime="2026-11-02 00:00:00.000") for e in events]
    elif case == "no_window":
        window = None
    elif case == "invalid_share":
        events += [lsass_event(20_000 + i, HOSTS[i % 3], GrantedAccess="bad") for i in range(200)]
    manifest = write_corpus(tmp_path, [{"id": "t", "split": "test", "events": events, "window": window}])
    corpus, fp = fp_by_file(config(manifest, *rules_dirs))
    assert not corpus.valid
    assert any(expected in r for r in corpus.invalid_reasons), corpus.invalid_reasons
    assert fp["gate.yml"]["status"].startswith("INCONCLUSIVE (invalid corpus: ")


def test_no_benign_manifest_keeps_inconclusive(tmp_path, rules_dirs):
    corpus, fp = fp_by_file(config(None, *rules_dirs))
    assert corpus is None
    assert fp["gate.yml"]["status"] == "INCONCLUSIVE (no benign corpus)"


def test_benign_data_is_rejected_in_attack_manifests(tmp_path):
    from rulegate.datasets import DatasetError
    from rulegate.evaluate import attack_scenarios
    manifest = tmp_path / "attack.yaml"
    manifest.write_text(
        "base_url: https://example.invalid/\nscenarios:\n"
        f"  - {{id: b, file: b.zip, sha256: '{'0' * 64}', source_type: benign_lab, technique: T1003.001}}\n",
        encoding="utf-8")
    with pytest.raises(DatasetError, match=r"benign\.manifests"):
        attack_scenarios({"manifests": [str(manifest)]})
