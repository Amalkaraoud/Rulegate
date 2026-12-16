"""v0.3 gate: settings, rule loading, checks and the evaluate/compare orchestration."""

import copy
import subprocess

import pytest
import yaml
from benign_factory import benign_events, write_corpus
from conftest import OWN_RULE, ROOT

from rulegate import demo
from rulegate.corpora import BenignCorpus
from rulegate.datasets import DatasetError, Scenario
from rulegate.gate import (
    DEFAULTS,
    GateError,
    LoadedScenario,
    _alert_groups,
    _now,
    all_scenarios,
    compare_rules,
    evaluate_rules,
    fp_check,
    gate_settings,
    load_benign_corpora,
    load_rule_version,
    must_not_alert_check,
    read_rule_at_ref,
    read_rule_file,
    recall_check,
    regression_check,
)


@pytest.fixture(scope="module")
def demo_cfg(tmp_path_factory):
    out = tmp_path_factory.mktemp("demo data")
    cfg = yaml.safe_load(demo.build_data(out).read_text(encoding="utf-8"))
    demo._fetch_all(cfg)
    return cfg, out


def version(out, name):
    path = out / "rules" / f"{name}.yml"
    return load_rule_version(name, f"rules/{name}.yml", read_rule_file(path))


def checks_by_name(result):
    return {c["check"]: c for c in result["checks"]}


# --- settings ---------------------------------------------------------------------------

def test_settings_defaults_and_v02_thresholds():
    s = gate_settings({})
    assert s == {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULTS.items()}
    s = gate_settings({"thresholds": {"recall_min": 0.9, "fp_per_10k_max": 1},
                       "gate": {"recall": {"unit": "scenario"}, "inconclusive_policy": "warn"}})
    assert s["recall"] == {"min": 0.9, "unit": "scenario", "split": "heldout"}
    assert s["fp"]["budget_per_10k"] == 1.0 and s["inconclusive_policy"] == "warn"
    assert DEFAULTS["recall"]["unit"] == "cluster"  # the defaults were not mutated


@pytest.mark.parametrize("gate, message", [
    ({"recal": {}}, "unknown gate setting"),
    ({"recall": 0.9}, "must be a mapping"),
    ({"fp": {"budget": 1}}, "unknown gate.fp setting"),
    ({"inconclusive_policy": "lenient"}, "inconclusive_policy"),
    ({"recall": {"unit": "host"}}, "unit"),
    ({"recall": {"split": "test"}}, "split"),
    ({"recall": {"min": 0}}, "recall.min"),
    ({"fp": {"budget_per_10k": 0}}, "budget_per_10k"),
    ({"confidence": 1.0}, "confidence"),
])
def test_settings_refuse_invalid_values(gate, message):
    with pytest.raises(GateError, match=message):
        gate_settings({"gate": gate})


# --- rule versions ----------------------------------------------------------------------

def test_rule_versions():
    good = load_rule_version("own", "own.yml", OWN_RULE.read_text(encoding="utf-8"))
    assert good.usable and good.event_id == 10 and good.queries and "attack.t1003.001" in good.tags
    assert good.describe()["fields"]["ok"]
    absent = load_rule_version("x", "missing.yml", None)
    assert absent.absent and not absent.usable and absent.event_id is None
    two = load_rule_version("x", "two.yml", OWN_RULE.read_text() + "\n---\n" + OWN_RULE.read_text())
    assert "exactly one Sigma rule" in two.error
    broken = load_rule_version("x", "b.yml", "title: [unclosed")
    assert broken.error and not broken.usable
    typo = load_rule_version("x", "t.yml", OWN_RULE.read_text().replace("GrantedAccess:", "GrantedAcess:"))
    assert "unknown field(s) GrantedAcess" in typo.error and typo.queries == []
    assert read_rule_file(ROOT / "nope.yml") is None


def test_read_rule_at_ref(tmp_path):
    # A space and a non-ASCII letter: Git's UTF-8 output must not be decoded with the locale code page
    repo = tmp_path / "repo with space é"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    rule = repo / "rules" / "r.yml"
    rule.parent.mkdir()
    rule.write_text("title: v1\n", encoding="utf-8")
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "v1"], check=True)
    rule.write_text("title: v2\n", encoding="utf-8")
    assert read_rule_at_ref("HEAD", rule, repo) == "title: v1\n"
    assert read_rule_at_ref("HEAD", repo / "rules" / "new.yml", repo) is None
    with pytest.raises(GateError, match="unknown Git revision"):
        read_rule_at_ref("no-such-ref", rule, repo)
    with pytest.raises(GateError, match="not a Git work tree"):
        read_rule_at_ref("HEAD", tmp_path / "x.yml", tmp_path)


def test_read_rule_at_ref_never_reads_a_git_error_as_a_new_rule(tmp_path):
    """v0.3.0 returned None (= new rule, no baseline) whenever `git show` failed, so an unreadable
    baseline let a silent candidate PASS. Only a path absent from the revision means "new rule"."""
    repo = tmp_path / "repo"
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    rule = repo / "rules" / "r.yml"
    rule.parent.mkdir()
    rule.write_text("title: v1\n", encoding="utf-8")
    (repo / "rules" / "folder.yml").mkdir()
    (repo / "rules" / "folder.yml" / "inner.yml").write_text("title: inner\n", encoding="utf-8")
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "v1"], check=True)
    with pytest.raises(GateError, match="not a single file"):
        read_rule_at_ref("HEAD", repo / "rules" / "folder.yml", repo)
    blob = subprocess.run([*git, "rev-parse", "HEAD:rules/r.yml"], capture_output=True, text=True,
                          check=True).stdout.strip()
    obj = repo / ".git" / "objects" / blob[:2] / blob[2:]
    obj.chmod(0o644)  # Git writes objects read-only; Windows refuses to delete those
    obj.unlink()  # unreadable object, as in a broken clone
    with pytest.raises(GateError, match="cannot read"):
        read_rule_at_ref("HEAD", rule, repo)


# --- checks -----------------------------------------------------------------------------

def _loaded(ident, split="heldout", cluster=None, source_type="public_attack"):
    s = Scenario(ident, f"{ident}.jsonl", "0" * 64, source_type, "T1003.001", "file:///x",
                 split=split, cluster=cluster or ident)
    return LoadedScenario(s, [], {}, set(), 0)


def _recall(detected, settings=None, **kwargs):
    loaded = {i: _loaded(i, **kwargs.get(i, {})) for i in detected}
    rows = [{"id": i, "detected": d, "expected_events": 1} for i, d in detected.items()]
    return recall_check(rows, loaded, settings or gate_settings({}))


def test_recall_check_verdicts():
    nineteen = {f"s{i}": True for i in range(19)}
    assert _recall(nineteen)["verdict"] == "PASS"  # 19/19 clusters, lower bound 0.854
    five = {f"s{i}": i < 2 for i in range(5)}
    r = _recall(five)
    assert r["verdict"] == "FAIL" and r["missed"] == ["s2", "s3", "s4"]
    clustered = {f"s{i}": True for i in range(19)}
    r = _recall(clustered, **{f"s{i}": {"cluster": f"c{i % 2}"} for i in range(19)})
    assert r["verdict"] == "INCONCLUSIVE" and r["clusters"] == 2 and r["lower"] >= 0.85
    assert "overstates the evidence" in r["reasons"][-1]
    by_scenario = gate_settings({"gate": {"recall": {"unit": "scenario"}}})
    assert _recall(clustered, by_scenario, **{f"s{i}": {"cluster": "c"} for i in range(19)})["verdict"] == "PASS"
    dev_only = _recall({"a": True}, a={"split": "dev"})
    assert dev_only["verdict"] == "INCONCLUSIVE" and "tuning data" in dev_only["reasons"][0]
    synthetic = _recall({"a": True}, a={"source_type": "synthetic"})
    assert synthetic["verdict"] == "INCONCLUSIVE"  # 0.3: ERROR; missing evidence is not an invalid run


def _corpus(category="validated_benign", hosts=None, n=60_000, quality=()):
    c = BenignCorpus("c", category, "test", "s", "l")
    c.events = [{}] * n
    c.hosts = hosts if hosts is not None else {f"h{i}": {"events": n // 3, "hours": 168.0} for i in range(3)}
    c.quality = list(quality)
    return c


def test_fp_check_verdicts():
    s = gate_settings({})
    ok = fp_check(0, {}, _corpus(), s, 0)
    assert ok["verdict"] == "PASS" and ok["upper_per_10k"] < 2 and ok["alerts_per_host_day"] == 0
    assert fp_check(30, {"h0": 10, "h1": 10, "h2": 10}, _corpus(), s, 3)["verdict"] == "FAIL"
    presumed = fp_check(30, {"h0": 10, "h1": 10, "h2": 10}, _corpus("presumed_benign"), s, 1)
    assert presumed["verdict"] == "FAIL" and "review the listed alerts" in presumed["reasons"][-1]
    two_hosts = {f"h{i}": {"events": 30_000, "hours": 1.0} for i in range(2)}
    r = fp_check(0, {}, _corpus(hosts=two_hosts), s, 0)
    assert r["verdict"] == "INCONCLUSIVE" and "min_hosts" in r["reasons"][0]
    skewed = {"a": {"events": 40_000, "hours": 1}, "b": {"events": 10_000, "hours": 1},
              "c": {"events": 10_000, "hours": 1}}
    r = fp_check(0, {}, _corpus(hosts=skewed, quality=["note"]), s, 0)
    assert r["verdict"] == "INCONCLUSIVE" and "67%" in r["reasons"][0] and "note" in r["reasons"][-1]
    r = fp_check(0, {}, _corpus("presumed_benign"), s, 0)
    assert r["verdict"] == "INCONCLUSIVE" and "cannot support PASS" in r["reasons"][0]
    noted = fp_check(0, {}, _corpus(quality=["1 corrupt record skipped"]), s, 0)
    assert noted["verdict"] == "INCONCLUSIVE" and noted["reasons"] == ["data-quality notes: 1 corrupt record skipped"]
    small = fp_check(1, {"zz": 1}, _corpus(n=3_000), s, 1)
    assert small["verdict"] == "INCONCLUSIVE" and "would be needed" in small["reasons"][0]
    assert small["alerts_on_unlisted_hosts"] == {"zz": 1}
    empty = fp_check(0, {}, _corpus(n=0, hosts={}), s, 0)
    assert empty["verdict"] == "INCONCLUSIVE" and empty["reasons"] == ["no eligible benign event"]


def test_alert_groups():
    def a(host, t, src="C:\\a.exe", acc="0x1010"):
        return {"Computer": host, "UtcTime": t, "SourceImage": src, "GrantedAccess": acc}
    alerts = [a("h1", "2026-01-01 00:00:00.000"), a("h1", "2026-01-01 00:00:30.000"),
              a("h1", "2026-01-01 00:05:00.000"), a("H1.corp", "2026-01-01 00:05:10.000"),
              a("h2", "2026-01-01 00:00:00.000"), a("h1", "2026-01-01 00:00:10.000", acc="0x1fffff"),
              {"Computer": "h3", "SourceImage": "x", "GrantedAccess": "0x1010"}]
    assert _alert_groups(alerts, 60) == 5
    assert _alert_groups([], 60) == 0


# --- orchestration on synthetic data ------------------------------------------------------

def test_compare_cases_on_synthetic_data(demo_cfg):
    cfg, out = demo_cfg
    base = version(out, "baseline")
    tighten = compare_rules(cfg, base, version(out, "tighten-backup-agent"))
    c = checks_by_name(tighten)
    assert tighten["verdict"] == "PASS" and tighten["synthetic_only"]
    assert tighten["title"] == tighten["candidate"]["title"]
    assert tighten["title"] == "Demo LSASS Access With Credential-Dumping Masks (backup agent filtered)"
    assert c["fp_increase"]["new_alerts"] == 0 and c["fp_increase"]["removed_alerts"] == 6
    assert c["regression"]["unchanged_detected"] == sorted(a[0] for a in demo.ATTACKS)
    drop = checks_by_name(compare_rules(cfg, base, version(out, "drop-full-access-mask")))
    assert drop["regression"]["lost"] == [{"id": "demo-procdump-full-access", "split": "heldout"}]
    broad = compare_rules(cfg, base, version(out, "broaden-new-benign-alerts"))
    assert broad["exit_code"] == 3 and checks_by_name(broad)["fp_increase"]["new_alerts"] == 1
    warn = compare_rules({**cfg, "gate": {"inconclusive_policy": "warn"}}, base,
                         version(out, "broaden-new-benign-alerts"))
    assert warn["verdict"] == "INCONCLUSIVE" and warn["exit_code"] == 0
    bg = checks_by_name(compare_rules(cfg, base, version(out, "broaden-labelled-background")))
    assert bg["must_not_alert_regression"]["count"] == 4
    noise = compare_rules(cfg, base, version(out, "broaden-excessive-noise"))
    n = checks_by_name(noise)["fp_increase"]
    assert noise["verdict"] == "FAIL" and n["verdict"] == "FAIL" and n["new_alerts"] == 72
    assert n["new_lower_per_10k"] > n["budget_per_10k"] and "exceeds the false-positive budget" in n["reasons"][0]
    retired = compare_rules(cfg, base, version(out, "retire-by-status"))
    status = checks_by_name(retired)["rule_status"]
    assert retired["verdict"] == "FAIL" and status["verdict"] == "FAIL"
    assert (status["baseline_status"], status["candidate_status"]) == ("test", "deprecated")
    assert checks_by_name(retired)["regression"]["verdict"] == "PASS"  # same logic: only the status tells
    typo = compare_rules(cfg, base, version(out, "field-name-typo"))
    assert typo["verdict"] == "ERROR" and typo["context_checks"] == []


SILENT = """title: Demo silent rule
logsource: {category: process_access, product: windows}
detection:
    selection:
        TargetImage|endswith: '\\lsass.exe'
        GrantedAccess: '0xdeadbeef'
    condition: selection
level: high
"""


def _versions(out):
    """The three kinds of rule version a comparison can meet, as label -> (source, text)."""
    return {
        "alerting": ("rules/baseline.yml", read_rule_file(out / "rules" / "baseline.yml")),
        "silent": ("rules/silent.yml", SILENT),
        "invalid": ("rules/field-name-typo.yml", read_rule_file(out / "rules" / "field-name-typo.yml")),
        "absent": ("rules/x.yml", None),
    }


# (baseline, candidate, gate.new_rule) -> (verdict, exit code). v0.3.0 returned PASS for an invalid
# baseline with a silent candidate (the invalid version was read as "alerts on nothing").
COMPARE_MATRIX = [
    ("alerting", "alerting", "differential", "PASS", 0),
    ("alerting", "silent", "differential", "FAIL", 1),       # every detection is lost
    ("alerting", "invalid", "differential", "ERROR", 2),
    ("invalid", "silent", "differential", "ERROR", 2),       # the v0.3.0 false PASS
    ("invalid", "alerting", "differential", "ERROR", 2),     # v0.3.0: INCONCLUSIVE
    ("invalid", "invalid", "differential", "ERROR", 2),
    ("invalid", "silent", "absolute", "ERROR", 2),
    ("absent", "silent", "differential", "PASS", 0),         # documented policy: nothing regressed
    # every benign alert is new; 0.5: their rate alone exceeds the budget on its lower bound (0.4: INCONCLUSIVE)
    ("absent", "alerting", "differential", "FAIL", 1),
    ("absent", "invalid", "differential", "ERROR", 2),
    # 0.4: a new rule silent on the labelled fixtures fails; one that alerts fails on its benign
    # false-positive rate. 0.3 returned ERROR for both (recall cannot be measured on synthetic data).
    ("absent", "silent", "absolute", "FAIL", 1),
    ("absent", "alerting", "absolute", "FAIL", 1),
    ("absent", "silent", None, "FAIL", 1),                   # 0.4 default: absolute
    ("absent", "alerting", None, "FAIL", 1),
    ("alerting", "silent", None, "FAIL", 1),                 # existing rules stay differential
    ("alerting", "alerting", None, "PASS", 0),
]


@pytest.mark.parametrize(("base", "cand", "policy", "verdict", "code"), COMPARE_MATRIX)
def test_compare_baseline_status_matrix(demo_cfg, base, cand, policy, verdict, code):
    cfg, out = demo_cfg
    kinds = _versions(out)
    baseline = load_rule_version("baseline", *kinds[base])
    candidate = load_rule_version("candidate", *kinds[cand])
    gate = {} if policy is None else {"new_rule": policy}
    r = compare_rules({**cfg, "gate": gate}, baseline, candidate)
    assert (r["verdict"], r["exit_code"]) == (verdict, code)
    assert r["baseline_status"] == {"alerting": "valid", "silent": "valid"}.get(base, base)
    names = [c["check"] for c in r["checks"]]
    if base == "invalid":
        assert "baseline_validity" in names and "regression" not in names
        check = checks_by_name(r)["baseline_validity"]
        assert check["verdict"] == "ERROR" and check["source"] == kinds["invalid"][0]
    if base == "absent" and policy in ("absolute", None) and cand != "invalid":
        assert {"silence", "must_not_alert", "recall", "false_positive_rate"} <= set(names)
        assert r["context_checks"] == [] and "regression" not in names
    if base != "absent":
        assert "regression" in names or base == "invalid" or cand == "invalid"
    if base == "absent":
        assert "new rule" in " ".join(r["notes"]) or cand == "invalid"


def test_new_rule_policy_is_validated():
    with pytest.raises(GateError, match="new_rule"):
        gate_settings({"gate": {"new_rule": "lenient"}})
    assert gate_settings({})["new_rule"] == "absolute"  # 0.4 default (0.3: differential)


def test_compare_without_benign_corpus(demo_cfg):
    cfg, out = demo_cfg
    no_benign = {**cfg, "benign": {}}
    r = compare_rules(no_benign, version(out, "baseline"), version(out, "tighten-backup-agent"))
    assert r["verdict"] == "INCONCLUSIVE" and "cannot be measured" in checks_by_name(r)["fp_increase"]["reasons"][0]


def test_evaluate_on_synthetic_data_refuses_recall(demo_cfg, monkeypatch):
    cfg, out = demo_cfg
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
    r = evaluate_rules(cfg, [out / "rules" / "baseline.yml"])
    assert r["generated_at"] == "1970-01-01T00:00:00Z" and r["synthetic_only"]
    c = {x["check"]: x for x in r["rules"][0]["checks"]}
    # 0.4: recall cannot be measured on synthetic data, which is INCONCLUSIVE (0.3: ERROR).
    assert c["recall"]["verdict"] == "INCONCLUSIVE" and c["must_not_alert"]["verdict"] == "PASS"
    assert c["silence"]["verdict"] == "PASS" and c["silence"]["by_source"] == {"synthetic": 4}
    assert c["false_positive_rate"]["verdict"] == "FAIL"  # 6 alerts on 723 events: lower bound > 2
    assert r["verdict"] == "FAIL" and r["exit_code"] == 1
    two = evaluate_rules(cfg, [out / "rules" / "baseline.yml", out / "rules" / "field-name-typo.yml"])
    assert two["title"] == "2 rules" and [x["verdict"] for x in two["rules"]] == ["FAIL", "ERROR"]
    assert two["verdict"] == "ERROR" and two["exit_code"] == 2
    no_benign = evaluate_rules({**cfg, "benign": {}}, [out / "rules" / "baseline.yml"])
    assert any(x["reasons"] == ["no benign corpus configured"] for x in no_benign["rules"][0]["checks"])
    with pytest.raises(GateError):
        evaluate_rules(cfg, [])


def test_now_without_epoch(monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    assert _now().endswith("Z") and _now()[:2] == "20"


def test_duration_only_outside_reproducible_runs(demo_cfg, monkeypatch):
    cfg, out = demo_cfg
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    timed = compare_rules(cfg, version(out, "baseline"), version(out, "tighten-backup-agent"))
    assert timed["duration_s"] >= 0 and timed["engine"]["pysigma"] == "2.4.0"
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1797336000")
    fixed = compare_rules(cfg, version(out, "baseline"), version(out, "tighten-backup-agent"))
    assert "duration_s" not in fixed and fixed["generated_at"] == "2026-12-15T12:00:00Z"


def test_engine_versions_report_missing_packages(monkeypatch):
    from importlib import metadata

    from rulegate.gate import engine_versions

    def fake(dist):
        raise metadata.PackageNotFoundError(dist)
    monkeypatch.setattr(metadata, "version", fake)
    assert set(engine_versions().values()) == {"not installed"}


def test_duplicate_ids_and_corpus_names(demo_cfg, tmp_path):
    cfg, _out = demo_cfg
    with pytest.raises(DatasetError, match="more than one manifest"):
        all_scenarios({"manifests": cfg["manifests"] * 2})
    twice = copy.deepcopy(cfg)
    twice["benign"]["jsonl_manifests"] *= 2
    with pytest.raises(GateError, match="share a name"):
        load_benign_corpora(twice)


def test_lab_corpus_adapter(tmp_path):
    events = benign_events(30)
    manifest = write_corpus(tmp_path, [
        {"id": h, "split": "test", "host": h, "events": [e for e in events if e["Computer"] == h]}
        for h in ("host-a", "host-b", "host-c")])
    cfg = yaml.safe_load((ROOT / "rulegate.yaml").read_text(encoding="utf-8"))
    cfg["benign"]["public_manifests"] = []
    cfg["benign"]["manifests"] = [str(manifest)]
    [lab] = load_benign_corpora(cfg)
    assert lab.name == "lab" and lab.n == 30 and set(lab.hosts) == {"host-a", "host-b", "host-c"}
    assert lab.hosts["host-a"]["events"] == 10 and len(lab.fingerprint) == 64


def _real_dev_available():
    cache = ROOT / "data" / "cache"
    return (cache / "e2m-lsassy-comsvcs.evtx").exists() and (cache / "public" / "prepared").exists()


V02_RULE = ROOT / "tests" / "fixtures" / "rules" / "lsass_suspicious_access_v02.yml"


@pytest.mark.skipif(not _real_dev_available(), reason="run `rulegate datasets fetch` and `prepare` first")
@pytest.mark.parametrize("rule, alerts", [(V02_RULE, 120), (OWN_RULE, 26)])
def test_real_dev_evaluation_of_the_rule_versions(rule, alerts):
    """Recorded measurements on tuning data only: both versions detect the 6 dev scenarios
    (2 clusters); the v0.2 rule alerts on 120 of 236 eligible benign dev events, the revised
    rule on 26. Both stay far above the budget, so both FAIL the absolute FP check."""
    cfg = yaml.safe_load((ROOT / "rulegate.yaml").read_text(encoding="utf-8"))
    cfg["manifests"] = [str(ROOT / m) for m in cfg["manifests"]]
    cfg["cache_dir"] = str(ROOT / cfg["cache_dir"])
    cfg["benign"]["public_manifests"] = [str(ROOT / m) for m in cfg["benign"]["public_manifests"]]
    cfg["benign"]["public_cache_dir"] = str(ROOT / cfg["benign"]["public_cache_dir"])
    r = evaluate_rules(cfg, [rule], dev_only=True)
    c = {x["check"]: x for x in r["rules"][0]["checks"]}
    assert r["mode"] == "evaluate-dev" and all(s["split"] == "dev" for s in r["scenarios"])
    assert (c["recall"]["detected"], c["recall"]["scenarios"], c["recall"]["clusters"]) == (6, 6, 2)
    assert c["recall"]["verdict"] == "INCONCLUSIVE"
    assert c["false_positive_rate"]["eligible_events"] == 236 and c["false_positive_rate"]["alerts"] == alerts
    assert r["verdict"] == "FAIL"


def test_cluster_bound_uses_the_detected_share_of_clusters():
    # 6 scenarios in 3 clusters, 3 detected: k_eff = round(3 * 3 / 6) = 2 of 3 clusters.
    half = {f"s{i}": i % 2 == 0 for i in range(6)}
    r = _recall(half, **{f"s{i}": {"cluster": f"c{i // 2}"} for i in range(6)})
    assert r["clusters"] == 3 and r["clusters_detected_eff"] == 2
    assert r["cluster_lower"] == pytest.approx(0.135350, abs=1e-6)  # SciPy beta.ppf(0.05, 2, 2)
    assert r["cluster_upper"] == pytest.approx(0.983048, abs=1e-6)
    assert r["verdict"] == "INCONCLUSIVE"


def _measured(ident, detected, violations=(), expected=1, background=1):
    return {"id": ident, "detected": detected, "must_not_alert_alerts": len(violations),
            "_violations": list(violations), "expected_events": expected,
            "must_not_alert_events": background}


@pytest.mark.parametrize("lost, max_lost, verdict", [(0, 0, "PASS"), (1, 0, "FAIL"), (1, 1, "PASS"),
                                                     (2, 1, "FAIL")])
def test_regression_check_counts_every_lost_detection(lost, max_lost, verdict):
    ids = [f"s{i}" for i in range(3)]
    scenarios = {i: _loaded(i) for i in ids}
    base = [_measured(i, True) for i in ids]
    cand = [_measured(i, n >= lost) for n, i in enumerate(ids)]
    settings = gate_settings({"gate": {"regression": {"max_lost": max_lost}}})
    r = regression_check(base, cand, scenarios, settings)
    assert r["verdict"] == verdict and len(r["lost"]) == lost


@pytest.mark.parametrize("count, limit, verdict", [(0, 0, "PASS"), (1, 0, "FAIL"), (2, 2, "PASS"),
                                                   (3, 2, "FAIL")])
def test_must_not_alert_limit_is_exact(count, limit, verdict):
    settings = gate_settings({"gate": {"must_not_alert": {"max": limit}}})
    rows = [_measured("a", True, [f"r{i}" for i in range(count)])]
    assert must_not_alert_check(rows, settings)["verdict"] == verdict
    base = [_measured("a", True)]
    assert must_not_alert_check(rows, settings, baseline=base)["verdict"] == verdict


TRIVIAL_RULE = """title: Any access to LSASS
id: 7f1a2b3c-0000-4000-8000-000000000001
status: test
logsource: {product: windows, category: process_access}
detection:
  selection:
    TargetImage|endswith: '\\\\lsass.exe'
  condition: selection
level: high
"""


@pytest.mark.skipif(not _real_dev_available(), reason="run `rulegate datasets fetch` and `prepare` first")
def test_trivial_rule_fails(tmp_path):
    """Audit point 1: a rule that matches every access to LSASS reached 3/3 PASS in v0.2. On
    the dev data it still detects every scenario, and it fails on labelled background activity."""
    rule = tmp_path / "trivial.yml"
    rule.write_text(TRIVIAL_RULE, encoding="utf-8")
    cfg = yaml.safe_load((ROOT / "rulegate.yaml").read_text(encoding="utf-8"))
    cfg["manifests"] = [str(ROOT / m) for m in cfg["manifests"]]
    cfg["cache_dir"] = str(ROOT / cfg["cache_dir"])
    cfg["benign"]["public_manifests"] = [str(ROOT / m) for m in cfg["benign"]["public_manifests"]]
    cfg["benign"]["public_cache_dir"] = str(ROOT / cfg["benign"]["public_cache_dir"])
    r = evaluate_rules(cfg, [rule], dev_only=True)
    c = {x["check"]: x for x in r["rules"][0]["checks"]}
    assert c["recall"]["detected"] == 6
    assert c["must_not_alert"]["verdict"] == "FAIL" and c["must_not_alert"]["count"] > 0
    assert r["verdict"] == "FAIL"


def test_duplicated_condition_changes_no_measurement_and_no_verdict(demo_cfg):
    """v0.3.0 doubled every count of a rule whose condition list repeats an item (benign alerts
    6 -> 12, FP rate per 10k 82.4 -> 164.8 on the demo data). The engine now counts events."""
    cfg, out = demo_cfg
    base_text = read_rule_file(out / "rules" / "baseline.yml")
    dup_text = base_text.replace("    condition: selection", "    condition:\n        - selection\n        - selection")
    assert dup_text != base_text
    base = load_rule_version("baseline", "rules/baseline.yml", base_text)
    dup = load_rule_version("candidate", "rules/dup.yml", dup_text)
    assert len(dup.queries) == 2 and len(base.queries) == 1
    same = compare_rules(cfg, base, base)
    doubled = compare_rules(cfg, base, dup)
    assert doubled["verdict"] == same["verdict"] == "PASS"
    assert doubled["measurements"]["candidate"] == same["measurements"]["candidate"]
    strip = ("source",)
    assert [{k: v for k, v in c.items() if k not in strip} for c in doubled["context_checks"]] == \
           [{k: v for k, v in c.items() if k not in strip} for c in same["context_checks"]]
    fp = {c["check"]: c for c in doubled["context_checks"]}["false_positive_rate"]
    assert fp["alerts"] == 6
    ev = evaluate_rules(cfg, [out / "rules" / "baseline.yml"])
    ev_rule = ev["rules"][0]
    tmp = out / "rules" / "dup-tmp.yml"
    tmp.write_text(dup_text, encoding="utf-8")
    try:
        ev_dup = evaluate_rules(cfg, [tmp])["rules"][0]
    finally:
        tmp.unlink()
    assert ev_dup["measurements"] == ev_rule["measurements"]
    assert [c["verdict"] for c in ev_dup["checks"]] == [c["verdict"] for c in ev_rule["checks"]]


# --- 0.5: an excessive false-positive increase and a retired rule fail ---------------------

def _fp_corpus():
    return _corpus("presumed_benign", n=15_000)


def _alerts(n, host="h0"):
    return [{"Computer": host, "SourceImage": "C:\\x.exe", "GrantedAccess": "0x1010", "_rulegate_event": f"{host}-{i}"}
            for i in range(n)]


@pytest.mark.parametrize(("new", "verdict"), [(0, "PASS"), (1, "INCONCLUSIVE"), (3, "INCONCLUSIVE"), (12, "FAIL")])
def test_fp_increase_fails_only_when_the_new_rate_alone_exceeds_the_budget(new, verdict):
    from rulegate.gate import fp_increase_check
    corpus = _fp_corpus()  # 15,000 events: 3 new alerts are 2 per 10k, lower bound below the budget
    alerts = [a for i in range(new) for a in _alerts(1, f"h{i % 3}")]
    for i, a in enumerate(alerts):
        a["_rulegate_event"] = str(i)
    check = fp_increase_check({"_keys": [], "_alerts": []},
                              {"_keys": [a["_rulegate_event"] for a in alerts], "_alerts": alerts},
                              gate_settings({}), corpus)
    assert check["verdict"] == verdict, check
    if new:
        assert check["new_per_10k"] == pytest.approx(new * 10_000 / 15_000)
        assert (check["new_lower_per_10k"] > 2) == (verdict == "FAIL")


def test_retiring_an_active_rule_fails_but_keeping_it_retired_does_not(demo_cfg):
    cfg, out = demo_cfg
    base_text = read_rule_file(out / "rules" / "baseline.yml")
    for status in ("deprecated", "unsupported"):
        cand = load_rule_version("candidate", "rules/c.yml", base_text.replace("status: test", f"status: {status}"))
        assert cand.disabled and cand.describe()["sigma_status"] == status
        r = compare_rules(cfg, load_rule_version("baseline", "rules/b.yml", base_text), cand)
        assert r["verdict"] == "FAIL" and checks_by_name(r)["rule_status"]["verdict"] == "FAIL"
    retired = base_text.replace("status: test", "status: deprecated")
    both = compare_rules(cfg, load_rule_version("baseline", "rules/b.yml", retired),
                         load_rule_version("candidate", "rules/c.yml", retired))
    assert checks_by_name(both)["rule_status"]["verdict"] == "PASS"
    unset = load_rule_version("candidate", "rules/c.yml", base_text.replace("status: test\n", ""))
    assert unset.sigma_status is None and not unset.disabled
