"""Evaluation: recall on attack datasets, FP on the benign test corpus, exit code."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

from . import __version__
from .benign import Corpus, load_corpus
from .datasets import Scenario, cached_path, check_scenario_splits, iter_events, load_manifest
from .engine import convert_rule, load_events, load_rule, run_rule
from .metrics import concentration, fp_status, recall, score_scenario
from .safeio import load_yaml_file


def load_config(path: str | Path) -> dict[str, Any]:
    data = load_yaml_file(path)
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a YAML mapping")
    return data


# Known configuration keys: a misspelt key would be ignored silently (for example a
# misspelt benign section measures no FP), so the CLI refuses unknown keys.
CONFIG_KEYS: dict[str, set[str] | None] = {
    "thresholds": None, "rules": {"gating", "reference"}, "manifests": None, "cache_dir": None,
    "datasets": None, "gate": None, "testrun": {"log"}, "sizing": None, "fields": None,
    "benign": {"public_manifests", "public_cache_dir", "jsonl_manifests", "manifests", "denominator", "validity"},
}


def config_problems(cfg: dict[str, Any]) -> list[str]:
    """Unknown top-level keys, and unknown keys of the sections listed in CONFIG_KEYS
    (``gate`` is checked by gate_settings)."""
    problems = [f"unknown setting {k!r}" for k in cfg if k not in CONFIG_KEYS]
    for section, known in CONFIG_KEYS.items():
        value = cfg.get(section)
        if known is not None and isinstance(value, dict):
            problems += [f"unknown setting {section}.{k}" for k in value if k not in known]
    return problems


def attack_scenarios(cfg: dict[str, Any]) -> list[Scenario]:
    """Scenarios of every attack manifest; load_manifest refuses benign_lab entries."""
    scenarios = [s for m in cfg["manifests"] for s in load_manifest(m)]
    check_scenario_splits(scenarios)
    return scenarios


RULE_PATTERNS = ("*.yml", "*.yaml")  # the gate (cli._gating_rules) reads both


def rule_files(cfg: dict[str, Any]) -> list[tuple[Path, str]]:
    """Gating then reference rule files (.yml and .yaml), each folder sorted by name."""
    out: list[tuple[Path, str]] = []
    for role in ("gating", "reference"):
        folder = Path(cfg["rules"][role])
        out += [(p, role) for p in sorted({p for pattern in RULE_PATTERNS for p in folder.glob(pattern)})]
    return out


def prepare_rules(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Load and convert gating then reference rules; conversion errors are recorded."""
    rules = []
    for path, role in rule_files(cfg):
        entry: dict[str, Any] = {"file": path.as_posix(), "role": role, "error": None,
                                 "by_source": {}, "_scored": {}}
        try:
            rule = load_rule(path)
            entry["title"] = rule.title
            entry["_tags"] = {str(t).lower() for t in rule.tags}
            entry["_queries"] = convert_rule(path)
        except Exception as exc:  # noqa: BLE001 # report, do not crash the whole run
            entry["error"] = f"{type(exc).__name__}: {exc}"
        rules.append(entry)
    return rules


def measure_attack(cfg: dict[str, Any], rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    info = []
    for s in attack_scenarios(cfg):
        conn, n = load_events(iter_events(cached_path(s, cfg["cache_dir"])))
        info.append({"id": s.id, "source_type": s.source_type, "technique": s.technique, "events": n,
                     "sha256": s.sha256, "url": s.url,
                     **{k: str(v) for k, v in s.meta.items() if k in ("source", "author", "license", "title")}})
        for entry in rules:
            if entry["error"] or f"attack.{s.technique.lower()}" not in entry["_tags"]:
                continue
            try:
                alerts = run_rule(conn, entry["file"], entry["_queries"])
            except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
                entry["error"] = f"{type(exc).__name__} on {s.id}: {exc}"
                continue
            entry["_scored"].setdefault(s.source_type, []).append(score_scenario(s.id, alerts, s.expected))
        conn.close()
    return info


def measure_benign(corpus: Corpus | None, rules: list[dict[str, Any]], th: dict[str, Any]) -> None:
    """Fill entry['fp'] for every rule. Every rule shares the same denominator N."""
    if corpus is None:
        for entry in rules:
            entry["fp"] = vars(fp_status(0, 0, th["fp_per_10k_max"], th["min_benign_events"], corpus=False))
        return
    invalid = "; ".join(corpus.invalid_reasons) or None
    conn, _ = load_events(corpus.eligible)
    conn_out = load_events(corpus.excluded_in_scope)[0] if corpus.excluded_in_scope else None
    for entry in rules:
        if entry["error"]:
            entry["fp"] = vars(fp_status(0, corpus.n, th["fp_per_10k_max"], th["min_benign_events"],
                                         invalid_reason="rule error"))
            continue
        try:
            alerts = run_rule(conn, entry["file"], entry["_queries"])
            outside = run_rule(conn_out, entry["file"], entry["_queries"]) if conn_out else []
        except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
            entry["error"] = f"{type(exc).__name__} on benign corpus: {exc}"
            entry["fp"] = vars(fp_status(0, corpus.n, th["fp_per_10k_max"], th["min_benign_events"],
                                         invalid_reason="rule error"))
            continue
        fp = fp_status(len(alerts), corpus.n, th["fp_per_10k_max"], th["min_benign_events"],
                       invalid_reason=invalid)
        entry["fp"] = {**vars(fp), "alerts_outside_denominator": len(outside),
                       "concentration": concentration(alerts)}
    conn.close()
    if conn_out:
        conn_out.close()


def finalize_recall(rules: list[dict[str, Any]], th: dict[str, Any]) -> None:
    for entry in rules:
        for source, results in entry.pop("_scored", {}).items():
            rc = recall(results)
            entry["by_source"][source] = {
                "detected": rc.detected, "applicable": rc.applicable, "recall": rc.ratio,
                "recall_display": rc.display(), "recall_status": rc.status(th["recall_min"]),
                "scenarios": [dict(vars(r), unexpected_alerts=r.unexpected_alerts) for r in results],
            }
        entry.pop("_tags", None)
        entry.pop("_queries", None)


def compute_exit_code(rules: list[dict[str, Any]]) -> int:
    """Worst outcome over the gating rules: 2 ERROR, 1 FAIL, 3 INCONCLUSIVE, 0 PASS.

    A rule error or a missing public_attack recall is an ERROR (never a PASS). Recall and
    FP INCONCLUSIVE now exit 3: v0.2 let FP INCONCLUSIVE through with exit 0 (audit
    point 6). Reference rules never affect the exit code.
    """
    worst = 0
    order = {0: 0, 3: 1, 1: 2, 2: 3}
    for entry in rules:
        if entry["role"] != "gating":
            continue
        real = entry["by_source"].get("public_attack")
        if entry["error"] or real is None or real.get("recall_status") in (None, "N/A"):
            code = 2
        else:
            statuses = [real["recall_status"], str(entry.get("fp", {}).get("status", "INCONCLUSIVE"))]
            if any(s == "FAIL" for s in statuses):
                code = 1
            elif any(s.startswith("INCONCLUSIVE") for s in statuses):
                code = 3
            else:
                code = 0
        worst = max(worst, code, key=lambda c: order[c])
    return worst


def evaluate(cfg: dict[str, Any]) -> dict[str, Any]:
    th = cfg["thresholds"]
    rules = prepare_rules(cfg)
    scenarios = measure_attack(cfg, rules)
    corpus = load_corpus(cfg)
    measure_benign(corpus, rules, th)
    finalize_recall(rules, th)
    return {
        "title": "T1003.001 LSASS memory access (Sysmon EID 10)",
        "version": __version__,
        "generated_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "thresholds": th,
        "scenarios": scenarios,
        "benign": corpus.summary() if corpus is not None else {"present": False},
        "rules": rules,
        "exit_code": compute_exit_code(rules),
    }
