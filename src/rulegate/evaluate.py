"""Evaluation: recall on attack datasets, FP on the benign test corpus, exit code."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .benign import Corpus, load_corpus
from .datasets import DatasetError, Scenario, cached_path, iter_events, load_manifest
from .engine import convert_rule, load_events, load_rule, run_rule
from .metrics import concentration, fp_status, recall, score_scenario


def load_config(path: str | Path) -> dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def attack_scenarios(cfg: dict[str, Any]) -> list[Scenario]:
    scenarios = [s for m in cfg["manifests"] for s in load_manifest(m)]
    for s in scenarios:
        if s.source_type == "benign_lab":
            raise DatasetError(f"{s.id}: benign_lab datasets belong under benign.manifests, "
                               "where the common denominator is applied")
    return scenarios


def prepare_rules(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Load and convert gating then reference rules; conversion errors are recorded."""
    files = [(p, "gating") for p in sorted(Path(cfg["rules"]["gating"]).glob("*.yml"))]
    files += [(p, "reference") for p in sorted(Path(cfg["rules"]["reference"]).glob("*.yml"))]
    rules = []
    for path, role in files:
        entry: dict[str, Any] = {"file": path.as_posix(), "role": role, "error": None,
                                 "by_source": {}, "_scored": {}}
        try:
            rule = load_rule(path)
            entry["title"] = rule.title
            entry["_tags"] = {str(t).lower() for t in rule.tags}
            entry["_queries"] = convert_rule(path)
        except Exception as exc:  # report, do not crash the whole run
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
            except Exception as exc:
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
        except Exception as exc:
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
    """1 if a gating rule errors, fails recall on public_attack, or has FP FAIL; else 0.

    Missing public_attack recall fails closed. FP INCONCLUSIVE does not block (v0.2).
    Reference rules never affect the exit code.
    """
    for entry in rules:
        if entry["role"] != "gating":
            continue
        real = entry["by_source"].get("public_attack")
        if entry["error"] or real is None or real["recall_status"] != "PASS":
            return 1
        if entry.get("fp", {}).get("status") == "FAIL":
            return 1
    return 0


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
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "thresholds": th,
        "scenarios": scenarios,
        "benign": corpus.summary() if corpus is not None else {"present": False},
        "rules": rules,
        "exit_code": compute_exit_code(rules),
    }
