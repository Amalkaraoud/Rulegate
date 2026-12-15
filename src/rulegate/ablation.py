"""Rule ablations on the dev part of the benign corpus (protocol 7.1).

Dev only: the manifest given to ``run_ablation`` must hold dev datasets only. A
test entry is refused before any file is opened (``benign.SplitError``), so the
sealed test part can never inform tuning.

Variants are built in memory from the rule YAML and converted directly; they are
never written under ``rules/``. Results never affect any exit code.

1. Per value: for each list value of a selection field, the variant keeping only
   that value (dev matches and rate) and the leave-one-out variant without it
   (recall on public_attack and dev rate). Scenarios detected by the full rule but
   not by the leave-one-out variant are detected *only* through that value.
2. Per filter: one variant with each negated ``filter*`` block disabled, to show the
   noise it removes and what it costs in recall.
3. Top noise: the 10 most frequent (SourceImage, GrantedAccess, first CallTrace
   module) tuples among the dev matches of the full rule.

Every dev rate uses the dev denominator built with the definition of protocol 4.1.
"""

from __future__ import annotations

import copy
from collections import Counter
from collections.abc import Iterator
from fractions import Fraction
from pathlib import Path
from typing import Any

import yaml

from .benign import build_corpus, load_benign_manifest, lower_keys
from .datasets import cached_path, iter_events
from .engine import convert_rule, load_events, run_rule
from .evaluate import attack_scenarios
from .metrics import recall, score_scenario
from .report import _row
from .safeio import load_yaml_file

# Disables a filter without editing the condition: the field never exists, so the
# block is always false and "not filter" is always true.
_NEVER = {"RuleGateAblationNever": "rulegate-ablation-never-matches"}


def _rule_files(cfg: dict[str, Any]) -> list[tuple[Path, str]]:
    files = [(p, "gating") for p in sorted(Path(cfg["rules"]["gating"]).glob("*.yml"))]
    return files + [(p, "reference") for p in sorted(Path(cfg["rules"]["reference"]).glob("*.yml"))]


def _is_filter(name: str) -> bool:
    return name.lower().startswith("filter")


def _maps(block: Any) -> list[tuple[int | None, dict[str, Any]]]:
    if isinstance(block, dict):
        return [(None, block)]
    if isinstance(block, list):
        return [(i, m) for i, m in enumerate(block) if isinstance(m, dict)]
    return []


def value_variants(rule: dict[str, Any]) -> Iterator[tuple[str, str, Any, dict[str, Any], dict[str, Any]]]:
    """Yield (selection, field, value, only-variant, leave-one-out variant)."""
    detection = rule["detection"]
    for name, block in detection.items():
        if name == "condition" or _is_filter(name):
            continue
        for index, mapping in _maps(block):
            for field, values in mapping.items():
                if not isinstance(values, list) or len(values) < 2 or "|all" in field.lower():
                    continue
                for value in values:
                    only, loo = copy.deepcopy(rule), copy.deepcopy(rule)
                    if index is None:
                        only["detection"][name][field] = [value]
                        loo["detection"][name][field] = [v for v in values if v != value]
                    else:  # list of maps (OR): isolate the map holding the value
                        only["detection"][name] = [dict(mapping, **{field: [value]})]
                        loo["detection"][name][index][field] = [v for v in values if v != value]
                    yield name, field, value, only, loo


def filter_variants(rule: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (filter name, variant with that filter disabled). Negated filters only."""
    condition = rule["detection"].get("condition")
    if not isinstance(condition, str) or "not" not in condition.lower().split():
        return
    for name in rule["detection"]:
        if _is_filter(name):
            variant = copy.deepcopy(rule)
            variant["detection"][name] = dict(_NEVER)
            yield name, variant


def _first_module(calltrace: Any) -> str:
    first = str(calltrace or "").split("|", 1)[0]
    return first.split("+", 1)[0] or "-"


def top_noise(alerts: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    counts: Counter[tuple[str, str, str]] = Counter()
    for alert in alerts:
        ev = lower_keys(alert)
        counts[(str(ev.get("sourceimage") or "-"), str(ev.get("grantedaccess") or "-"),
                _first_module(ev.get("calltrace")))] += 1
    return [{"source_image": s, "granted_access": g, "first_calltrace_module": m, "matches": c}
            for (s, g, m), c in counts.most_common(limit)]


class _Measure:
    """Run variants against the dev corpus and the applicable attack scenarios."""

    def __init__(self, dev_events: list[dict[str, Any]], scenarios: list[tuple[Any, Any]]):
        self.n = len(dev_events)
        self.dev = load_events(dev_events)[0]
        self.scenarios = scenarios  # (Scenario, connection)

    def rate(self, matches: int) -> float | None:
        return float(Fraction(matches * 10_000, self.n)) if self.n else None

    def run(self, rule: dict[str, Any], tags: set[str]) -> dict[str, Any]:
        queries = convert_rule(yaml.safe_dump(rule, sort_keys=False, allow_unicode=True))
        dev_alerts = run_rule(self.dev, "variant", queries)
        results = [score_scenario(s.id, run_rule(conn, "variant", queries), s.expected)
                   for s, conn in self.scenarios if f"attack.{s.technique.lower()}" in tags]
        rc = recall(results) if results else None
        return {"dev_matches": len(dev_alerts), "dev_per_10k": self.rate(len(dev_alerts)),
                "recall": rc.display() if rc else "n/a",
                "detected": sorted(r.scenario_id for r in results if r.detected), "_alerts": dev_alerts}

    def close(self) -> None:
        self.dev.close()
        for _, conn in self.scenarios:
            conn.close()


def ablate_rule(path: Path, role: str, m: _Measure) -> dict[str, Any]:
    rule = load_yaml_file(path)
    tags = {str(t).lower() for t in rule.get("tags") or []}
    full = m.run(rule, tags)
    out: dict[str, Any] = {"file": path.name, "role": role, "dev_matches": full["dev_matches"],
                           "dev_per_10k": full["dev_per_10k"], "recall": full["recall"],
                           "values": [], "filters": [], "top_noise": top_noise(full.pop("_alerts"))}
    for selection, field, value, only, loo in value_variants(rule):
        o, lo = m.run(only, tags), m.run(loo, tags)
        out["values"].append({
            "selection": selection, "field": field, "value": value,
            "only_dev_matches": o["dev_matches"], "only_dev_per_10k": o["dev_per_10k"],
            "only_through_value": sorted(set(full["detected"]) - set(lo["detected"])),
            "without_recall": lo["recall"], "without_dev_matches": lo["dev_matches"],
            "without_dev_per_10k": lo["dev_per_10k"],
        })
    for name, variant in filter_variants(rule):
        v = m.run(variant, tags)
        out["filters"].append({"filter": name, "without_dev_matches": v["dev_matches"],
                               "noise_removed": v["dev_matches"] - full["dev_matches"],
                               "without_recall": v["recall"]})
    return out


def run_ablation(cfg: dict[str, Any], dev_manifest: str | Path) -> dict[str, Any]:
    """Ablations of every configured rule on the dev corpus of `dev_manifest`."""
    corpus = build_corpus(load_benign_manifest(dev_manifest), cfg, split="dev")  # refuses test entries
    # Ablations guide tuning, so they read dev attack scenarios only: a held-out scenario
    # seen here could no longer judge the tuned rule.
    scenarios = [(s, load_events(iter_events(cached_path(s, cfg["cache_dir"])))[0])
                 for s in attack_scenarios(cfg) if s.split == "dev"]
    m = _Measure(corpus.eligible, scenarios)
    try:
        rules = [ablate_rule(path, role, m) for path, role in _rule_files(cfg)]
    finally:
        m.close()
    return {"split": "dev", "dev_n": corpus.n, "dev_valid": corpus.valid,
            "dev_invalid_reasons": corpus.invalid_reasons, "exclusions": dict(corpus.exclusions),
            "scenarios": [s.id for s, _ in scenarios], "rules": rules}


def _f(x: float | None) -> str:
    return "-" if x is None else f"{x:.2f}"


def render_ablation(result: dict[str, Any]) -> str:
    validity = "valid" if result["dev_valid"] else "INVALID: " + "; ".join(result["dev_invalid_reasons"])
    out = ["# Ablation (dev part only)", "",
           (f"- Dev denominator N = **{result['dev_n']}** eligible events (protocol 4.1 applied to dev). "
           f"Corpus: {validity}"),
           "- Ablations inform tuning only and never affect any exit code. The test part is not read.", ""]
    for r in result["rules"]:
        out += [f"## {r['file']} ({r['role']})", "",
                f"Full rule: {r['dev_matches']} dev matches ({_f(r['dev_per_10k'])} /10k), recall {r['recall']}.", ""]
        if r["values"]:
            out += [_row(["Selection", "Field", "Value", "Dev matches (only)", "/10k", "Detected only through it",
                          "Recall without", "Dev /10k without"]), _row(["---"] * 8)]
            out += [_row([v["selection"], v["field"], str(v["value"]), str(v["only_dev_matches"]),
                          _f(v["only_dev_per_10k"]), ", ".join(v["only_through_value"]) or "-",
                          v["without_recall"], _f(v["without_dev_per_10k"])]) for v in r["values"]]
            out.append("")
        if r["filters"]:
            out += [_row(["Filter disabled", "Dev matches", "Noise removed by filter", "Recall without"]),
                    _row(["---"] * 4)]
            out += [_row([f["filter"], str(f["without_dev_matches"]), str(f["noise_removed"]), f["without_recall"]])
                    for f in r["filters"]]
            out.append("")
        if r["top_noise"]:
            out += [_row(["SourceImage", "GrantedAccess", "First CallTrace module", "Dev matches"]), _row(["---"] * 4)]
            out += [_row([t["source_image"], t["granted_access"], t["first_calltrace_module"], str(t["matches"])])
                    for t in r["top_noise"]]
            out.append("")
    return "\n".join(out)
