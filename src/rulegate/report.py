"""Markdown and JSON reports. Results are always grouped by source type."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .datasets import SOURCE_TYPES

SOURCE_LABELS = {
    "public_attack": "Public attack datasets",
    "benign_lab": "Benign lab corpus",
    "synthetic": "Synthetic fixtures",
}


def _row(cells: list[str]) -> str:
    return "| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |"


def render_markdown(ev: dict[str, Any]) -> str:
    th = ev["thresholds"]
    out = [
        f"# RuleGate report: {ev['title']}",
        "",
        f"- RuleGate {ev['version']}, generated {ev['generated_at']}",
        (f"- Thresholds: recall >= {th['recall_min']:.0%}, FP <= {th['fp_per_10k_max']} per 10k benign events, "
        f"benign corpus >= {th['min_benign_events']} events"),
        ("- Recall = scenarios where the rule alerts on at least one *expected* event / applicable scenarios. "
        "Alerts on other events of an attack file are not true positives."),
        "- Gating rules (`rules/rulegate/`) decide the exit code; reference rules (`rules/sigmahq/`) never block.",
        "",
    ]
    run = ev.get("test_run")
    if run:
        retry = f", retry of {', '.join(r[:12] for r in run['retry_of'])}" if run["retry_of"] else ""
        out += [(f"**Single test run {run['run_id'][:12]}: {run['status']} verdict** (corpus "
                f"{run['corpus_sha256'][:12]}, config {run['config_sha256'][:12]}, HEAD "
                f"{run['head_commit'][:12]}{retry}). Recorded in the test-run log."), ""]

    for source in SOURCE_TYPES:
        scenarios = [s for s in ev["scenarios"] if s["source_type"] == source]
        if not scenarios:
            continue
        out += [f"## {SOURCE_LABELS[source]} ({source})", ""]
        if source == "benign_lab":
            out += ["Benign scenarios feed the FP rate only; see the FP column below.", ""]
            continue
        out += [_row(["Rule", "Role", "Recall", "Recall status", "FP status"]),
                _row(["---"] * 5)]
        for rule in ev["rules"]:
            if rule["error"]:
                out.append(_row([rule["file"], rule["role"], "ERROR", "ERROR", "-"]))
                continue
            r = rule["by_source"].get(source)
            if r is None:
                continue
            out.append(_row([rule["file"], rule["role"], r["recall_display"], r["recall_status"],
                             rule["fp"]["status"]]))
        out += ["", "### Per-scenario detail", "",
                _row(["Rule"] + [s["id"] for s in scenarios]), _row(["---"] * (len(scenarios) + 1))]
        for rule in ev["rules"]:
            if rule["error"] or source not in rule["by_source"]:
                continue
            per = {x["scenario_id"]: x for x in rule["by_source"][source]["scenarios"]}
            cells = []
            for s in scenarios:
                x = per.get(s["id"])
                if x is None:
                    cells.append("n/a")
                else:
                    mark = "detected" if x["detected"] else "missed"
                    cells.append(f"{mark} ({x['true_positive_alerts']} expected / {x['alerts']} alerts)")
            out.append(_row([rule["file"], *cells]))
        out.append("")

    out += render_fp_section(ev)

    out += ["## Datasets", "", _row(["Scenario", "Source type", "Events", "Source", "Author", "License", "SHA-256"]),
            _row(["---"] * 7)]
    for s in ev["scenarios"]:
        out.append(_row([s["id"], s["source_type"], str(s["events"]), s.get("source", ""), s.get("author", ""),
                         s.get("license", ""), s["sha256"][:16] + "..."]))
    errors = [r for r in ev["rules"] if r["error"]]
    if errors:
        out += ["", "## Rule errors", ""] + [f"- `{r['file']}`: {r['error']}" for r in errors]
    gate = {0: "PASS", 1: "FAIL", 2: "ERROR", 3: "INCONCLUSIVE"}.get(ev["exit_code"], "ERROR")
    out += ["", f"**Gate: {gate}** (exit code {ev['exit_code']})", ""]
    return "\n".join(out)


def _fmt(x: float | None, digits: int = 2) -> str:
    return "-" if x is None else f"{x:.{digits}f}"


def _top(items: list[dict[str, Any]]) -> str:
    return f"{items[0]['value']} ({items[0]['share']:.0%})" if items else "-"


def render_fp_section(ev: dict[str, Any]) -> list[str]:
    th = ev["thresholds"]
    benign = ev.get("benign", {"present": False})
    out = ["## False positives (benign_lab, test part)", ""]
    if not benign["present"]:
        return [*out, "No benign corpus: FP status is `INCONCLUSIVE (no benign corpus)` for every rule.", ""]

    validity = "valid" if benign["valid"] else "INVALID: " + "; ".join(benign["invalid_reasons"])
    out += [
        (f"- Common denominator N = **{benign['n']}** eligible events (Sysmon EID 10, Sysmon channel, "
        f"LSASS target, valid base fields, duplicates removed). The same N is used for every rule."),
        f"- Corpus: {validity}",
        (f"- Verdict: with N >= {th['min_benign_events']}, PASS if the 95% one-sided Poisson upper "
        f"bound on A x 10,000 / N is <= {th['fp_per_10k_max']}, FAIL if the lower bound is above "
        f"it, INCONCLUSIVE otherwise; concentration is an indicator only."),
        "",
        _row(["Exclusion step", "Events removed"]), _row(["---"] * 2),
    ]
    out += [_row([step, str(count)]) for step, count in benign["exclusions"].items()]
    out += ["", _row(["Rule", "Role", "A", "Rate /10k", "FP status", "95% bounds /10k",
                      "Top host", "Top process", "Concentrated", "Alerts outside N"]),
            _row(["---"] * 10)]
    for rule in ev["rules"]:
        fp = rule["fp"]
        conc = fp.get("concentration") or {}
        out.append(_row([
            rule["file"], rule["role"], str(fp["alerts"]), _fmt(fp["per_10k"]), fp["status"],
            f"{_fmt(fp['lower_bound_per_10k'])} - {_fmt(fp['upper_bound_per_10k'])}",
            _top(conc.get("by_host", [])), _top(conc.get("by_process", [])),
            "yes" if conc.get("concentrated") else "no", str(fp.get("alerts_outside_denominator", 0)),
        ]))
    return [*out, ""]


def write_reports(ev: dict[str, Any], md_path: str | Path) -> tuple[Path, Path]:
    md = Path(md_path)
    md.parent.mkdir(parents=True, exist_ok=True)
    md.write_text(render_markdown(ev), encoding="utf-8")
    js = md.with_suffix(".json")
    js.write_text(json.dumps(ev, indent=2), encoding="utf-8")
    return md, js
