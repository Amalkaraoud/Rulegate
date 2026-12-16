"""Report formats for gate results: Markdown, JSON, standalone HTML, SARIF, GitHub summary.

All formats are rendered from the same result dictionary (``gate.evaluate_rules`` or
``gate.compare_rules``); none adds a number that the JSON does not hold. HTML escapes
every value taken from rules or datasets, has no script and no external resource, and
uses black text on a white background.
"""

from __future__ import annotations

import html
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

FORMATS = ("md", "json", "html", "sarif", "summary")
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_CHECK_TITLES = {
    "validity": "Rule validity (syntax, log source, field names)",
    "baseline_validity": "Baseline version validity",
    "rule_status": "Rule still in service (Sigma status)",
    "regression": "Regression: scenarios lost or gained",
    "silence": "Detection on applicable labelled scenarios",
    "must_not_alert": "Alerts on labelled background activity",
    "must_not_alert_regression": "New alerts on labelled background activity",
    "recall": "Scenario recall (exact one-sided bound)",
    "false_positive_rate": "Benign false-positive rate (exact one-sided bounds)",
    "fp_increase": "New alerts on benign data",
}


def _f(x: Any, digits: int = 3) -> str:
    if x is None:
        return "n/a"
    if isinstance(x, float):
        return f"{x:.{digits}f}"
    return str(x)


def to_json(result: dict[str, Any]) -> str:
    """Canonical JSON: sorted keys, so two runs differ only in ``generated_at``."""
    return json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n"


def _checks_of(result: dict[str, Any]) -> list[tuple[str, dict[str, Any], bool]]:
    """(rule label, check, gating) for every check in the result."""
    out: list[tuple[str, dict[str, Any], bool]] = []
    if result["mode"].startswith("compare"):
        label = result["candidate"].get("title") or result["candidate"]["source"]
        out += [(label, c, True) for c in result["checks"]]
        out += [(label, c, False) for c in result.get("context_checks", [])]
    else:
        for r in result["rules"]:
            label = r["rule"].get("title") or r["rule"]["source"]
            out += [(label, c, True) for c in r["checks"]]
    return out


def _detail(c: dict[str, Any]) -> str:
    name = c["check"]
    if name == "recall" and "scenarios" in c:
        return (f"{c['detected']}/{c['scenarios']} {c['split']} scenarios ({c['clusters']} clusters); "
                f"95% bounds scenario [{_f(c['lower'])}, {_f(c['upper'])}], "
                f"cluster [{_f(c['cluster_lower'])}, {_f(c['cluster_upper'])}]; target {c['min']}")
    if name == "false_positive_rate" and "eligible_events" in c:
        return (f"{c['alerts']} alerts on {c['eligible_events']:,} eligible events ({c['category']}, "
                f"{c['hosts']} hosts); {_f(c['per_10k'], 2)} per 10k, bounds "
                f"[{_f(c['lower_per_10k'], 2)}, {_f(c['upper_per_10k'], 2)}] (phi {c['overdispersion_phi']}); "
                f"budget {c['budget_per_10k']:g}; {_f(c['alerts_per_host_day'], 1)} alerts per host-day; "
                f"{c['alert_groups']} alert groups")
    if name == "regression":
        lost = ", ".join(x["id"] for x in c["lost"]) or "none"
        new = ", ".join(x["id"] for x in c["new"]) or "none"
        return f"lost: {lost}; new: {new}"
    if name in ("must_not_alert", "must_not_alert_regression"):
        return f"{c['count']} (max {c['max']}) on {c.get('labelled_events', 'n/a')} labelled background events"
    if name == "silence" and "applicable" in c:
        return f"detected {c['detected']} of {c['applicable']} applicable labelled scenarios"
    if name == "fp_increase" and "new_alerts" in c:
        rate = (f"; new-alert rate {_f(c['new_per_10k'], 2)} per 10k, lower bound "
                f"{_f(c['new_lower_per_10k'], 2)} (budget {c['budget_per_10k']:g})"
                if c.get("new_alerts") and c.get("new_per_10k") is not None else "")
        return (f"{c['new_alerts']} new, {c['removed_alerts']} removed on {c['corpus']}; "
                f"{_f(c['new_alerts_per_host_day'], 1)} new alerts per host-day; {c['new_alert_groups']} new groups"
                f"{rate}")
    if name == "rule_status" and "candidate_status" in c:
        return f"status {c['baseline_status'] or 'unset'} -> {c['candidate_status'] or 'unset'}"
    return ""


def _run_details(result: dict[str, Any]) -> str:
    """Engine versions and duration, when the result holds them (older results may not)."""
    text = ""
    engine = result.get("engine")
    if engine:
        text += " Engine: " + ", ".join(f"{k} {v}" for k, v in sorted(engine.items())) + "."
    if "duration_s" in result:
        text += f" Duration {result['duration_s']} s."
    return text


def _md_escape(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(result: dict[str, Any]) -> str:
    lines = [f"# RuleGate {result['mode']}: {_md_escape(result['title'])}", ""]
    if result.get("synthetic_only"):
        lines += ["> **SYNTHETIC DATA - demonstration only. These numbers are not evidence about any rule.**", ""]
    if result["mode"].endswith("-dev"):
        lines += [("> **Tuning run on dev data only.** Held-out scenarios and benign test data were not opened; "
                  "this result does not stand for the frozen evaluation."), ""]
    lines += [(f"**Verdict: {result['verdict']}** (exit code {result['exit_code']}, "
              f"inconclusive policy `{result['settings']['inconclusive_policy']}`)"), ""]
    if result["mode"].startswith("compare"):
        b, c = result["baseline"], result["candidate"]
        lines += ["| Version | Source | SHA-256 |", "|---|---|---|",
                  f"| baseline | `{_md_escape(b['source'])}` | {(b['sha256'] or 'absent')[:12]} |",
                  f"| candidate | `{_md_escape(c['source'])}` | {(c['sha256'] or 'absent')[:12]} |", ""]
        for note in result.get("notes", []):
            lines.append(f"- Note: {_md_escape(note)}")
    lines += ["## Checks", "", "| Rule | Check | Gating | Verdict | Measurement | Reasons |",
              "|---|---|---|---|---|---|"]
    for label, c, gating in _checks_of(result):
        lines.append(f"| {_md_escape(label)} | {_CHECK_TITLES.get(c['check'], c['check'])}"
                     f"{' (' + _md_escape(c['corpus']) + ')' if c.get('corpus') else ''} | "
                     f"{'yes' if gating else 'context'} | **{c['verdict']}** | {_md_escape(_detail(c))} | "
                     f"{_md_escape('; '.join(c.get('reasons', [])))} |")
    lines += ["", "## Scenarios", "", "| Scenario | Split | Cluster | Events in scope | Expected events |",
              "|---|---|---|---:|---:|"]
    for s in result["scenarios"]:
        lines.append(f"| {_md_escape(s['id'])} | {s['split']} | {_md_escape(s['cluster'])} | "
                     f"{s['events_in_scope']} | {s['expected_events_present']} |")
    for title, measured in _measurement_sets(result):
        lines += ["", f"## Per-scenario results: {title}", "",
                  "| Scenario | Detected | Alerts | On expected | Background | Ambiguous | Unexpected |",
                  "|---|---|---:|---:|---:|---:|---:|"]
        for r in measured["scenarios"]:
            lines.append(f"| {_md_escape(r['id'])} | {'yes' if r['detected'] else '**no**'} | {r['alerts']} | "
                         f"{r['expected_alerts']} | {r['must_not_alert_alerts']} | {r['ambiguous_alerts']} | "
                         f"{r['unexpected_alerts']} |")
        for b in measured["benign"]:
            top = ", ".join(f"{_md_escape(x['value'])} ({x['count']})"
                            for x in b["concentration"].get("by_process_access", [])[:3]) or "none"
            lines.append(f"\nBenign `{_md_escape(b['corpus'])}`: {b['alerts']} alerts, {b['alert_groups']} groups; "
                         f"top sources: {top}")
    lines += ["", "## Data", ""]
    for c in result["benign_corpora"]:
        lines.append(f"- Benign corpus `{_md_escape(c['name'])}` ({c['category']}, split {c['split']}): "
                     f"{c['eligible']:,} eligible events on {len(c['hosts'])} hosts; source "
                     f"{_md_escape(c['source'])} ({_md_escape(c['license'])})")
        for q in c["quality"]:
            lines.append(f"  - Data quality: {_md_escape(q)}")
    lines += ["", (f"RuleGate {result['rulegate_version']}, report schema `{result['schema']}`, "
              f"generated {result['generated_at']}, config sha256 {result['config_sha256'][:12]}."
              f"{_run_details(result)}"), ""]
    return "\n".join(lines)


def _measurement_sets(result: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    if result["mode"].startswith("compare"):
        return [("baseline", result["measurements"]["baseline"]),
                ("candidate", result["measurements"]["candidate"])]
    return [(r["rule"].get("title") or r["rule"]["source"], r["measurements"]) for r in result["rules"]]


def render_summary(result: dict[str, Any]) -> str:
    """Short Markdown for $GITHUB_STEP_SUMMARY."""
    lines = [f"### RuleGate: {result['verdict']}", ""]
    if result.get("synthetic_only"):
        lines += ["*Synthetic demonstration data, not evidence.*", ""]
    lines += ["| Check | Verdict | Detail |", "|---|---|---|"]
    for _label, c, gating in _checks_of(result):
        if gating:
            lines.append(f"| {_CHECK_TITLES.get(c['check'], c['check'])} | {c['verdict']} | "
                         f"{_md_escape(_detail(c) or '; '.join(c.get('reasons', [])))} |")
    lines.append("")
    return "\n".join(lines)


_CSS = """
body{background:#fff;color:#000;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
margin:2rem auto;max-width:72rem;padding:0 1rem}
h1{font-size:1.6rem;margin-bottom:.2rem}h2{font-size:1.2rem;margin-top:2rem;border-bottom:1px solid #000}
table{border-collapse:collapse;width:100%;margin:.6rem 0}
th,td{border:1px solid #000;padding:.3rem .5rem;text-align:left;vertical-align:top}
th{font-weight:600}td.n{text-align:right}
.verdict{font-size:1.3rem;font-weight:700;border:2px solid #000;display:inline-block;padding:.2rem .6rem}
.note{border-left:4px solid #000;padding:.3rem .8rem;margin:.8rem 0}code{font-family:ui-monospace,Consolas,monospace}
"""


def _check_title(c: dict[str, Any]) -> str:
    title = _CHECK_TITLES.get(c["check"], c["check"])
    return f"{title} ({c['corpus']})" if c.get("corpus") else title


def _e(x: Any) -> str:
    return html.escape(str(x), quote=True)


def _table(headers: Iterable[str], rows: Iterable[Iterable[Any]], numeric: Iterable[int] = ()) -> str:
    num = set(numeric)
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    numeric_cell = ' class="n"'
    body = "".join("<tr>" + "".join(f"<td{numeric_cell if i in num else ''}>{_e(c)}</td>"
                                     for i, c in enumerate(row)) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_html(result: dict[str, Any]) -> str:
    parts = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width,initial-scale=1">',
             "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
             f"<title>RuleGate {_e(result['mode'])}: {_e(result['title'])}</title><style>{_CSS}</style></head><body>",
             f"<h1>RuleGate {_e(result['mode'])}: {_e(result['title'])}</h1>"]
    if result.get("synthetic_only"):
        parts.append('<p class="note"><strong>Synthetic data, demonstration only.</strong> '
                     "These numbers are not evidence about any rule.</p>")
    if result["mode"].endswith("-dev"):
        parts.append('<p class="note"><strong>Tuning run on dev data only.</strong> Held-out scenarios and '
                     "benign test data were not opened.</p>")
    parts.append(f'<p><span class="verdict">{_e(result["verdict"])}</span> exit code {_e(result["exit_code"])}, '
                 f"inconclusive policy <code>{_e(result['settings']['inconclusive_policy'])}</code></p>")
    for note in result.get("notes", []):
        parts.append(f'<p class="note">{_e(note)}</p>')
    parts.append("<h2>Checks</h2>")
    parts.append(_table(["Rule", "Check", "Gating", "Verdict", "Measurement", "Reasons"],
                        [[label, _check_title(c), "yes" if gating else "context", c["verdict"], _detail(c),
                          "; ".join(c.get("reasons", []))]
                         for label, c, gating in _checks_of(result)]))
    for title, measured in _measurement_sets(result):
        parts.append(f"<h2>Per-scenario results: {_e(title)}</h2>")
        parts.append(_table(["Scenario", "Detected", "Alerts", "On expected", "Background", "Ambiguous", "Unexpected"],
                            [[r["id"], "yes" if r["detected"] else "NO", r["alerts"], r["expected_alerts"],
                              r["must_not_alert_alerts"], r["ambiguous_alerts"], r["unexpected_alerts"]]
                             for r in measured["scenarios"]], numeric=(2, 3, 4, 5, 6)))
        for b in measured["benign"]:
            parts.append(f"<p>Benign <code>{_e(b['corpus'])}</code>: {_e(b['alerts'])} alerts, "
                         f"{_e(b['alert_groups'])} alert groups.</p>")
            conc = b["concentration"].get("by_process_access", [])
            if conc:
                parts.append(_table(["Source image and access mask", "Alerts", "Share"],
                                    [[x["value"], x["count"], f"{x['share']:.0%}"] for x in conc], numeric=(1, 2)))
    parts.append("<h2>Data</h2>")
    parts.append(_table(["Scenario", "Split", "Cluster", "Source", "Licence", "Events in scope", "SHA-256"],
                        [[s["id"], s["split"], s["cluster"], s.get("source", ""), s.get("license", ""),
                          s["events_in_scope"], s["sha256"][:16]] for s in result["scenarios"]], numeric=(5,)))
    for c in result["benign_corpora"]:
        parts.append(f"<p>Benign corpus <code>{_e(c['name'])}</code> ({_e(c['category'])}, split {_e(c['split'])}): "
                     f"{_e(format(c['eligible'], ','))} eligible events on {_e(len(c['hosts']))} hosts. "
                     f"Source {_e(c['source'])} ({_e(c['license'])}).</p>")
        for q in c["quality"]:
            parts.append(f'<p class="note">Data quality: {_e(q)}</p>')
    parts.append(f"<p>RuleGate {_e(result['rulegate_version'])}, report schema <code>{_e(result['schema'])}</code>, "
                 f"generated {_e(result['generated_at'])}.{_e(_run_details(result))}</p></body></html>")
    return "\n".join(parts) + "\n"


_SARIF_LEVEL = {"FAIL": "error", "ERROR": "error", "INCONCLUSIVE": "warning"}


def render_sarif(result: dict[str, Any]) -> str:
    """SARIF 2.1.0: one result per gating check that did not PASS, located on the rule file."""
    rules_meta: dict[str, dict[str, Any]] = {}
    results = []
    sources: list[tuple[str, dict[str, Any], bool]] = []
    if result["mode"].startswith("compare"):
        sources = [(c.get("source") or result["candidate"]["source"], c, g) for _, c, g in _checks_of(result)]
    else:
        for r in result["rules"]:
            sources += [(r["rule"]["source"], c, True) for c in r["checks"]]
    for source, c, gating in sources:
        if not gating or c["verdict"] == "PASS":
            continue
        rule_id = f"rulegate/{c['check']}"
        rules_meta.setdefault(rule_id, {"id": rule_id, "name": c["check"],
                                        "shortDescription": {"text": _CHECK_TITLES.get(c["check"], c["check"])}})
        message = f"{c['verdict']}: " + ("; ".join(c.get("reasons", [])) or _detail(c) or c["check"])
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(c["verdict"], "note"),
            "message": {"text": message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": source.replace("\\", "/")}}}],
        })
    doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "RuleGate", "version": result["rulegate_version"],
                                "informationUri": "https://github.com/Amalkaraoud/Rulegate",
                                "rules": sorted(rules_meta.values(), key=lambda r: r["id"])}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


_RENDERERS = {"md": render_markdown, "json": to_json, "html": render_html, "sarif": render_sarif,
              "summary": render_summary}
_SUFFIX = {"md": ".md", "json": ".json", "html": ".html", "sarif": ".sarif", "summary": ".summary.md"}


def render(result: dict[str, Any], fmt: str) -> str:
    if fmt not in _RENDERERS:
        raise ValueError(f"unknown format {fmt!r}; use one of {', '.join(FORMATS)}")
    return _RENDERERS[fmt](result)


def write_all(
    result: dict[str, Any], out_dir: str | Path, formats: Iterable[str], stem: str = "rulegate"
) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        path = out / f"{stem}{_SUFFIX[fmt]}"
        path.write_text(render(result, fmt), encoding="utf-8", newline="\n")
        written.append(path)
    return written
