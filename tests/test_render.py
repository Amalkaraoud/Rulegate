"""Every report format renders from one result; HTML is escaped and self-contained."""

import json
import re
from html.parser import HTMLParser

import pytest
import yaml

from rulegate import demo
from rulegate.gate import compare_rules, evaluate_rules, load_rule_version, read_rule_file
from rulegate.render import FORMATS, render, render_html, render_markdown, render_sarif, to_json, write_all


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    out = tmp_path_factory.mktemp("render")
    cfg = yaml.safe_load(demo.build_data(out).read_text(encoding="utf-8"))
    demo._fetch_all(cfg)

    def v(name):
        return load_rule_version(name, f"rules\\{name}.yml", read_rule_file(out / "rules" / f"{name}.yml"))
    return {
        "fail": compare_rules(cfg, v("baseline"), v("drop-full-access-mask")),
        "pass": compare_rules(cfg, v("baseline"), v("tighten-backup-agent")),
        "evaluate": evaluate_rules(cfg, [out / "rules" / "baseline.yml"]),
        "dev": evaluate_rules(cfg, [out / "rules" / "baseline.yml"], dev_only=True),
    }


def test_every_format_renders(results, tmp_path):
    for result in results.values():
        paths = write_all(result, tmp_path / "out dir", FORMATS, "r")
        assert [p.suffix for p in paths] == [".md", ".json", ".html", ".sarif", ".md"]
        assert json.loads(paths[1].read_text(encoding="utf-8")) == json.loads(to_json(result))
    with pytest.raises(ValueError, match="unknown format"):
        render(results["fail"], "pdf")


def test_markdown_states_synthetic_dev_and_verdict(results):
    md = render_markdown(results["fail"])
    assert md.startswith("# RuleGate compare:") and "SYNTHETIC DATA" in md
    assert "**Verdict: FAIL** (exit code 1" in md and "demo-procdump-full-access" in md
    assert "Tuning run on dev data only" in render_markdown(results["dev"])
    summary = render(results["fail"], "summary")
    assert summary.startswith("### RuleGate: FAIL") and "Synthetic demonstration data" in summary


def test_html_is_escaped_white_and_script_free(results):
    result = json.loads(to_json(results["fail"]))
    result["title"] = "<script>alert(1)</script>"
    result["notes"] = ['<img src=x onerror="alert(1)">']
    page = render_html(result)
    assert "<script" not in page.lower() and "onerror=\"" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "background:#fff;color:#000" in page and "default-src 'none'" in page
    assert not re.search(r"(src|href)=\"https?://", page)  # no external resource

    class Strict(HTMLParser):
        depth = 0

        def handle_starttag(self, tag, attrs):
            if tag in ("table", "tr", "td", "th", "p", "h1", "h2"):
                self.depth += 1

        def handle_endtag(self, tag):
            if tag in ("table", "tr", "td", "th", "p", "h1", "h2"):
                self.depth -= 1
    parser = Strict()
    parser.feed(page)
    assert parser.depth == 0  # every opened block element is closed


def test_sarif_lists_only_non_passing_gating_checks(results):
    doc = json.loads(render_sarif(results["fail"]))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "RuleGate"
    [res] = run["results"]
    assert res["ruleId"] == "rulegate/regression" and res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "rules/drop-full-access-mask.yml"
    assert json.loads(render_sarif(results["pass"]))["runs"][0]["results"] == []
    levels = {r["ruleId"]: r["level"] for r in json.loads(render_sarif(results["evaluate"]))["runs"][0]["results"]}
    # Recall is INCONCLUSIVE on synthetic data since 0.4 (missing evidence, not an invalid run).
    assert levels == {"rulegate/recall": "warning", "rulegate/false_positive_rate": "error"}


def test_run_details_in_footer(results):
    result = dict(next(iter(results.values())))
    result["engine"] = {"pysigma": "2.4.0"}
    result["duration_s"] = 1.25
    md = render_markdown(result)
    assert "Engine: pysigma 2.4.0. Duration 1.25 s." in md
    assert "Duration 1.25 s." in render_html(result)
    result.pop("engine")
    result.pop("duration_s")
    assert "Engine:" not in render_markdown(result)
