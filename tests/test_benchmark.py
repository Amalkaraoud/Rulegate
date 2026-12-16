"""tools/benchmark.py: sizes run in child processes and alerts scale exactly with events."""

import importlib.util
import json
import sys

from conftest import ROOT

_spec = importlib.util.spec_from_file_location("benchmark", ROOT / "tools" / "benchmark.py")
benchmark = importlib.util.module_from_spec(_spec)
sys.modules["benchmark"] = benchmark
_spec.loader.exec_module(benchmark)


def test_benchmark_small_sizes(tmp_path, capsys):
    assert benchmark.main(["--sizes", "1000,3000", "--repeat", "2", "--out", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "benchmark.json").read_text(encoding="utf-8"))
    assert [(r["events"], r["alerts"]) for r in data["rows"]] == [(1000, 100), (3000, 300)]
    assert all(r["query_runs"] == 2 and r["load_s"] >= 0 for r in data["rows"])
    assert "| 3,000 | 300 |" in (tmp_path / "benchmark.md").read_text(encoding="utf-8")


def test_benchmark_flags_wrong_counts_and_errors():
    rows = [{"events": 2000, "alerts": 199}, {"events": 1500, "alerts": 7}, {"events": 5, "error": "boom"}]
    assert benchmark.check(rows) == ["5 events: boom", "2000 events: 199 alerts, expected 200"]
    assert "error: boom" in benchmark.render(rows[2:], {"date": "d", "platform": "p", "python": "3", "cpus": 1})


def test_benchmark_child_failure_is_reported(monkeypatch):
    import subprocess
    assert benchmark.run_child(10, 1, sys.executable)["alerts"] == 10  # records 0 to 99 of a block match

    def failing(*args, **kwargs):
        return subprocess.CompletedProcess(args, 1, "", "Traceback\nMemoryError")
    monkeypatch.setattr(benchmark.subprocess, "run", failing)
    assert benchmark.run_child(10, 1, sys.executable) == {"events": 10, "error": "MemoryError"}


def test_benchmark_refuses_bad_arguments(capsys):
    for argv in (["--sizes", "x"], ["--sizes", "0"], ["--repeat", "0"]):
        try:
            benchmark.main(argv)
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError(argv)


def test_peak_memory_is_readable_here():
    # Windows reads GetProcessMemoryInfo, Linux and macOS getrusage: a figure on all three (0.4: None was accepted)
    peak = benchmark.peak_rss_mb()
    assert peak is not None and 1 < peak < 100_000


def test_maxrss_units_by_system():
    assert benchmark.maxrss_to_mb(2048, "linux") == 2.0  # kilobytes
    assert benchmark.maxrss_to_mb(2 * 1024 * 1024, "darwin") == 2.0  # bytes
    assert benchmark.maxrss_to_mb(2048, "freebsd") == 2.0
