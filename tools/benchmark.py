"""Engine benchmark on SYNTHETIC Sysmon EID 10 events: load, convert and query time, peak memory.

Each size runs in a fresh Python process, so that its peak resident memory is its own:

    python tools/benchmark.py --sizes 1000,15000,100000,1000000 --out bench

Events repeat a fixed pattern of 1,000 (10 % of them match the rule), so the number of alerts
must be exactly proportional to the number of events: the benchmark checks it and exits 2 if it
is not. It measures the engine only (`load_events`, `convert_rule`, `run_rule`); reading EVTX or
JSON files and computing statistics are outside it. Writes `<out>/benchmark.json` and `.md`.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RULE = ROOT / "rules" / "rulegate" / "lsass_suspicious_access.yml"
PATTERN = 1000
LSASS = "C:\\Windows\\system32\\lsass.exe"
CALL_TRACE = "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|C:\\Windows\\System32\\KERNELBASE.dll+2c13e"


def events(n: int) -> Iterator[dict[str, Any]]:
    """n synthetic EID 10 events; in each block of 1,000, records 0 to 99 match the rule."""
    for i in range(n):
        k = i % PATTERN
        attack = k < PATTERN // 10
        yield {"EventID": 10, "Channel": "Microsoft-Windows-Sysmon/Operational",
               "Computer": f"BENCH-HOST{i % 50:02d}", "EventRecordID": i,
               "UtcTime": f"2026-01-01 00:00:{i % 60:02d}.000",
               "SourceImage": "C:\\Users\\Public\\tool.exe" if attack else "C:\\Windows\\System32\\svchost.exe",
               "TargetImage": LSASS, "GrantedAccess": "0x1010" if attack else "0x1000",
               "CallTrace": CALL_TRACE, "SourceUser": "NT AUTHORITY\\SYSTEM"}


def peak_rss_mb() -> float | None:
    """Peak resident set size of this process in MB, or None where it cannot be read."""
    if sys.platform == "win32":
        return _windows_peak_mb()
    else:
        import resource

        return maxrss_to_mb(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, sys.platform)


def maxrss_to_mb(maxrss: int, system: str) -> float:
    """`ru_maxrss` in MB: macOS reports bytes, Linux and the BSDs kilobytes."""
    return maxrss / (1024 * 1024) if system == "darwin" else maxrss / 1024


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _MemoryCounters(ctypes.Structure):
        """PROCESS_MEMORY_COUNTERS (psapi.h)."""

        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t)]

    def _windows_peak_mb() -> float | None:
        """Peak working set of this process (GetProcessMemoryInfo), the Windows peak RSS."""
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
        except OSError:
            return None
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.GetCurrentProcess.argtypes = []
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MemoryCounters), wintypes.DWORD]
        counters = _MemoryCounters()
        counters.cb = ctypes.sizeof(_MemoryCounters)
        if not psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            return None
        peak: int = counters.PeakWorkingSetSize
        return peak / (1024 * 1024)


def measure(n: int, repeat: int) -> dict[str, Any]:
    """Run in the child process: one load, one conversion, `repeat` queries."""
    from rulegate.engine import convert_rule, load_events, run_rule
    before = peak_rss_mb()
    t0 = time.perf_counter()
    conn, count = load_events(events(n))
    load_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    queries = convert_rule(RULE)
    convert_s = time.perf_counter() - t0
    runs, alerts = [], 0
    for _ in range(repeat):
        t0 = time.perf_counter()
        alerts = len(run_rule(conn, RULE, queries))
        runs.append(time.perf_counter() - t0)
    return {"events": count, "alerts": alerts, "load_s": load_s, "convert_s": convert_s,
            "query_median_s": statistics.median(runs), "query_runs": len(runs),
            "rss_after_import_mb": before, "peak_rss_mb": peak_rss_mb()}


def run_child(n: int, repeat: int, python: str) -> dict[str, Any]:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    done = subprocess.run([python, str(Path(__file__).resolve()), "--child", str(n), "--repeat", str(repeat)],
                          capture_output=True, text=True, env=env, check=False)
    if done.returncode != 0:
        return {"events": n, "error": (done.stderr.strip().splitlines() or ["no output"])[-1]}
    result: dict[str, Any] = json.loads(done.stdout)
    return result


def check(rows: list[dict[str, Any]]) -> list[str]:
    """Problems: an error, or alerts not exactly proportional to events."""
    problems = [f"{r['events']} events: {r['error']}" for r in rows if "error" in r]
    for r in rows:
        if "error" not in r and r["events"] % PATTERN == 0:
            want = r["events"] // 10
            if r["alerts"] != want:
                problems.append(f"{r['events']} events: {r['alerts']} alerts, expected {want}")
    return problems


def render(rows: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    def mb(value: Any) -> str:
        return f"{value:,.0f} MB" if isinstance(value, (int, float)) else "n/a"
    lines = ["# RuleGate engine benchmark (SYNTHETIC DATA)", "",
             (f"{meta['date']}, {meta['platform']}, Python {meta['python']}, {meta['cpus']} CPU. "
              "Single process per size; times are wall-clock."), "",
             "| Events | Alerts | Load | Convert | Query (median) | Peak memory |",
             "|---:|---:|---:|---:|---:|---:|"]
    for r in rows:
        if "error" in r:
            lines.append(f"| {r['events']:,} | error: {r['error']} | | | | |")
            continue
        lines.append(f"| {r['events']:,} | {r['alerts']:,} | {r['load_s']:.2f} s | {r['convert_s'] * 1000:.0f} ms "
                     f"| {r['query_median_s'] * 1000:.0f} ms | {mb(r['peak_rss_mb'])} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sizes", default="1000,15000,100000,1000000")
    parser.add_argument("--repeat", type=int, default=5, help="query runs per size (median reported)")
    parser.add_argument("--out", help="folder for benchmark.json and benchmark.md")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--child", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.repeat < 1:
        parser.error("--repeat must be at least 1")
    if args.child is not None:
        print(json.dumps(measure(args.child, args.repeat)))
        return 0
    try:
        sizes = [int(s) for s in args.sizes.split(",") if s.strip()]
    except ValueError:
        parser.error("--sizes takes whole numbers separated by commas")
    if not sizes or min(sizes) < 1:
        parser.error("--sizes takes whole numbers of at least 1")
    rows = []
    for n in sizes:
        rows.append(run_child(n, args.repeat, args.python))
        print(f"{n:>9,} events done", file=sys.stderr)
    meta = {"date": time.strftime("%Y-%m-%d", time.gmtime(int(os.environ.get("SOURCE_DATE_EPOCH", time.time())))),
            "platform": platform.platform(terse=True), "python": platform.python_version(),
            "cpus": os.cpu_count(), "rule": RULE.relative_to(ROOT).as_posix()}
    text = render(rows, meta)
    print(text)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "benchmark.json").write_text(json.dumps({"meta": meta, "rows": rows}, indent=2) + "\n",
                                            encoding="utf-8", newline="\n")
        (out / "benchmark.md").write_text(text, encoding="utf-8", newline="\n")
    problems = check(rows)
    for p in problems:
        print(f"error: {p}", file=sys.stderr)
    return 2 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
