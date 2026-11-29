"""Compares two benchmark runs on their deterministic metrics (CP-037), and fails on a regression.

    python3 -I compare-runs.py <base dir> <head dir>

Each directory holds a run's BenchmarkDotNet JSON reports (results/*-report-full-compressed.json, from
`--exporters json`) and the run's `--calls` output in calls.txt. Per benchmark row, identified by its full
name with parameters:

- allocated bytes per operation and exception frequency: any increase fails;
- native calls per operation (the no-op module's counters): any increase fails.

Decreases, and rows present in only one run, are reported and pass. Time is never compared: it is runner noise.
A markdown report goes to stdout, and is appended to $GITHUB_STEP_SUMMARY when that is set.
"""

import glob
import json
import os
import re
import sys


def benchmark_rows(run_dir):
    rows = {}
    for path in sorted(glob.glob(os.path.join(run_dir, "results", "*-report-full-compressed.json"))):
        with open(path, encoding="utf-8") as f:
            for b in json.load(f)["Benchmarks"]:
                exceptions = next(
                    (m["Value"] for m in b.get("Metrics", []) if m["Descriptor"]["Id"] == "ExceptionFrequency"), 0.0)
                rows[b["FullName"]] = {
                    "allocated": (b.get("Memory") or {}).get("BytesAllocatedPerOperation", 0),
                    "exceptions": exceptions,
                }
    return rows


# A --calls line: "| Noop_AesGcm(32).Wrapper_Encrypt | 3 | C_GetAttributeValue 1, C_EncryptInit 1, C_Encrypt 1 |"
CALLS_LINE = re.compile(r"^\| (?P<row>[^|]+?) \| (?P<total>[0-9.]+) \| (?P<parts>[^|]*)\|$")


def call_rows(run_dir):
    rows = {}
    path = os.path.join(run_dir, "calls.txt")
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = CALLS_LINE.match(line.strip())
            if m:
                rows[m["row"]] = (float(m["total"]), m["parts"].strip())
    return rows


def main():
    base_dir, head_dir = sys.argv[1], sys.argv[2]
    base, head = benchmark_rows(base_dir), benchmark_rows(head_dir)
    base_calls, head_calls = call_rows(base_dir), call_rows(head_dir)
    if not head:
        print(f"No benchmark reports under {head_dir}/results.")
        return 1

    failures, notes = [], []
    for name in sorted(head.keys() & base.keys()):
        for metric, unit in (("allocated", "B/op"), ("exceptions", "exceptions/op")):
            b, h = base[name][metric], head[name][metric]
            if h > b:
                failures.append(f"| {name} | {metric} | {b:g} {unit} | {h:g} {unit} |")
            elif h < b:
                notes.append(f"| {name} | {metric} | {b:g} {unit} | {h:g} {unit} |")
    for name in sorted(head_calls.keys() & base_calls.keys()):
        (bt, bp), (ht, hp) = base_calls[name], head_calls[name]
        if ht > bt:
            failures.append(f"| {name} | native calls | {bt:g} ({bp}) | {ht:g} ({hp}) |")
        elif ht < bt or hp != bp:
            notes.append(f"| {name} | native calls | {bt:g} ({bp}) | {ht:g} ({hp}) |")

    only_head = sorted(head.keys() - base.keys())
    only_base = sorted(base.keys() - head.keys())

    out = ["### Benchmark comparison (CP-037): allocations, exceptions, native calls", ""]
    out.append(f"{len(head.keys() & base.keys())} rows compared, {len(head_calls.keys() & base_calls.keys())} call counts compared.")
    header = ["", "| Row | Metric | Base | Head |", "|---|---|---:|---:|"]
    if failures:
        out += ["", f"**{len(failures)} regression(s):**"] + header + failures
    else:
        out += ["", "No regression."]
    if notes:
        out += ["", f"{len(notes)} improvement(s) or change(s):"] + header + notes
    if only_head:
        out += ["", f"New rows (no base): {len(only_head)}"] + [f"- {n}" for n in only_head[:50]]
    if only_base:
        out += ["", f"Rows no longer present: {len(only_base)}"] + [f"- {n}" for n in only_base[:50]]
    report = "\n".join(out) + "\n"
    print(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(report)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
