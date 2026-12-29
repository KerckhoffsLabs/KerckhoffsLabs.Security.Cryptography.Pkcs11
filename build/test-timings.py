#!/usr/bin/env python3
"""Summarizes one CI job's test run from its xUnit.net XML report.

    test-timings.py <job> <report.xml or directory> [...]

Writes Markdown to $GITHUB_STEP_SUMMARY (to standard output when it is not set): how long the tests took, the
counts, and the 10 slowest tests. A directory is searched for *.xml files; files that are not xUnit.net reports
(a coverage report beside it) are passed over. Both entry points the suite runs under write the format:
`dotnet test ... --report-xunit-xml` (Microsoft.Testing.Platform) and the in-process console runner's
`-xml <file>` (the tpm2-pkcs11 legs, in their container).

The time is checked against the job's soft budget in build/test-time-budgets.json: a run more than
maxOverrunPercent over it gets a warning annotation, never a failure, and a job whose budget is null is
reported only. The exit code is 0 whatever the timings; it is 1 only when no report can be found or read.
"""

import json
import os
import sys
import xml.etree.ElementTree as ElementTree
from datetime import datetime

SLOWEST = 10
PREFIX = "KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests."
BUDGETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test-time-budgets.json")


def report_files(paths):
    for path in paths:
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                if name.endswith(".xml"):
                    yield os.path.join(path, name)
        elif os.path.isfile(path):
            yield path


def assemblies_of(path):
    root = ElementTree.parse(path).getroot()
    if root.tag == "assembly":
        return [root]
    return root.findall("assembly") if root.tag == "assemblies" else []


def wall_seconds(assembly):
    # The run's wall-clock time when the report has it (start-rtf/finish-rtf, xUnit.net v3), else its test time.
    try:
        start = datetime.fromisoformat(assembly.get("start-rtf", ""))
        finish = datetime.fromisoformat(assembly.get("finish-rtf", ""))
        return (finish - start).total_seconds()
    except ValueError:
        return float(assembly.get("time", "0"))


def duration(seconds):
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, rest = divmod(int(round(seconds)), 60)
    return f"{minutes} min {rest:02d} s"


def budget_for(job):
    with open(BUDGETS, encoding="utf-8") as stream:
        data = json.load(stream)
    return job in data["jobs"], data["jobs"].get(job), data["maxOverrunPercent"]


def summarize(job, paths):
    lines = [f"### Test timings: {job}", ""]
    annotations = []
    found = list(report_files(paths))
    assemblies = [a for path in found for a in assemblies_of(path)]
    if not assemblies:
        lines.append(f"No xUnit.net XML report in {', '.join(paths)}: the test step wrote none.")
        annotations.append(f"::warning title=Test timings::{job}: no xUnit.net XML report in {', '.join(paths)}")
        return lines, annotations, 1

    seconds = sum(wall_seconds(a) for a in assemblies)
    counts = {key: sum(int(a.get(key, "0")) for a in assemblies) for key in ("total", "passed", "failed", "skipped")}
    tests = [(float(t.get("time", "0")), t.get("name", "?"), t.get("result", "?")) for a in assemblies for t in a.iter("test")]
    lines.append(f"{counts['total']:,} tests in {duration(seconds)}: {counts['passed']:,} passed, "
                 f"{counts['failed']:,} failed, {counts['skipped']:,} skipped.")

    listed, budget, overrun = budget_for(job)
    if not listed:
        lines += ["", f"No time budget: `{job}` is not in build/test-time-budgets.json."]
    elif budget is None:
        lines += ["", f"No time budget yet: set `{job}` to {int(round(seconds))} in build/test-time-budgets.json."]
    else:
        change = (seconds - budget) * 100.0 / budget
        text = f"{duration(seconds)}, budget {duration(budget)} ({change:+.0f}%, limit +{overrun}%)"
        if change > overrun:
            lines += ["", f"**Over the time budget**: {text}. Find what slowed the run, or raise the budget in "
                          "build/test-time-budgets.json and say why."]
            annotations.append(f"::warning title=Test time budget::{job}: the tests took {text}")
        else:
            lines += ["", f"Within the time budget: {text}."]

    lines += ["", f"| {SLOWEST} slowest tests | Time | Result |", "| --- | ---: | --- |"]
    for time, name, result in sorted(tests, key=lambda t: t[0], reverse=True)[:SLOWEST]:
        short = name[len(PREFIX):] if name.startswith(PREFIX) else name
        short = short if len(short) <= 160 else short[:157] + "..."
        lines.append(f"| {short.replace('|', '&#124;')} | {duration(time)} | {result} |")
    return lines, annotations, 0


def main(argv):
    if len(argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        lines, annotations, status = summarize(argv[1], argv[2:])
    except (OSError, ElementTree.ParseError, ValueError, KeyError) as error:
        print(f"::warning title=Test timings::{argv[1]}: could not read the report ({error})")
        return 1
    text = "\n".join(lines) + "\n"
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(text)
    else:
        sys.stdout.write(text)
    for annotation in annotations:
        print(annotation)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
