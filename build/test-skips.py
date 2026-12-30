#!/usr/bin/env python3
"""Checks one CI job's skipped tests against the job's committed baseline, from its xUnit.net XML report.

    test-skips.py [--update] [--write-current <dir>] <job> <report.xml or directory> [...]

About half the suite is gated on what the backend advertises, so a backend that comes up degraded (an empty
mechanism list, a quirk gate that flips) skips hundreds of tests with the job still green. This makes such a
run fail. The baseline, build/test-skip-baselines/<slug>.txt (the slug is the job's name in lowercase, with each
run of other characters turned into one hyphen), holds the number of tests the job executed and, for each test
method with a skipped test, how many of its tests skip: `<Class>.<Method> <count>`, sorted, the namespace prefix
left out. A test is keyed on its display name up to the first `(`, so the rows of a theory count together and a row
named after random data still matches.

The step fails (exit 1) when
- a method has more skipped tests than the baseline lists: a test that ran before skips, or a new test skips here;
- fewer tests executed (passed or failed) than the baseline records: tests that vanished from the run.
A skipped test that now runs, or more tests executed, is reported and never fails the step: refresh the baseline in
the change that makes the difference, so the floor keeps up.

A job whose skips genuinely vary from run to run (a probe that answers differently on a busy runner, say) lists
the tests that may vary in build/test-skip-baselines/<slug>.allow, one fnmatch pattern a line, matched against the
full display name (`#` starts a comment; write a literal `[` as `[[]`). A test matching a pattern is left out of the
comparison and out of the executed count, whichever way it went. Prefer making the test deterministic.

--update writes the baseline from the report instead of checking it. --write-current <dir> also writes the
report's would-be baseline to <dir>/<slug>.txt, which CI uploads, so a baseline can be refreshed from a CI run
(see build/test-skip-baselines/README.md). Writes Markdown to $GITHUB_STEP_SUMMARY (to standard output when it is
not set). Exit 2 means no report could be found or read, or the job has no baseline.
"""

import fnmatch
import os
import re
import sys
import xml.etree.ElementTree as ElementTree
from collections import Counter

LISTED = 50
PREFIX = "KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests."
BASELINES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test-skip-baselines")
EXECUTED = "# executed: "


def slug(job):
    return re.sub(r"[^a-z0-9]+", "-", job.lower()).strip("-")


def count(number, noun):
    return f"{number:,} {noun}" + ("" if number == 1 else "s")


def key(name):
    method = name.split("(", 1)[0]
    return method[len(PREFIX):] if method.startswith(PREFIX) else method


def report_files(paths):
    # As build/test-timings.py: a directory is searched for *.xml, and files that are not xUnit.net reports are
    # passed over by assemblies_of.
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


def read_allow(job):
    path = os.path.join(BASELINES, slug(job) + ".allow")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as stream:
        lines = (line.strip() for line in stream)
        return [line for line in lines if line and not line.startswith("#")]


def read_report(paths, allow):
    """The report's skipped tests counted by method (a Counter) and its executed count, leaving out the allowed."""
    assemblies = [a for path in report_files(paths) for a in assemblies_of(path)]
    if not assemblies:
        return None, 0
    skipped, executed = Counter(), 0
    for test in (t for a in assemblies for t in a.iter("test")):
        name = test.get("name", "?")
        if any(fnmatch.fnmatchcase(name, pattern) for pattern in allow):
            continue
        result = test.get("result")
        if result == "Skip":
            skipped[key(name)] += 1
        elif result in ("Pass", "Fail"):
            executed += 1
    return skipped, executed


def read_baseline(job):
    path = os.path.join(BASELINES, slug(job) + ".txt")
    if not os.path.isfile(path):
        return None, 0
    skipped, executed = Counter(), 0
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            line = line.rstrip("\r\n")
            if line.startswith(EXECUTED):
                executed = int(line[len(EXECUTED):])
            elif line and not line.startswith("#"):
                method, count = line.rsplit(" ", 1)
                skipped[method] = int(count)
    return skipped, executed


def write_baseline(path, job, skipped, executed):
    with open(path, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(f"# The skipped tests of the CI job \"{job}\" by method, checked by build/test-skips.py. Do not edit\n"
                     "# by hand: refresh it from a CI run (build/test-skip-baselines/README.md).\n")
        stream.write(f"{EXECUTED}{executed}\n")
        for method in sorted(skipped):
            stream.write(f"{method} {skipped[method]}\n")


def listing(title, difference, baseline, skipped):
    methods = sorted(difference)
    lines = ["", f"{title} ({count(sum(difference.values()), 'test')} in {count(len(methods), 'method')}):", "",
             "| Method | Skipped, baseline | Skipped, now |", "| --- | ---: | ---: |"]
    lines += [f"| {method.replace('|', '&#124;')} | {baseline[method]} | {skipped[method]} |" for method in methods[:LISTED]]
    if len(methods) > LISTED:
        lines.append(f"| ... and {len(methods) - LISTED:,} more | | |")
    return lines


def check(job, skipped, executed):
    lines = [f"### Test skips: {job}", ""]
    baseline, floor = read_baseline(job)
    if baseline is None:
        lines.append(f"No skip baseline: build/test-skip-baselines/{slug(job)}.txt does not exist. Seed it from this "
                     "run's `test-skips-*` artifact (build/test-skip-baselines/README.md).")
        return lines, [f"::error title=Test skips::{job}: no skip baseline (build/test-skip-baselines/{slug(job)}.txt)"], 2

    new, gone = skipped - baseline, baseline - skipped
    failed = []
    lines.append(f"{executed:,} tests executed (baseline {floor:,}), {sum(skipped.values()):,} skipped "
                 f"(baseline {sum(baseline.values()):,}).")
    if new:
        failed.append(f"{count(sum(new.values()), 'test')} skipped that the baseline does not list")
        lines += listing("**Newly skipped** (fails the step)", new, baseline, skipped)
    if executed < floor:
        failed.append(f"{count(floor - executed, 'fewer test')} executed than the baseline's {floor:,}")
        lines += ["", f"**Fewer tests executed** than the baseline (fails the step): {executed:,}, "
                      f"baseline {floor:,}."]
    if gone:
        lines += listing("No longer skipped: now run, or removed (refresh the baseline)", gone, baseline, skipped)
    if executed > floor:
        lines += ["", f"{count(executed - floor, 'more test')} executed than the baseline: refresh it so the floor keeps up."]

    if failed:
        lines += ["", "If the change is intended, refresh the baseline in the same change "
                      "(build/test-skip-baselines/README.md); otherwise find what stopped these tests running."]
        return lines, [f"::error title=Test skips::{job}: {'; '.join(failed)}"], 1
    lines += ["", "Matches the skip baseline." if not gone and executed == floor else "No test newly skipped."]
    return lines, [], 0


def main(argv):
    args, update, current = argv[1:], False, None
    while args and args[0].startswith("--"):
        if args[0] == "--update":
            update, args = True, args[1:]
        elif args[0] == "--write-current" and len(args) > 1:
            current, args = args[1], args[2:]
        else:
            break
    if len(args) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    job, paths = args[0], args[1:]
    try:
        skipped, executed = read_report(paths, read_allow(job))
    except (OSError, ElementTree.ParseError) as error:
        print(f"::error title=Test skips::{job}: could not read the report ({error})")
        return 2
    if skipped is None:
        print(f"::error title=Test skips::{job}: no xUnit.net XML report in {', '.join(paths)}")
        return 2

    if current:
        os.makedirs(current, exist_ok=True)
        write_baseline(os.path.join(current, slug(job) + ".txt"), job, skipped, executed)
    if update:
        path = os.path.join(BASELINES, slug(job) + ".txt")
        write_baseline(path, job, skipped, executed)
        print(f"{path}: {sum(skipped.values()):,} skipped, {executed:,} executed.")
        return 0

    lines, annotations, status = check(job, skipped, executed)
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
