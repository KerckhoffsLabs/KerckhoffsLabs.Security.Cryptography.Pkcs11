# Test skip baselines

One file per CI test job, `<slug>.txt`, which `build/test-skips.py` checks the job's xUnit.net XML report against.
The slug is the job's name in lowercase, with each run of other characters turned into one hyphen:
`windows-latest (x86)` is `windows-latest-x86.txt`, `tpm2-pkcs11 (swtpm, esysdb)` is
`tpm2-pkcs11-swtpm-esysdb.txt`.

A baseline holds the number of tests the job executed (passed or failed) and, for each test method with a skipped
test, how many of its tests skip, as `<Class>.<Method> <count>` without the
`KerckhoffsLabs.Security.Cryptography.Pkcs11.Tests.` prefix. The rows of a theory count together, so a row whose
display name holds random data still matches.

The job's `Test skips` step fails when

- a method has more skipped tests than its baseline lists: a test that ran before now skips, or a new test skips on
  this job;
- fewer tests executed than the baseline records.

A test that no longer skips, or more tests executed, is reported on the job's summary page and never fails the step.

## Refreshing the baselines

A change that moves a skip, adds a test that skips on some job, or removes tests, refreshes the baselines in the
same change. Every test job uploads an artifact named `test-skips <job>`, which holds `<slug>.txt`, the baseline its
run would have, and, except on `sonar`, the xUnit.net report under `test-results/`. Copy those from the
change's own runs of the CI, AddressSanitizer and code-quality workflows:

```bash
dir="$(mktemp -d)"
for run in <ci-run-id> <asan-run-id> <code-quality-run-id>; do
  gh run download "$run" --pattern 'test-skips *' --dir "$dir"
done
find "$dir" -name '*.txt' -exec cp -t build/test-skip-baselines/ {} +
git diff --stat build/test-skip-baselines
```

Read the diff before committing it: every added or raised line is a test that now skips on that job, and should be
meant to.

To rebuild one baseline from a report on disk, run

```bash
python3 build/test-skips.py --update "<job name>" <report.xml or directory>
```

and without `--update` to check a report as CI does. Refresh from a CI run, not a local one: which backends a job
has, and what they advertise, differs from a developer machine.

Two changes that both refresh a baseline conflict on its `# executed:` line, and often near the lines they add.
Resolve by refreshing again from the merged change's run.

## Skips that vary from run to run

A test whose skip genuinely varies between runs of the same commit (a probe that answers differently on a busy
runner, say) can be listed in `<slug>.allow`, one `fnmatch` pattern a line matched against the test's full display
name (`#` starts a comment; write a literal `[` as `[[]`). A matching test is left out of the comparison and out of
the executed count, whichever way it went. Make the test deterministic where that can be done, and say in a comment
why each pattern is there. None is needed today: three consecutive green runs on main skipped exactly the same tests
on every job.

The fwTPM legs of tpm2-pkcs11 tolerate a failing check, as they tolerate a failing test step (see `ci.yml`).
