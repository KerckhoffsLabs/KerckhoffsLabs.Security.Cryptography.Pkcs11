#!/bin/bash
# Checks a CI job's skipped tests against its baseline in build/test-skip-baselines: build/test-skips.py over the
# xUnit.net XML reports in <report-dir>, with whichever Python the runner has. Fails the step when a test the
# baseline does not list now skips, or fewer tests executed. Also writes the run's would-be baseline to
# <current-dir>, which the job uploads, so the baseline can be refreshed from the run.
#   test-skips.sh <job> <report-dir> <current-dir>
set -uo pipefail
job="${1:?usage: test-skips.sh <job> <report-dir> <current-dir>}"
reports="${2:?usage: test-skips.sh <job> <report-dir> <current-dir>}"
current="${3:?usage: test-skips.sh <job> <report-dir> <current-dir>}"
here="$(cd "$(dirname "$0")" && pwd)"
py="$(command -v python3 || command -v python || true)"
if [ -z "$py" ]; then
  echo "::error title=Test skips::$job: no Python on this runner, so the skips cannot be checked."
  exit 1
fi
exec "$py" -I "$here/test-skips.py" --write-current "$current" "$job" "$reports"
