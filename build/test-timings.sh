#!/bin/bash
# Puts a CI job's test timings on its summary page: build/test-timings.py over the xUnit.net XML reports in
# <report-dir>, with whichever Python the runner has. Never fails the job: a slow run gets a warning annotation,
# and a missing report or Python a notice.
#   test-timings.sh <job> <report-dir>
set -uo pipefail
job="${1:?usage: test-timings.sh <job> <report-dir>}"
reports="${2:?usage: test-timings.sh <job> <report-dir>}"
here="$(cd "$(dirname "$0")" && pwd)"
py="$(command -v python3 || command -v python || true)"
if [ -z "$py" ]; then
  echo "::notice title=Test timings::$job: no Python on this runner, so no test timings."
  exit 0
fi
"$py" -I "$here/test-timings.py" "$job" "$reports" || true
