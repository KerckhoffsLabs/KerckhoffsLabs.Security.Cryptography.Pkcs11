#!/bin/bash
# Checks one measured metric against benchmarks/budgets.json (CP-038) and reports it.
#   check-budgets.sh <metric> <value>
# Fails when <value> is more than maxGrowthPercent over the metric's budget. A null budget is reported only.
# A value that has fallen more than maxGrowthPercent under its budget passes, with a note to lower the budget
# so the next growth is measured from there. The line also goes to $GITHUB_STEP_SUMMARY when it is set.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
metric="${1:?usage: check-budgets.sh <metric> <value>}"
value="${2:?usage: check-budgets.sh <metric> <value>}"
line=$(python3 -I - "$here/budgets.json" "$metric" "$value" <<'PY'
import json, sys
path, metric, value = sys.argv[1], sys.argv[2], int(sys.argv[3])
data = json.load(open(path))
if metric not in data["metrics"]:
    print(f"FAIL|{metric} is not in budgets.json"); sys.exit()
budget, pct = data["metrics"][metric], data["maxGrowthPercent"]
if budget is None:
    print(f"NOTE|`{metric}`: {value:,} (no budget yet: set it to {value} in benchmarks/budgets.json)"); sys.exit()
change = (value - budget) * 100.0 / budget
text = f"`{metric}`: {value:,}, budget {budget:,} ({change:+.2f}%, limit +{pct}%)"
if change > pct:
    print(f"FAIL|{text}: over budget. Shrink it, or raise the budget in benchmarks/budgets.json and say why.")
elif change < -pct:
    print(f"NOTE|{text}: under budget; lower it to {value} so the next growth is measured from here.")
else:
    print(f"OK|{text}")
PY
)
status="${line%%|*}"
message="${line#*|}"
echo "$status $message"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "- $status $message" >> "$GITHUB_STEP_SUMMARY"
case "$status" in
  FAIL) echo "::error title=Size budget::$message"; exit 1 ;;
  NOTE) echo "::notice title=Size budget::$message" ;;
esac
