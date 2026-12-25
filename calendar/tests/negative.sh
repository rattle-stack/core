#!/usr/bin/env bash
# The Julian leap rule must leave exactly the sum goal of the wrong copy open.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //calendar/tests/wrong:wrong_julian.dev 2>&1) || status=$?
if ! grep -Fq 'error: `julian_days_before_year` has goals' <<<"$output" ||
   ! grep -Fq 'goal returns-clause-sum,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only the sum postcondition to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected julian_days_before_year at returns-clause-sum."
