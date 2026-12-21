#!/usr/bin/env bash
# Require the exact unproved claim, not merely a failed build.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the parent of the built rattle module}"
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no \
    "--override_module=rattle=$RATTLE_HOME/rattle" //math/tests/wrong:missing_inverse.dev 2>&1) || status=$?
if ! grep -Fq 'error: `missing_inverse` has goals' <<<"$output" ||
   ! grep -Fq 'goal returns-clause-ieee,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only the reciprocal postcondition to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected missing_inverse at returns-clause-ieee."
