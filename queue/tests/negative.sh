#!/usr/bin/env bash
# Require exactly the bad wrapped-tail postcondition to fail.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //queue/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `reset_tail` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-wrapped,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only reset_tail's wrapped-tail guarantee to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected reset_tail at returns-clause-wrapped."
