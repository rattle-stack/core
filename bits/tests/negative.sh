#!/usr/bin/env bash
# The wrong copy of align_up must be refused at the clause `near`, and at nothing else.
# A setup error or an unrelated open goal does not count.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //bits/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `align_up_always` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns(-[A-Za-z0-9_]+)*-clause-near,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only align_up_always's near postcondition to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected align_up_always at the near clause."
