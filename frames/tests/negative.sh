#!/usr/bin/env bash
# A prematurely closed stream must fail only the need-more-data guarantee.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //frames/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `finish_early` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-waiting,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only finish_early's waiting guarantee to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected finish_early at returns-clause-waiting."
