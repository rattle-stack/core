#!/usr/bin/env bash
# Reversing the multiplication must fail at the promised top-right entry.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //matrix/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `wrong_order` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-top_right,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only wrong_order's top_right guarantee to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected wrong_order at returns-clause-top_right."
