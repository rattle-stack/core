#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot show that the wrong count is refused.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //slip/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `short_len` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal loop-x-preserved,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only short_len's loop invariant to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected short_len at its loop invariant."
