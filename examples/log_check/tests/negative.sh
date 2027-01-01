#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //examples/log_check/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `forgets_the_zero` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-then-count-eq0,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only forgets_the_zero's return at the end of the input to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected forgets_the_zero, which hashes an entry without the byte 0 in front of it."
