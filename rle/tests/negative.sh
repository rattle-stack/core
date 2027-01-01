#!/usr/bin/env bash
# A setup error or unrelated open goal cannot demonstrate the retry guarantee.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //rle/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `skip_count` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns(-[A-Za-z0-9_]+)*-clause-retry,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only skip_count's retry postcondition to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected skip_count at the retry clause."
