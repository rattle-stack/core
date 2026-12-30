#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //poly1305/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `first_piece_unpadded` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-joined,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only first_piece_unpadded's joined postcondition to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected first_piece_unpadded at the joined clause."
