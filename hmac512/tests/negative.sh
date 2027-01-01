#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //hmac512/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `verify_truncated` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-accepted,' <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-complete,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 2 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only verify_truncated's accepted and complete postconditions to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected verify_truncated at the accepted and complete clauses."
