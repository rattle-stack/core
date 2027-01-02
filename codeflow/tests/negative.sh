#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //codeflow/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `forgets_downgrade` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns(-[A-Za-z0-9_]+)*-clause-told,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only forgets_downgrade's told clause to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected forgets_downgrade at the told clause."

status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //codeflow/tests/wrong_skipped:wrong_skipped.dev 2>&1) || status=$?
if ! grep -Fq "error: a value that can't be dropped is lost here" <<<"$output" ||
   ! grep -Fq 'let _answer = check_token(' <<<"$output" ||
   [[ $(grep -c '^error: ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only the lost answer in forgets_answer. Bazel status $status." >&2
    exit 1
fi
echo "Rejected forgets_answer: the answer cannot be dropped."
