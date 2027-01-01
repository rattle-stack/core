#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //checkpoint/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `forgets_origin` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-origin,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only forgets_origin's origin postcondition to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected forgets_origin, which takes a checkpoint of any log that the key signs for."
