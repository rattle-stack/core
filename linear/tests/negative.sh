#!/usr/bin/env bash
# Reversing the determinant must leave exactly the orientation goal open.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no \
    "--override_module=rattle=$RATTLE_HOME/rattle" //linear/tests/wrong:wrong_handedness.dev 2>&1) || status=$?
if ! grep -Fq 'error: `reversed` has goals' <<<"$output" ||
   ! grep -Fq 'goal returns-clause-orientation,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only the orientation postcondition to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected reversed at returns-clause-orientation."
