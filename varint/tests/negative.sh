#!/usr/bin/env bash
# A reader that takes any fifth byte must fail at the overflow and at the 32-bit bound, and nowhere else.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //varint/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `read_u32_loose` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal overflow_mul-result,' <<<"$output" ||
   ! grep -Eq '^ *goal overflow_add-result(-[A-Za-z0-9_]+)*,' <<<"$output" ||
   ! grep -Eq '^ *goal returns(-[A-Za-z0-9_]+)*-clause-accept,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 3 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only read_u32_loose's two overflows and its accept clause to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected read_u32_loose at the fifth byte."
