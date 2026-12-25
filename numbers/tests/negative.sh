#!/usr/bin/env bash
# A setup failure, an unrelated open goal or an unrelated error cannot pass either control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)

check() {
    bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
        "--override_module=rattle=$module" "$1.dev" 2>&1
}

# The loop of gcd_stale never moves y into x, so it does not keep the invariant of gcd_u64.
status=0
output=$(check //numbers/tests/wrong:wrong) || status=$?
if ! grep -Fq 'error: `gcd_stale` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal loop-y-preserved,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only gcd_stale's loop invariant to stay open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected gcd_stale at loop-y-preserved."

# cancel_any states cancel_coprime without Coprime a m, so its proof has nothing of that type to pass.
status=0
output=$(check //numbers/tests/wrong_lemma:wrong_lemma) || status=$?
if ! grep -Fq 'error: expected type `Coprime a m`, but this has type `i < m`' <<<"$output" ||
   ! grep -Eq '^ *--> numbers/tests/wrong_lemma/specs/Lib\.antt:' <<<"$output" ||
   [[ $(grep -c '^error' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only cancel_any's missing Coprime hypothesis to be refused. Bazel status $status." >&2
    exit 1
fi
echo "Rejected cancel_any at the missing Coprime hypothesis."
