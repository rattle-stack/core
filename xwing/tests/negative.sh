#!/usr/bin/env bash
# A setup error or an unrelated failure cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //xwing/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'known.copy.ensures.value known.copy-2.ensures.value known.copy-3.ensures.value' <<<"$output" ||
   ! grep -Eq 'take 64 [A-Za-z0-9_.-]+ \+\+ part 0 32 [A-Za-z0-9_.]+\.ct_x\.now`' <<<"$output" ||
   ! grep -Eq 'take 64 [A-Za-z0-9_.-]+ \+\+ part 0 32 [A-Za-z0-9_.]+\.pk_x\.now`' <<<"$output" ||
   ! grep -Eq '^found 1 error' <<<"$output"; then
    printf '%s\n' "$output" >&2
    echo "Expected only combiner's postcondition to fail, at the third input. Bazel status $status." >&2
    exit 1
fi
echo "Rejected combiner at the third input of its postcondition."
