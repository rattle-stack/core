#!/usr/bin/env bash
# A setup error or an unrelated failure cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //mldsa/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'use_hint-returns known = grind' <<<"$output" ||
   ! grep -Fq '`grind` found no proof' <<<"$output" ||
   ! grep -Fq 'use_hint-ensures-value' <<<"$output" ||
   ! grep -Eq '^found 1 error' <<<"$output"; then
    printf '%s\n' "$output" >&2
    echo "Expected only use_hint's value postcondition to fail. Bazel status $status." >&2
    exit 1
fi
echo "Rejected use_hint at the value clause."
