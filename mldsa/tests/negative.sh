#!/usr/bin/env bash
# A setup error or an unrelated failure cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //mldsa/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'use_hint_44-returns known = grind' <<<"$output" ||
   ! grep -Fq 'use_hint_16-returns known = grind' <<<"$output" ||
   [ "$(grep -Fc '`grind` found no proof' <<<"$output")" -ne 2 ] ||
   ! grep -Fq 'use_hint_44-ensures-value' <<<"$output" ||
   ! grep -Fq 'use_hint_16-ensures-value' <<<"$output" ||
   ! grep -Eq '^found 2 errors' <<<"$output"; then
    printf '%s\n' "$output" >&2
    echo "Expected only the value postconditions of use_hint_44 and use_hint_16 to fail. Bazel status $status." >&2
    exit 1
fi
echo "Rejected use_hint_44 and use_hint_16 at the value clause."
