#!/usr/bin/env bash
# A setup error or an unrelated failure cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //mlkem/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'compress-returns known = omega' <<<"$output" ||
   ! grep -Fq '`omega`: the goal does not follow' <<<"$output" ||
   ! grep -Fq 'nearest (2 ^ 10 * known.args.x) q' <<<"$output" ||
   ! grep -Eq '^found 1 error' <<<"$output"; then
    printf '%s\n' "$output" >&2
    echo "Expected only compress's value postcondition to fail. Bazel status $status." >&2
    exit 1
fi
echo "Rejected compress at the value clause."
