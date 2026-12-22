#!/usr/bin/env bash
# Require exactly the wrong second field to fail, even if .dev returns zero.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //binary/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq "error: \`stale_cursor\` has goals" <<<"$output" ||
   ! grep -Fq 'goal returns-clause-count,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only the count postcondition to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected stale_cursor at returns-clause-count."
