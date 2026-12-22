#!/usr/bin/env bash
# The off-by-one reader must fail on the postcondition that keeps the cursor.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
target=//examples/cursor/wrong:wrong
if ! output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no \
    "--override_module=rattle=$module" "$target.dev" 2>&1); then
    status=failed
else
    status=returned
fi
if ! grep -Fq 'goal returns-clause-kept,' <<<"$output" ||
   ! grep -Fq 'off_by_one' <<<"$output"; then
    printf '%s\n' "$output" >&2
    printf 'Expected the kept postcondition to be open. Bazel %s without that diagnostic.\n' "$status" >&2
    exit 1
fi
printf '%s\n' "$output" | grep -F 'goal returns-clause-kept,'
echo "Negative control passed. The verifier rejected a one-byte boundary."
