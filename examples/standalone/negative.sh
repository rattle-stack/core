#!/usr/bin/env bash
# The deliberately reversed consumer must fail on the named postcondition.
set -euo pipefail
cd "$(dirname "$0")"
: "${RATTLE_HOME:?Set RATTLE_HOME to an absolute directory containing rattle/MODULE.bazel}"
target=//reversed:reversed
if ! output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no \
    "--override_module=rattle=$RATTLE_HOME/rattle" "$target.dev" 2>&1); then
    status=failed
else
    status=returned
fi
if ! grep -Fq 'goal returns-clause-wire,' <<<"$output" ||
   ! grep -Fq 'wrong_order' <<<"$output"; then
    printf '%s\n' "$output" >&2
    printf 'Expected the wire postcondition to be open. Bazel %s without that diagnostic.\n' "$status" >&2
    exit 1
fi
printf '%s\n' "$output" | grep -F 'goal returns-clause-wire,'
echo "Negative control passed. The verifier detected swapped byte order."
