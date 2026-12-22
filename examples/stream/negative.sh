#!/usr/bin/env bash
# Require a retry error on the incomplete payload. Toolchain errors do not qualify.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the absolute toolchain directory}"
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$RATTLE_HOME/rattle" //examples/stream/wrong:stream_wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `skip_header` has goals' <<<"$output" ||
   ! grep -Fq 'goal returns-clause-retry,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only the retry postcondition to be open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected skip_header at returns-clause-retry."
