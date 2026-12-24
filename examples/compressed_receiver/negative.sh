#!/usr/bin/env bash
# Only the intended destination-preservation goal may be open.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //examples/compressed_receiver/wrong:early_output.dev 2>&1) || status=$?
if ! grep -Fq "error: \`publish_early\` has goals" <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-unchanged,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only the unchanged destination goal. Bazel status $status." >&2
    exit 1
fi
echo "Rejected publish_early at returns-clause-unchanged."
