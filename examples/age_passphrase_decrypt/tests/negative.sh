#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //examples/age_passphrase_decrypt/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `accept_cut_short` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-then-len-eq0-clause-opened,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only accept_cut_short's postcondition \`opened\` to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected accept_cut_short, which takes a payload without its last chunk."
