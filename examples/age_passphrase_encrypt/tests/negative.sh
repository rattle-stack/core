#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //examples/age_passphrase_encrypt/tests/wrong:wrong.dev 2>&1) || status=$?
if ! grep -Fq 'error: `same_bytes_twice` has goals' <<<"$output" ||
   ! grep -Eq '^ *goal returns-clause-nonce,' <<<"$output" ||
   [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
    printf '%s\n' "$output" >&2
    echo "Expected only same_bytes_twice's postcondition \`nonce\` to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected same_bytes_twice, which uses the bytes of the file key as the nonce too."
