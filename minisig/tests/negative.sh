#!/usr/bin/env bash
# A setup error or an unrelated open goal cannot pass these controls.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)

# The folder and its target, the function, and the one postcondition that has to remain open.
reject() {
    local status=0 output
    output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
        "--override_module=rattle=$module" "//minisig/tests/$1:$1.dev" 2>&1) || status=$?
    if ! grep -Fq "error: \`$2\` has goals" <<<"$output" ||
       ! grep -Eq "^ *goal returns-clause-$3," <<<"$output" ||
       [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
        printf '%s\n' "$output" >&2
        echo "Expected only the postcondition \`$3\` of $2 to remain open. Bazel status $status." >&2
        exit 1
    fi
}

reject wrong forgets_comment comment
echo "Rejected forgets_comment, which never checks the signature of the trusted comment."
reject wrong_checksum accepts_changed_id checksum_right
echo "Rejected accepts_changed_id, which never checks the checksum of a key with a password."
