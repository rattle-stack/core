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
        "--override_module=rattle=$module" "//cose/tests/$1:$1.dev" 2>&1) || status=$?
    if ! grep -Fq "error: \`$2\` has goals" <<<"$output" ||
       ! grep -Eq "^ *goal returns(-[A-Za-z0-9_]+)*-clause-$3," <<<"$output" ||
       [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
        printf '%s\n' "$output" >&2
        echo "Expected only the postcondition \`$3\` of $2 to remain open. Bazel status $status." >&2
        exit 1
    fi
}

reject wrong names_eddsa named
echo "Rejected names_eddsa, which takes the algorithm from the unprotected header."
reject wrong_external sign_without_external made
echo "Rejected sign_without_external, which leaves the external data out of the signature."
