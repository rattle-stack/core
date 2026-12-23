#!/usr/bin/env bash
# A setup failure or an unrelated open goal cannot pass this control.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)

require_single_goal() {
    local target=$1 fn=$2 goal=$3 output status=0
    output=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
        "--override_module=rattle=$module" "$target.dev" 2>&1) || status=$?
    if ! grep -Fq "error: \`$fn\` has goals" <<<"$output" ||
       ! grep -Eq "^ *goal $goal," <<<"$output" ||
       [[ $(grep -c '^ *goal ' <<<"$output") -ne 1 ]]; then
        printf '%s\n' "$output" >&2
        echo "Expected only $fn's $goal postcondition to be open. Bazel status $status." >&2
        exit 1
    fi
    echo "Rejected $fn at $goal."
}

require_single_goal //text/tests/wrong:wrong skip_first returns-clause-first
require_single_goal //text/tests/utf8/wrong:wrong_utf8 unchecked_ed returns-clause-scalar
