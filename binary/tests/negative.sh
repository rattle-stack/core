#!/usr/bin/env bash
# Require the exact open goal for each control, even if .dev returns zero.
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

require_single_goal //binary/tests/wrong:wrong stale_cursor returns-clause-count
require_single_goal //binary/tests/partial:partial consume_half returns-then-not-second-clause-kept
require_single_goal //binary/tests/early:early write_too_early returns-clause-unchanged
require_single_goal //binary/tests/half_write:half_write commit_half returns-clause-unchanged
