#!/usr/bin/env bash
# A deliberately wrong caller must fail only the prefix-preservation clause.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
status=0
diagnostic=$(bazel --ignore_all_rc_files run --jobs=1 --color=no --noshow_progress \
    "--override_module=rattle=$module" //ascii/tests/wrong:wrong.dev 2>&1) || status=$?

# A .dev run can exit successfully while reporting an open proof goal.
if ! grep -Fq 'error: `reset_on_failure` has goals' <<<"$diagnostic" ||
   ! grep -Eq '^ *goal returns(-[a-z0-9]+)*-clause-kept,' <<<"$diagnostic" ||
   [[ $(grep -c '^ *goal ' <<<"$diagnostic") -ne 1 ]]; then
    printf '%s\n' "$diagnostic" >&2
    echo "Expected only reset_on_failure's kept clause to remain open. Bazel status $status." >&2
    exit 1
fi
echo "Rejected reset_on_failure at the prefix preservation clause."
