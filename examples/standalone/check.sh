#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
: "${RATTLE_HOME:?Set RATTLE_HOME to an absolute directory containing rattle/MODULE.bazel}"
flags=("--override_module=rattle=$RATTLE_HOME/rattle")
deps=$(bazel --ignore_all_rc_files query "${flags[@]}" 'deps(//:consumer)' --noimplicit_deps)
grep -Fq '//bytes:stack_bytes' <<<"$deps"
if grep -Eq '//(spans:stack_spans|math:stack_math)' <<<"$deps"; then
    echo 'Unexpected dependency on spans or math' >&2
    exit 1
fi
bazel --ignore_all_rc_files build "${flags[@]}" --jobs=3 //:consumer
