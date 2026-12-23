#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
: "${RATTLE_HOME:?Set RATTLE_HOME to an absolute directory containing rattle/MODULE.bazel}"
flags=("--override_module=rattle=$RATTLE_HOME/rattle")
deps=$(bazel --ignore_all_rc_files query "${flags[@]}" 'deps(//:consumer)' --noimplicit_deps)
selected=$(grep -Eo '//[a-z_]+:stack_[a-z_]+$' <<<"$deps" | sort -u || true)
if [[ "$selected" != '//bytes:stack_bytes' ]]; then
    echo "Expected exactly //bytes:stack_bytes. Found $selected" >&2
    exit 1
fi
bazel --ignore_all_rc_files build "${flags[@]}" --jobs=3 //:consumer
