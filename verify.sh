#!/usr/bin/env bash
# Check independent libraries and their consumers.
set -euo pipefail

cd "$(dirname "$0")"
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
flags=("--jobs=${RATTLE_JOBS:-3}" "--override_module=rattle=$module")
targets=(//bytes:stack_bytes //spans:stack_spans //math:stack_math //examples/roundtrip:roundtrip //examples/frame:frame //examples/cursor:cursor)

case "${1:-full}" in
    full)
        bazel --ignore_all_rc_files build "${flags[@]}" "${targets[@]}"
        bazel --ignore_all_rc_files run "${flags[@]}" //math/tests:rsqrt_vectors
        echo "Passed 28 binary32 and 17 binary64 inputs across three reciprocal square root functions."
        ;;
    --trial)
        for target in "${targets[@]}" //math/tests:rsqrt_vectors; do
            bazel --ignore_all_rc_files run "${flags[@]}" "$target.dev"
        done
        echo "Incremental checks finished. Run bash verify.sh for the full verdict."
        ;;
    *)
        echo "Usage: bash verify.sh [--trial]" >&2
        exit 2
        ;;
esac
