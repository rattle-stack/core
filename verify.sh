#!/usr/bin/env bash
# Check the two libraries and the examples that depend on them.
set -euo pipefail

cd "$(dirname "$0")"
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
flags=("--jobs=${RATTLE_JOBS:-3}" "--override_module=rattle=$module")
targets=(//bytes:stack_bytes //spans:stack_spans //examples/roundtrip:roundtrip //examples/frame:frame)

case "${1:-full}" in
    full)
        bazel --ignore_all_rc_files build "${flags[@]}" "${targets[@]}"
        ;;
    --trial)
        for target in "${targets[@]}"; do
            bazel --ignore_all_rc_files run "${flags[@]}" "$target.dev"
        done
        echo "Incremental checks finished. Run bash verify.sh for the full verdict."
        ;;
    *)
        echo "Usage: bash verify.sh [--trial]" >&2
        exit 2
        ;;
esac
