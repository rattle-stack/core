#!/usr/bin/env bash
# Prove, compile and trace every program in this folder. The leaky_* controls must be caught.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
command -v valgrind >/dev/null || { echo "Install valgrind first." >&2; exit 2; }
module=$(cd "$RATTLE_HOME/rattle" && pwd)
flags=("--jobs=${RATTLE_JOBS:-3}" "--override_module=rattle=$module" --noshow_progress)
bazel=(bazel --ignore_all_rc_files)

safe=() leaky=() targets=()
for build in timing/*/BUILD.bazel; do
    name=$(basename "$(dirname "$build")")
    targets+=("//timing/$name:timing_$name")
done
"${bazel[@]}" build "${flags[@]}" "${targets[@]}"
root=$("${bazel[@]}" info execution_root 2>/dev/null)
for target in "${targets[@]}"; do
    file=$("${bazel[@]}" cquery --output=files "${flags[@]}" "$target" 2>/dev/null | head -1)
    case $target in
        *leaky_*) leaky+=("$root/$file") ;;
        *) safe+=("$root/$file") ;;
    esac
done
python3 -B timing/trace.py --leaky "${leaky[@]}"
python3 -B timing/trace.py "${safe[@]}"
