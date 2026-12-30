#!/usr/bin/env bash
# disassemble.sh OUT LIBRARY... : write the machine code of each library's test program to OUT.
# The proofs say nothing about timing. A person reads these files for divisions, table lookups and
# jumps that depend on secret bytes.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
module=$(cd "$RATTLE_HOME/rattle" && pwd)
out=$1; shift
mkdir -p "$out"
for library in "$@"; do
    target="//$library/tests:${library}_vectors"
    path=$(bazel --ignore_all_rc_files cquery --output=files --noshow_progress \
        "--override_module=rattle=$module" "$target" 2>/dev/null | head -1)
    objdump -d --no-show-raw-insn -C "$path" > "$out/$library.s"
    echo "$library: $(grep -c ' div\| idiv' "$out/$library.s" || true) divisions in the whole program"
done
