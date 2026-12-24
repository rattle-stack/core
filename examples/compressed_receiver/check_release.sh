#!/usr/bin/env bash
# Stage only this example in a fresh Bazel module. The dependencies come from
# the published 0.3.0 ZIP, with no local override for rattlestack_core.
set -euo pipefail
source_dir=$(cd "$(dirname "$0")" && pwd)
if [[ $# -eq 2 && "$1" == "--prepare-only" ]]; then
    dest=$2
    mkdir -- "$dest"
elif [[ $# -eq 0 ]]; then
    : "${RATTLE_HOME:?Set RATTLE_HOME to the directory containing rattle/MODULE.bazel}"
    module=$(cd "$RATTLE_HOME/rattle" && pwd)
    dest=$(mktemp -d "${TMPDIR:-/tmp}/rattle-receiver.XXXXXXXX")
else
    echo "Usage: bash check_release.sh [--prepare-only NEW_DIRECTORY]" >&2
    exit 2
fi

dest=$(cd -- "$dest" && pwd)
echo "Receiver project: $dest"
client="$dest/examples/compressed_receiver"
mkdir -p "$client/src" "$client/proofs" "$client/specs" "$client/tests/src" "$client/tests/proofs"
for file in src/lib.rt proofs/Lib.antt proofs/Invariants.antt specs/Lib.antt \
            tests/BUILD.bazel tests/src/main.rt tests/src/cases.rt tests/proofs/Lib.antt; do
    cp "$source_dir/$file" "$client/$file"
done
sed -e 's|"//frames:stack_frames"|"@rattlestack_core//frames:stack_frames"|g' \
    -e 's|"//rle:stack_rle"|"@rattlestack_core//rle:stack_rle"|g' \
    "$source_dir/BUILD.bazel" > "$client/BUILD.bazel"

cat > "$dest/MODULE.bazel" <<'MODULE'
module(name = "telemetry_client")
bazel_dep(name = "rattle")
bazel_dep(name = "rattlestack_core", version = "0.3.0")
archive_override(
    module_name = "rattlestack_core",
    urls = ["https://github.com/rattle-stack/core/releases/download/v0.3.0/rattlestack-core-0.3.0.zip"],
    sha256 = "8678b6e46a33b085df9940ea0654d3c8785f2895918487fef89e4c2d053a7fe9",
    strip_prefix = "rattlestack-core-0.3.0",
)
MODULE
if [[ $# -gt 0 ]]; then
    echo "Prepared locally. No dependencies were fetched and no build ran."
    exit 0
fi

cd "$dest"
target=//examples/compressed_receiver/tests:receiver_cases
flags=("--override_module=rattle=$module" "--noshow_progress")
deps=$(bazel --ignore_all_rc_files query "${flags[@]}" --noimplicit_deps "deps($target)")
actual=$(grep -Eo '//[a-z_]+:stack_[a-z_]+$' <<<"$deps" | LC_ALL=C sort -u || true)
expected=$(printf '%s\n' //binary:stack_binary //bytes:stack_bytes //frames:stack_frames //rle:stack_rle)
if [[ "$actual" != "$expected" ]]; then
    printf 'Unexpected Core dependencies\n%s\n' "$actual" >&2
    exit 1
fi
bazel --ignore_all_rc_files run "${flags[@]}" "--jobs=${RATTLE_JOBS:-3}" "$target"
echo "The standalone receiver passed with Core 0.3.0."
