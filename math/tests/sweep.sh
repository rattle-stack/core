#!/usr/bin/env bash
# Keep the checked binary in a fresh location. No compiler or SDK is installed here.
set -euo pipefail
cd "$(dirname "$0")"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/stack-math.XXXXXXXX")
"${CC:-cc}" -std=c11 -O3 -Wall -Wextra -Werror -ffp-contract=off -fno-fast-math \
  sweep.c -lm -o "$scratch/check"
"$scratch/check"
