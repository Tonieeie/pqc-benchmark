#!/usr/bin/env bash
# Fetch fastpq at a fixed commit, build it, and compare it with liboqs on this machine.
#
#   implementations/compare.sh <liboqs install dir> [output.json]
#
# Linux on x86-64 or AArch64. Needs git, gcc, make, awk and the Python packages in benchmark/requirements.txt;
# .github/workflows/implementations.yml has a complete setup.
set -euo pipefail

OQS=$(cd "$1" && pwd)
OUT=${2:-results/implementations.json}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-$HERE/work}

# The notes are published as is and may change, so the comparison names the exact version it is about.
NOTES=https://github.com/anthropics/crypto-notes
COMMIT=a9d52cd52f439085d5bcb306a8c318cd258878e9
CODE=notes/000003-fast-mlkem-mldsa/code

if [ ! -e "$WORK/notes/$CODE/Makefile" ]; then
  rm -rf "$WORK/notes"
  git init -q "$WORK/notes"
  git -C "$WORK/notes" remote add origin "$NOTES"
  git -C "$WORK/notes" sparse-checkout set --no-cone "$CODE/"
  git -C "$WORK/notes" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
  git -C "$WORK/notes" checkout -q FETCH_HEAD
fi
test "$(git -C "$WORK/notes" rev-parse HEAD)" = "$COMMIT"

# Each library is built the way its own project builds it: liboqs with cmake -DCMAKE_BUILD_TYPE=Release, fastpq with make.
make -s -C "$WORK/notes/$CODE" -j"$(nproc)"
gcc -O2 -std=c11 -Wall -Wextra -o "$WORK/compare" "$HERE/compare.c" -I"$OQS/include" -I"$WORK/notes/$CODE/include" \
  "$WORK/notes/$CODE/build/libfastpq.a" -L"$OQS/lib" -loqs -Wl,-rpath,"$OQS/lib" -Wl,-z,now

"$WORK/compare" > "$WORK/compare.json"
OQS_INSTALL_PATH="$OQS" LD_LIBRARY_PATH="$OQS/lib:${LD_LIBRARY_PATH:-}" \
  python3 "$HERE/compare.py" "$WORK/compare.json" --commit "$COMMIT" --out "$OUT"
