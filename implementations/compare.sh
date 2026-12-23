#!/usr/bin/env bash
# Build several libraries at fixed versions and time them on this machine, next to a liboqs that is already installed.
#
#   implementations/compare.sh <liboqs install dir> [output.json]
#
#   compare.c   ML-KEM and ML-DSA in liboqs and fastpq, from the same random bytes to the same results
#   pairs.c     X25519 and P-384 next to ML-KEM and ML-DSA, in OpenSSL, AWS-LC and the P-384 code of the notes
#
# Linux on x86-64 or AArch64. Needs git, gcc, make, cmake, perl, awk and the Python packages in
# benchmark/requirements.txt; .github/workflows/implementations.yml has a complete setup. OpenSSL and AWS-LC take a few
# minutes to build, once.
set -euo pipefail

OQS=$(cd "$1" && pwd)
OUT=${2:-results/implementations.json}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-$HERE/work}
mkdir -p "$WORK"

# The notes are published as is and may change, so the comparison names the exact version it is about.
NOTES=https://github.com/anthropics/crypto-notes
COMMIT=a9d52cd52f439085d5bcb306a8c318cd258878e9
FASTPQ=notes/000003-fast-mlkem-mldsa/code
CURVES=notes/000002-fast-p521-p384/code
# The version and the options of the copy inside the Python package that the main benchmark uses (cryptography 51.0.1)
OPENSSL=openssl-4.1.1
OPENSSL_OPTIONS="no-zlib no-shared no-module no-comp no-apps no-docs no-sm2-precomp no-atexit enable-ec_nistp_64_gcc_128"
AWSLC=v5.19.0

logged() { # logged NAME COMMAND...: keep the output for when the command fails
  local log=$WORK/$1.log
  "${@:2}" > "$log" 2>&1 || { tail -n 40 "$log" >&2; exit 1; }
}

if [ ! -e "$WORK/notes/$CURVES/small/Makefile" ]; then
  rm -rf "$WORK/notes"
  git init -q "$WORK/notes"
  git -C "$WORK/notes" remote add origin "$NOTES"
  git -C "$WORK/notes" sparse-checkout set --no-cone "$FASTPQ/" "$CURVES/small/" "$CURVES/parts/"
  git -C "$WORK/notes" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
  git -C "$WORK/notes" checkout -q FETCH_HEAD
fi
test "$(git -C "$WORK/notes" rev-parse HEAD)" = "$COMMIT"

# Each library is built the way its own project builds it.
make -s -C "$WORK/notes/$FASTPQ" -j"$(nproc)"
make -s -C "$WORK/notes/$CURVES/small" -j"$(nproc)"

# The steps are joined by &&, since set -e has no effect inside a function whose result is tested.
build_openssl() (
  rm -rf "$WORK/openssl-source" &&
    git clone -q --depth 1 --branch "$OPENSSL" https://github.com/openssl/openssl "$WORK/openssl-source" &&
    cd "$WORK/openssl-source" &&
    ./config $OPENSSL_OPTIONS no-tests -fPIC --prefix="$WORK/$OPENSSL" --openssldir="$WORK/$OPENSSL" --libdir=lib &&
    make -j"$(nproc)" build_libs &&
    make install_dev
)
build_awslc() {
  rm -rf "$WORK/aws-lc-source" &&
    git clone -q --depth 1 --branch "$AWSLC" https://github.com/aws/aws-lc "$WORK/aws-lc-source" &&
    cmake -S "$WORK/aws-lc-source" -B "$WORK/aws-lc-source/build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DBUILD_TESTING=OFF -DBUILD_LIBSSL=OFF -DBUILD_TOOL=OFF -DDISABLE_GO=ON \
      -DDISABLE_PERL=ON -DCMAKE_INSTALL_PREFIX="$WORK/aws-lc-$AWSLC" -DCMAKE_INSTALL_LIBDIR=lib &&
    cmake --build "$WORK/aws-lc-source/build" -j "$(nproc)" &&
    cmake --install "$WORK/aws-lc-source/build"
}
[ -e "$WORK/$OPENSSL/lib/libcrypto.a" ] || logged openssl build_openssl
[ -e "$WORK/aws-lc-$AWSLC/lib/libcrypto.a" ] || logged aws-lc build_awslc

compile() { gcc -O2 -std=c11 -Wall -Wextra "$@"; }
compile -o "$WORK/compare" "$HERE/compare.c" -I"$OQS/include" -I"$WORK/notes/$FASTPQ/include" \
  "$WORK/notes/$FASTPQ/build/libfastpq.a" -L"$OQS/lib" -loqs -Wl,-rpath,"$OQS/lib" -Wl,-z,now

# OpenSSL and AWS-LC share their function names. Each plug hides the names of the library inside it.
plug() {
  compile -fPIC -shared -fvisibility=hidden -Wl,--exclude-libs,ALL -Wl,-Bsymbolic -Wl,-z,defs -Wl,-z,now \
    -o "$WORK/$1.so" "${@:2}" -lpthread -ldl
}
plug openssl "$HERE/pairs_evp.c" -I"$WORK/$OPENSSL/include" "$WORK/$OPENSSL/lib/libcrypto.a"
plug awslc "$HERE/pairs_evp.c" -I"$WORK/aws-lc-$AWSLC/include" "$WORK/aws-lc-$AWSLC/lib/libcrypto.a"
plug notes "$HERE/pairs_notes.c" -I"$WORK/notes/$CURVES/small/c" -I"$WORK/aws-lc-$AWSLC/include" \
  "$WORK/notes/$CURVES/small/build/libfastp.a" "$WORK/aws-lc-$AWSLC/lib/libcrypto.a"
compile -o "$WORK/pairs" "$HERE/pairs.c" -ldl

"$WORK/compare" > "$WORK/compare.json"
"$WORK/pairs" "$WORK/openssl.so" "$WORK/awslc.so" "$WORK/notes.so" > "$WORK/pairs.json"
OQS_INSTALL_PATH="$OQS" LD_LIBRARY_PATH="$OQS/lib:${LD_LIBRARY_PATH:-}" \
  python3 "$HERE/compare.py" "$WORK/compare.json" --pairs "$WORK/pairs.json" --commit "$COMMIT" --out "$OUT"
