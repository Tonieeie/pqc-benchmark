#!/usr/bin/env bash
# Issue a three-level certificate chain with one signature algorithm throughout:
#   root CA (self-signed) -> issuing CA -> leaf for www.example.com
#
#   tls-demo/make-certs.sh <openssl> <algorithm> <output dir>
#   algorithm: ecdsa-p256 | rsa-2048 | ml-dsa-44 | ml-dsa-65 | ml-dsa-87
#
# Needs OpenSSL 3.5 or later for ML-DSA. The server sends leaf.crt + issuing.crt;
# the client trusts root.crt, as a browser trusts a root from its store.
set -euo pipefail

OPENSSL=$1
ALG=$2
OUT=$3
CNF="$(cd "$(dirname "$0")" && pwd)/certs.cnf"
mkdir -p "$OUT"
cd "$OUT"

genkey() {
  case "$ALG" in
    ecdsa-p256) "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" ;;
    rsa-2048)   "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1" ;;
    # OpenSSL 3.5 knows ML-DSA natively: no provider, no extra library.
    ml-dsa-44|ml-dsa-65|ml-dsa-87) "$OPENSSL" genpkey -algorithm "${ALG^^}" -out "$1" ;;
    *) echo "unknown algorithm: $ALG" >&2; exit 2 ;;
  esac
}

# No -sha256 anywhere: ECDSA and RSA default to SHA-256, and ML-DSA signs the
# message itself ("pure" ML-DSA), so passing a digest would be an error for it.

genkey root.key
"$OPENSSL" req -x509 -new -key root.key -subj "/C=AU/O=PQC Benchmark Demo/CN=Demo Root CA" \
  -days 3650 -config "$CNF" -extensions root_ext -out root.crt

genkey issuing.key
"$OPENSSL" req -new -key issuing.key -subj "/C=AU/O=PQC Benchmark Demo/CN=Demo Issuing CA" \
  -config "$CNF" -out issuing.csr
"$OPENSSL" x509 -req -in issuing.csr -CA root.crt -CAkey root.key \
  -days 1095 -extfile "$CNF" -extensions issuing_ext -out issuing.crt

genkey leaf.key
"$OPENSSL" req -new -key leaf.key -subj "/CN=www.example.com" -config "$CNF" -out leaf.csr
"$OPENSSL" x509 -req -in leaf.csr -CA issuing.crt -CAkey issuing.key \
  -days 90 -extfile "$CNF" -extensions leaf_ext -out leaf.crt

"$OPENSSL" verify -CAfile root.crt -untrusted issuing.crt leaf.crt
for c in root issuing leaf; do
  "$OPENSSL" x509 -in "$c.crt" -outform DER -out "$c.der"
  printf '%-8s %5d bytes DER\n' "$c" "$(wc -c < "$c.der")"
done
