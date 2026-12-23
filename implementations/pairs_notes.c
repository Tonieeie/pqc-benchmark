/* "Fast P-384 and P-521", note 000002 in github.com/anthropics/crypto-notes, for pairs.c.
 *
 * The note's library computes on the curve. What a program needs around it comes from AWS-LC: random bytes, SHA-384 and
 * the encoding of signatures. */
#include "pairs.h"

#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/mem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <string.h>

#include "fastp.h"

enum { SIZE = 48, TAG = 4 }; /* bytes of a number; the first byte of an uncompressed point */

static _Alignas(64) fastp_curve curve;
static _Alignas(64) fastp_work work;

/* A random number is too large for a private key less than once in 2^190; then the call fails. */
static int key_pair(uint8_t *key, uint8_t *pk) {
  pk[0] = TAG;
  return RAND_bytes(key, SIZE) == 1 && !fastp_public_key(&curve, &work, pk + 1, key);
}

static int shared(uint8_t *secret, const uint8_t *key, const uint8_t *peer) {
  uint8_t seed[32];
  return peer[0] == TAG && RAND_bytes(seed, sizeof seed) == 1 && !fastp_ecdh(&curve, &work, secret, key, peer + 1, seed);
}

static void *keygen(const struct scheme *s, uint8_t *pk) {
  (void)s;
  uint8_t *key = OPENSSL_malloc(SIZE);
  if (key && key_pair(key, pk)) return key;
  OPENSSL_free(key);
  return NULL;
}

static void release(void *key) { OPENSSL_free(key); }

static int encaps(const struct scheme *s, uint8_t *ct, uint8_t *secret, const uint8_t *pk) {
  (void)s;
  uint8_t key[SIZE];
  return key_pair(key, ct) && shared(secret, key, pk);
}

static int decaps(const struct scheme *s, uint8_t *secret, void *key, const uint8_t *ct) {
  (void)s;
  return shared(secret, key, ct);
}

static int sign(const struct scheme *s, uint8_t *signature, size_t *length, void *key, const uint8_t *message) {
  (void)s;
  uint8_t digest[SHA384_DIGEST_LENGTH], nonce[SIZE], raw[2 * SIZE], *der = NULL;
  SHA384(message, MESSAGE, digest);
  if (RAND_bytes(nonce, SIZE) != 1 || fastp_sign(&curve, &work, raw, key, nonce, digest, sizeof digest)) return 0;
  ECDSA_SIG *both = ECDSA_SIG_new();
  const int ok = both && BN_bin2bn(raw, SIZE, both->r) && BN_bin2bn(raw + SIZE, SIZE, both->s) && ECDSA_SIG_to_bytes(&der, length, both) == 1 &&
                 *length <= LARGEST;
  if (ok) memcpy(signature, der, *length);
  OPENSSL_free(der);
  ECDSA_SIG_free(both);
  return ok;
}

static int verify(const struct scheme *s, const uint8_t *pk, const uint8_t *message, const uint8_t *signature, size_t length) {
  (void)s;
  uint8_t digest[SHA384_DIGEST_LENGTH], raw[2 * SIZE];
  ECDSA_SIG *both = ECDSA_SIG_from_bytes(signature, length);
  const int ok = both && BN_bn2binpad(ECDSA_SIG_get0_r(both), raw, SIZE) == SIZE && BN_bn2binpad(ECDSA_SIG_get0_s(both), raw + SIZE, SIZE) == SIZE;
  ECDSA_SIG_free(both);
  SHA384(message, MESSAGE, digest);
  return ok && pk[0] == TAG && !fastp_verify(&curve, &work, pk + 1, digest, sizeof digest, raw);
}

static const struct scheme schemes[] = {
    {"ECDH P-384", 0, 97, 97, 48, keygen, encaps, decaps, NULL, NULL, release},
    {"ECDSA P-384", 0, 97, 0, 0, keygen, NULL, NULL, sign, verify, release},
};

const struct library *library(void) {
  static const struct library l = {"notes", "crypto-notes 000002", schemes, sizeof schemes / sizeof *schemes};
  return fastp_init(&curve, &work, 384, fastp_cpu()) ? NULL : &l;
}
