/* OpenSSL and AWS-LC for pairs.c. AWS-LC keeps OpenSSL's EVP interface, so this file is compiled once against each; only
 * ML-KEM and ML-DSA keys are made in different ways.
 *
 * The calls are those of a TLS connection: a public key arrives as bytes and is decoded for each use, while a private
 * key stays loaded. */
#include "pairs.h"

#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <string.h>

enum { CURVE25519, P384, MLKEM768, MLKEM1024, MLDSA87, IDS };

/* ------------------------------------------------------------------ keys */

/* A context that makes keys of one kind, set up on first use */
static EVP_PKEY_CTX *generator(const struct scheme *s) {
  static EVP_PKEY_CTX *made[IDS];
  if (made[s->id]) return made[s->id];
  EVP_PKEY_CTX *ctx = NULL;
  int ok = 0;
  if (s->id == CURVE25519) {
    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    ok = ctx && EVP_PKEY_keygen_init(ctx) == 1;
  } else if (s->id == P384) {
    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    ok = ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1) == 1;
  } else {
#ifdef OPENSSL_IS_AWSLC
    ctx = EVP_PKEY_CTX_new_id(s->id == MLDSA87 ? EVP_PKEY_PQDSA : EVP_PKEY_KEM, NULL);
    ok = ctx && (s->id == MLDSA87 ? EVP_PKEY_CTX_pqdsa_set_params(ctx, NID_MLDSA87)
                                  : EVP_PKEY_CTX_kem_set_params(ctx, s->id == MLKEM768 ? NID_MLKEM768 : NID_MLKEM1024)) == 1;
#else
    ctx = EVP_PKEY_CTX_new_from_name(NULL, s->algorithm, NULL);
    ok = ctx != NULL;
#endif
    ok = ok && EVP_PKEY_keygen_init(ctx) == 1;
  }
  if (!ok) {
    EVP_PKEY_CTX_free(ctx);
    return NULL;
  }
  return made[s->id] = ctx;
}

static void *keygen(const struct scheme *s, uint8_t *pk) {
  EVP_PKEY_CTX *ctx = generator(s);
  EVP_PKEY *key = NULL;
  size_t length = s->pk;
  if (!ctx || EVP_PKEY_keygen(ctx, &key) != 1) return NULL;
  if (s->id == P384) {
    uint8_t *point = NULL;
    length = EVP_PKEY_get1_tls_encodedpoint(key, &point);
    if (length == s->pk) memcpy(pk, point, length);
    OPENSSL_free(point);
  } else if (EVP_PKEY_get_raw_public_key(key, pk, &length) != 1) {
    length = 0;
  }
  if (length == s->pk) return key;
  EVP_PKEY_free(key);
  return NULL;
}

static void release(void *key) { EVP_PKEY_free(key); }

static EVP_PKEY *decode(const struct scheme *s, const uint8_t *pk) {
  if (s->id == CURVE25519) return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pk, s->pk);
  if (s->id == P384) {
    static EVP_PKEY *curve; /* any key on the curve; the new one takes the curve from it, as in libssl */
    EVP_PKEY_CTX *ctx = generator(s);
    if (!curve && (!ctx || EVP_PKEY_keygen(ctx, &curve) != 1)) return NULL;
    EVP_PKEY *key = EVP_PKEY_new();
    if (key && EVP_PKEY_copy_parameters(key, curve) == 1 && EVP_PKEY_set1_tls_encodedpoint(key, pk, s->pk) == 1) return key;
    EVP_PKEY_free(key);
    return NULL;
  }
#ifdef OPENSSL_IS_AWSLC
  if (s->id == MLDSA87) return EVP_PKEY_pqdsa_new_raw_public_key(NID_MLDSA87, pk, s->pk);
  return EVP_PKEY_kem_new_raw_public_key(s->id == MLKEM768 ? NID_MLKEM768 : NID_MLKEM1024, pk, s->pk);
#else
  return EVP_PKEY_new_raw_public_key_ex(NULL, s->algorithm, NULL, pk, s->pk);
#endif
}

/* ------------------------------------------------------------------ key exchange */

static int derive(const struct scheme *s, uint8_t *secret, EVP_PKEY *key, EVP_PKEY *peer) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
  size_t length = s->secret;
  const int ok = ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
                 EVP_PKEY_derive(ctx, secret, &length) == 1 && length == s->secret;
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int encaps(const struct scheme *s, uint8_t *ct, uint8_t *secret, const uint8_t *pk) {
  EVP_PKEY *peer = decode(s, pk);
  int ok = 0;
  if (!peer) return 0;
  if (s->id == CURVE25519 || s->id == P384) {
    EVP_PKEY *fresh = keygen(s, ct);
    ok = fresh && derive(s, secret, fresh, peer);
    EVP_PKEY_free(fresh);
  } else {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(peer, NULL);
    size_t length = s->ct, length2 = s->secret;
    ok = ctx != NULL;
#ifndef OPENSSL_IS_AWSLC
    ok = ok && EVP_PKEY_encapsulate_init(ctx, NULL) == 1;
#endif
    ok = ok && EVP_PKEY_encapsulate(ctx, ct, &length, secret, &length2) == 1 && length == s->ct && length2 == s->secret;
    EVP_PKEY_CTX_free(ctx);
  }
  EVP_PKEY_free(peer);
  return ok;
}

static int decaps(const struct scheme *s, uint8_t *secret, void *key, const uint8_t *ct) {
  int ok = 0;
  if (s->id == CURVE25519 || s->id == P384) {
    EVP_PKEY *peer = decode(s, ct);
    ok = peer && derive(s, secret, key, peer);
    EVP_PKEY_free(peer);
  } else {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    size_t length = s->secret;
    ok = ctx != NULL;
#ifndef OPENSSL_IS_AWSLC
    ok = ok && EVP_PKEY_decapsulate_init(ctx, NULL) == 1;
#endif
    ok = ok && EVP_PKEY_decapsulate(ctx, secret, &length, ct, s->ct) == 1 && length == s->secret;
    EVP_PKEY_CTX_free(ctx);
  }
  return ok;
}

/* ------------------------------------------------------------------ signatures */

/* ML-DSA hashes the message itself. */
static const EVP_MD *digest(const struct scheme *s) { return s->id == P384 ? EVP_sha384() : NULL; }

static int sign(const struct scheme *s, uint8_t *signature, size_t *length, void *key, const uint8_t *message) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  *length = LARGEST;
  const int ok = ctx && EVP_DigestSignInit(ctx, NULL, digest(s), NULL, key) == 1 &&
                 EVP_DigestSign(ctx, signature, length, message, MESSAGE) == 1;
  EVP_MD_CTX_free(ctx);
  return ok;
}

static int verify(const struct scheme *s, const uint8_t *pk, const uint8_t *message, const uint8_t *signature, size_t length) {
  EVP_PKEY *key = decode(s, pk);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  const int ok = key && ctx && EVP_DigestVerifyInit(ctx, NULL, digest(s), NULL, key) == 1 &&
                 EVP_DigestVerify(ctx, signature, length, message, MESSAGE) == 1;
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok;
}

/* ------------------------------------------------------------------ what is on offer */

#define EXCHANGE(name, id, pk, ct, secret) {name, id, pk, ct, secret, keygen, encaps, decaps, NULL, NULL, release}
#define SIGNATURE(name, id, pk) {name, id, pk, 0, 0, keygen, NULL, NULL, sign, verify, release}
static const struct scheme schemes[] = {
    EXCHANGE("X25519", CURVE25519, 32, 32, 32),
    EXCHANGE("ECDH P-384", P384, 97, 97, 48),
    EXCHANGE("ML-KEM-768", MLKEM768, 1184, 1088, 32),
    EXCHANGE("ML-KEM-1024", MLKEM1024, 1568, 1568, 32),
    SIGNATURE("ECDSA P-384", P384, 97),
    SIGNATURE("ML-DSA-87", MLDSA87, 2592),
};

const struct library *library(void) {
  static struct library l = {
#ifdef OPENSSL_IS_AWSLC
      "awslc",
#else
      "openssl",
#endif
      NULL, schemes, sizeof schemes / sizeof *schemes};
  l.version = OpenSSL_version(OPENSSL_VERSION);
  return &l;
}
