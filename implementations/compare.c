/* ML-KEM and ML-DSA in two libraries, called in turn from one C program.
 *
 *   liboqs   the library behind the main benchmark, which calls it from Python
 *   fastpq   "Fast ML-KEM, ML-DSA and SHA-3", note 000003 in github.com/anthropics/crypto-notes
 *
 * Both take their random bytes from one small generator that restarts at the same point for each of them. They must
 * then produce the same keys, ciphertexts, shared secrets and signatures, byte for byte, and this is checked before
 * anything is timed. It also makes them do the same work: an ML-DSA signature takes a varying number of attempts, and
 * the random bytes decide how many.
 *
 * compare.sh builds and runs this; compare.py turns the JSON on stdout into results/implementations.json. */
#define _DEFAULT_SOURCE
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fastpq.h"

enum { INPUTS = 32, CHECKS = 1000, ROUNDS = 40, BLOCK = 250, MESSAGE = 256 };
enum { LIBOQS, FASTPQ };

static unsigned cpu; /* the version of its code that fastpq picks for this processor */

/* splitmix64. Good enough to drive a benchmark, never to make real keys. */
static uint64_t rng;
static void random_bytes(uint8_t *out, size_t length) {
  while (length) {
    uint64_t z = rng += 0x9e3779b97f4a7c15u;
    z = (z ^ z >> 30) * 0xbf58476d1ce4e5b9u;
    z = (z ^ z >> 27) * 0x94d049bb133111ebu;
    z ^= z >> 31;
    size_t n = length < sizeof z ? length : sizeof z;
    memcpy(out, &z, n);
    out += n;
    length -= n;
  }
}

static void expect(int ok, const char *algorithm, const char *what) {
  if (ok) return;
  fprintf(stderr, "%s: %s\n", algorithm, what);
  exit(1);
}

static uint8_t *buffer(size_t size) {
  uint8_t *p = calloc(1, size);
  expect(p != NULL, "calloc", "out of memory");
  return p;
}

/* ------------------------------------------------------------------ timing */

static double samples[2][ROUNDS * BLOCK];

static double now(void) {
  struct timespec t;
#ifdef CLOCK_MONOTONIC_RAW
  clock_gettime(CLOCK_MONOTONIC_RAW, &t);
#else
  clock_gettime(CLOCK_MONOTONIC, &t);
#endif
  return t.tv_sec * 1e9 + t.tv_nsec;
}

static int ascending(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}

static void report(const char *algorithm, const char *operation) {
  static int rows;
  static const char *name[] = {"liboqs", "fastpq"};
  const int n = ROUNDS * BLOCK;
  printf("%s\n  {\"algorithm\": \"%s\", \"operation\": \"%s\"", rows++ ? "," : "", algorithm, operation);
  for (int library = 0; library < 2; library++) {
    double *s = samples[library];
    qsort(s, n, sizeof *s, ascending);
    printf(", \"%s\": {\"median_us\": %.3f, \"p25_us\": %.3f, \"p75_us\": %.3f}", name[library], (s[n / 2 - 1] + s[n / 2]) / 2e3,
           s[n / 4] / 1e3, s[3 * n / 4] / 1e3);
  }
  printf("}");
}

/* Time the two calls in alternating blocks, each library going first in every other round. A block restarts the
 * generator, so the n-th call of one library gets the random bytes of the n-th call of the other. Round -1 warms up.
 * The calls may use j, which walks through the inputs. */
#define COMPARE(algorithm, operation, CALL_LIBOQS, CALL_FASTPQ)          \
  do {                                                                   \
    int ok = 1;                                                          \
    for (int round = -1; round < ROUNDS; round++)                        \
      for (int turn = 0; turn < 2; turn++) {                             \
        const int library = turn ^ (round & 1);                          \
        rng = 1000 + round;                                              \
        for (int i = 0; i < BLOCK; i++) {                                \
          const size_t j = i % INPUTS;                                   \
          (void)j;                                                       \
          const double start = now();                                    \
          if (library == LIBOQS)                                         \
            ok &= (CALL_LIBOQS) == OQS_SUCCESS;                          \
          else                                                           \
            ok &= (CALL_FASTPQ) == 1;                                    \
          const double time = now() - start;                             \
          if (round >= 0) samples[library][round * BLOCK + i] = time;    \
        }                                                                \
      }                                                                  \
    expect(ok, algorithm, operation " failed while being timed");        \
    report(algorithm, operation);                                        \
  } while (0)

/* ------------------------------------------------------------------ ML-KEM */

struct kem {
  const char *name;
  size_t ek, dk, ct;
  void (*keygen)(unsigned, uint8_t *, uint8_t *, const uint8_t *);
  int (*encaps)(unsigned, uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
  int (*decaps)(unsigned, uint8_t *, const uint8_t *, const uint8_t *);
};
#define KEM(N)                                                                                                      \
  {"ML-KEM-" #N,           FASTPQ_MLKEM##N##_EK,    FASTPQ_MLKEM##N##_DK,    FASTPQ_MLKEM##N##_CT,                  \
   fastpq_mlkem##N##_keygen, fastpq_mlkem##N##_encaps, fastpq_mlkem##N##_decaps}
static const struct kem kems[] = {KEM(512), KEM(768), KEM(1024)};

static void compare_kem(const struct kem *k) {
  OQS_KEM *o = OQS_KEM_new(k->name);
  expect(o != NULL, k->name, "not enabled in this liboqs build");
  expect(o->length_public_key == k->ek && o->length_secret_key == k->dk && o->length_ciphertext == k->ct && o->length_shared_secret == 32,
         k->name, "the libraries disagree on sizes");
  uint8_t *eks = buffer(INPUTS * k->ek), *dks = buffer(INPUTS * k->dk), *cts = buffer(INPUTS * k->ct);
  uint8_t *ek2 = buffer(k->ek), *dk2 = buffer(k->dk), *ct2 = buffer(k->ct);
  uint8_t seed[64], secret[32], secret2[32];

  for (int i = 0; i < CHECKS; i++) {
    const size_t j = i % INPUTS;
    uint8_t *ek = eks + j * k->ek, *dk = dks + j * k->dk, *ct = cts + j * k->ct;
    int ok = 1;
    rng = i;
    ok &= OQS_KEM_keypair(o, ek, dk) == OQS_SUCCESS;
    rng = i;
    random_bytes(seed, 64);
    k->keygen(cpu, ek2, dk2, seed);
    expect(ok && !memcmp(ek, ek2, k->ek) && !memcmp(dk, dk2, k->dk), k->name, "different keys from the same seed");

    rng = CHECKS + i;
    ok &= OQS_KEM_encaps(o, ct, secret, ek) == OQS_SUCCESS;
    rng = CHECKS + i;
    random_bytes(seed, 32);
    ok &= k->encaps(cpu, ct2, secret2, ek, seed);
    expect(ok && !memcmp(ct, ct2, k->ct) && !memcmp(secret, secret2, 32), k->name, "different ciphertexts from the same seed");

    ok &= OQS_KEM_decaps(o, secret2, ct, dk) == OQS_SUCCESS && !memcmp(secret, secret2, 32);
    ok &= k->decaps(cpu, secret2, ct, dk) && !memcmp(secret, secret2, 32);
    expect(ok, k->name, "decapsulation does not give back the shared secret");

    /* A damaged ciphertext gives a secret that looks random but is fixed by the standard: again the same in both. */
    uint8_t rejected[32];
    ct2[i % k->ct] ^= 1 << i % 8;
    ok &= OQS_KEM_decaps(o, rejected, ct2, dk) == OQS_SUCCESS && k->decaps(cpu, secret2, ct2, dk);
    expect(ok && !memcmp(rejected, secret2, 32) && memcmp(rejected, secret, 32), k->name, "a damaged ciphertext is handled differently");
  }

  COMPARE(k->name, "keygen", OQS_KEM_keypair(o, ek2, dk2), (random_bytes(seed, 64), k->keygen(cpu, ek2, dk2, seed), 1));
  COMPARE(k->name, "encaps", OQS_KEM_encaps(o, ct2, secret, eks + j * k->ek),
          (random_bytes(seed, 32), k->encaps(cpu, ct2, secret, eks + j * k->ek, seed)));
  COMPARE(k->name, "decaps", OQS_KEM_decaps(o, secret, cts + j * k->ct, dks + j * k->dk),
          k->decaps(cpu, secret, cts + j * k->ct, dks + j * k->dk));

  free(eks), free(dks), free(cts), free(ek2), free(dk2), free(ct2);
  OQS_KEM_free(o);
}

/* ------------------------------------------------------------------ ML-DSA */

struct dsa {
  const char *name;
  size_t pk, sk, sig;
  int (*keygen)(unsigned, uint8_t *, uint8_t *, const uint8_t *);
  int (*sign)(unsigned, uint8_t *, const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *);
  int (*verify)(unsigned, const uint8_t *, const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t);
};
#define DSA(N)                                                                                                      \
  {"ML-DSA-" #N,           FASTPQ_MLDSA##N##_PK,  FASTPQ_MLDSA##N##_SK,   FASTPQ_MLDSA##N##_SIG,                    \
   fastpq_mldsa##N##_keygen, fastpq_mldsa##N##_sign, fastpq_mldsa##N##_verify}
static const struct dsa dsas[] = {DSA(44), DSA(65), DSA(87)};

static void compare_dsa(const struct dsa *k) {
  OQS_SIG *o = OQS_SIG_new(k->name);
  expect(o != NULL, k->name, "not enabled in this liboqs build");
  expect(o->length_public_key == k->pk && o->length_secret_key == k->sk && o->length_signature == k->sig, k->name,
         "the libraries disagree on sizes");
  uint8_t *pks = buffer(INPUTS * k->pk), *sks = buffer(INPUTS * k->sk), *sigs = buffer(INPUTS * k->sig);
  uint8_t *messages = buffer(INPUTS * MESSAGE), *pk2 = buffer(k->pk), *sk2 = buffer(k->sk), *sig2 = buffer(k->sig);
  uint8_t seed[32];
  size_t length;

  for (int i = 0; i < CHECKS; i++) {
    const size_t j = i % INPUTS;
    uint8_t *pk = pks + j * k->pk, *sk = sks + j * k->sk, *sig = sigs + j * k->sig, *message = messages + j * MESSAGE;
    int ok = 1;
    rng = i;
    ok &= OQS_SIG_keypair(o, pk, sk) == OQS_SUCCESS;
    rng = i;
    random_bytes(seed, 32);
    ok &= k->keygen(cpu, pk2, sk2, seed);
    expect(ok && !memcmp(pk, pk2, k->pk) && !memcmp(sk, sk2, k->sk), k->name, "different keys from the same seed");

    random_bytes(message, MESSAGE);
    rng = CHECKS + i;
    ok &= OQS_SIG_sign(o, sig, &length, message, MESSAGE, sk) == OQS_SUCCESS && length == k->sig;
    rng = CHECKS + i;
    random_bytes(seed, 32);
    ok &= k->sign(cpu, sig2, sk, message, MESSAGE, NULL, 0, seed);
    expect(ok && !memcmp(sig, sig2, k->sig), k->name, "different signatures from the same seed");

    ok &= OQS_SIG_verify(o, message, MESSAGE, sig, k->sig, pk) == OQS_SUCCESS;
    ok &= k->verify(cpu, pk, sig, message, MESSAGE, NULL, 0);
    expect(ok, k->name, "a valid signature is refused");
    sig2[i % k->sig] ^= 1 << i % 8;
    ok &= OQS_SIG_verify(o, message, MESSAGE, sig2, k->sig, pk) != OQS_SUCCESS;
    ok &= !k->verify(cpu, pk, sig2, message, MESSAGE, NULL, 0);
    expect(ok, k->name, "a damaged signature is accepted");
  }

  COMPARE(k->name, "keygen", OQS_SIG_keypair(o, pk2, sk2), (random_bytes(seed, 32), k->keygen(cpu, pk2, sk2, seed)));
  COMPARE(k->name, "sign", OQS_SIG_sign(o, sig2, &length, messages + j * MESSAGE, MESSAGE, sks + j * k->sk),
          (random_bytes(seed, 32), k->sign(cpu, sig2, sks + j * k->sk, messages + j * MESSAGE, MESSAGE, NULL, 0, seed)));
  COMPARE(k->name, "verify", OQS_SIG_verify(o, messages + j * MESSAGE, MESSAGE, sigs + j * k->sig, k->sig, pks + j * k->pk),
          k->verify(cpu, pks + j * k->pk, sigs + j * k->sig, messages + j * MESSAGE, MESSAGE, NULL, 0));

  free(pks), free(sks), free(sigs), free(messages), free(pk2), free(sk2), free(sig2);
  OQS_SIG_free(o);
}

int main(void) {
  static const char *target[] = {"portable", "avx2", "avx512y", "avx512", "neon", "sha3", "apple", "zen", "v2"};
  OQS_init();
  OQS_randombytes_custom_algorithm(random_bytes);
  cpu = fastpq_cpu();
  const unsigned t = cpu & 255;
  printf("{\"liboqs\": \"%s\", \"fastpq_target\": \"%s\", \"checks\": %d, \"calls\": %d, \"message_bytes\": %d, \"rows\": [", OQS_version(),
         t < sizeof target / sizeof *target ? target[t] : "unknown", CHECKS, ROUNDS * BLOCK, MESSAGE);
  for (size_t i = 0; i < sizeof kems / sizeof *kems; i++) compare_kem(&kems[i]);
  for (size_t i = 0; i < sizeof dsas / sizeof *dsas; i++) compare_dsa(&dsas[i]);
  printf("\n]}\n");
  OQS_destroy();
  return 0;
}
