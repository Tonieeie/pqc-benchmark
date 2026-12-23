/* Classical algorithms next to their post-quantum replacements, in libraries that have both.
 *
 *   X25519        ML-KEM-768     what browsers use today, together
 *   ECDH P-384    ML-KEM-1024    what the Australian Information security manual prefers now, and approves beyond 2030
 *   ECDSA P-384   ML-DSA-87      the same for signatures
 *
 * compare.c shows how much faster ML-KEM and ML-DSA can get. This program is the other half of the question: what if the
 * classical side gets fast code as well? Each library comes in a shared object of its own (pairs.h). Before anything is
 * timed they have to understand each other: one library finishes the key exchange that another began, and accepts the
 * other's signatures.
 *
 * compare.sh builds and runs this; compare.py adds the JSON on stdout to results/implementations.json. */
#define _DEFAULT_SOURCE
#include "pairs.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { INPUTS = 32, CHECKS = 1000, ROUNDS = 40, BLOCK = 250, LIBRARIES = 3 };

/* One library's part in one algorithm, with the inputs of its timed calls */
static struct offer {
  const char *library;
  const struct scheme *scheme;
  void *key[INPUTS];
  uint8_t pk[INPUTS][LARGEST];
  uint8_t out[INPUTS][LARGEST]; /* ciphertexts, or signatures of the lengths below */
  size_t length[INPUTS];
} offers[LIBRARIES];
static int count; /* offers for the algorithm at hand */

static uint8_t message[MESSAGE];

static void expect(int ok, const char *algorithm, const char *library, const char *what) {
  if (ok) return;
  fprintf(stderr, "%s, %s: %s\n", algorithm, library, what);
  exit(1);
}

/* ------------------------------------------------------------------ checks */

/* One library makes a key pair, the next one uses the public key. i runs through every ordered pair of libraries. */
static void check(const char *algorithm) {
  uint8_t pk[LARGEST], out[LARGEST], secret[64], secret2[64];
  size_t length = 0;
  for (int i = 0; i < CHECKS; i++) {
    const struct offer *a = &offers[i % count], *b = &offers[i / count % count];
    const struct scheme *x = a->scheme, *y = b->scheme;
    void *key = x->keygen(x, pk);
    expect(key != NULL, algorithm, a->library, "no key pair");
    message[i % MESSAGE]++;
    if (x->ct) {
      expect(y->encaps(y, out, secret, pk), algorithm, b->library, "refuses another library's public key");
      expect(x->decaps(x, secret2, key, out), algorithm, a->library, "refuses another library's ciphertext");
      expect(!memcmp(secret, secret2, x->secret), algorithm, a->library, "arrives at a different secret");
      /* Not the first byte, which is only a tag on P-384, nor the highest bit of a byte, which X25519 may ignore */
      out[1 + i % (x->ct - 1)] ^= 1 << i % 7;
      expect(!x->decaps(x, secret2, key, out) || memcmp(secret, secret2, x->secret), algorithm, a->library,
             "arrives at the same secret from a damaged ciphertext");
    } else {
      expect(x->sign(x, out, &length, key, message), algorithm, a->library, "no signature");
      expect(y->verify(y, pk, message, out, length), algorithm, b->library, "refuses another library's signature");
      message[(i + 1) % MESSAGE] ^= 1;
      expect(!y->verify(y, pk, message, out, length), algorithm, b->library, "accepts a signature on another message");
    }
    x->release(key);
  }
}

/* ------------------------------------------------------------------ timing */

enum operation { KEYGEN, ENCAPS, DECAPS, SIGN, VERIFY };
static const char *const operations[] = {"keygen", "encaps", "decaps", "sign", "verify"};
static double samples[LIBRARIES][ROUNDS * BLOCK];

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

/* The libraries take turns in blocks of calls, and each of them goes first as often as the others. Round -1 warms up. */
static void measure(const char *algorithm, enum operation operation) {
  static int rows;
  uint8_t out[LARGEST], secret[64];
  size_t length;
  for (int round = -1; round < ROUNDS; round++)
    for (int turn = 0; turn < count; turn++) {
      const int l = (round + 1 + turn) % count;
      const struct offer *o = &offers[l];
      const struct scheme *s = o->scheme;
      for (int i = 0; i < BLOCK; i++) {
        const int j = i % INPUTS;
        void *made = NULL;
        int ok = 0;
        const double start = now();
        switch (operation) {
        case KEYGEN: ok = (made = s->keygen(s, out)) != NULL; break;
        case ENCAPS: ok = s->encaps(s, out, secret, o->pk[j]); break;
        case DECAPS: ok = s->decaps(s, secret, o->key[j], o->out[j]); break;
        case SIGN: ok = s->sign(s, out, &length, o->key[j], message); break;
        case VERIFY: ok = s->verify(s, o->pk[j], message, o->out[j], o->length[j]); break;
        }
        const double time = now() - start;
        if (made) s->release(made);
        expect(ok, algorithm, o->library, "failed while being timed");
        if (round >= 0) samples[l][round * BLOCK + i] = time;
      }
    }

  const int n = ROUNDS * BLOCK;
  printf("%s\n  {\"algorithm\": \"%s\", \"operation\": \"%s\"", rows++ ? "," : "", algorithm, operations[operation]);
  for (int l = 0; l < count; l++) {
    double *s = samples[l];
    qsort(s, n, sizeof *s, ascending);
    printf(", \"%s\": {\"median_us\": %.3f, \"p25_us\": %.3f, \"p75_us\": %.3f}", offers[l].library, (s[n / 2 - 1] + s[n / 2]) / 2e3,
           s[n / 4] / 1e3, s[3 * n / 4] / 1e3);
  }
  printf("}");
}

static void compare(const char *algorithm, const struct library *const *libraries, int loaded) {
  count = 0;
  for (int l = 0; l < loaded; l++)
    for (size_t i = 0; i < libraries[l]->count; i++)
      if (!strcmp(libraries[l]->schemes[i].algorithm, algorithm)) {
        offers[count].library = libraries[l]->name;
        offers[count++].scheme = &libraries[l]->schemes[i];
      }
  if (!count) return;
  check(algorithm);

  const int signs = !offers[0].scheme->ct;
  for (int l = 0; l < count; l++)
    for (int j = 0; j < INPUTS; j++) {
      struct offer *o = &offers[l];
      const struct scheme *s = o->scheme;
      uint8_t secret[64];
      o->key[j] = s->keygen(s, o->pk[j]);
      expect(o->key[j] && (signs ? s->sign(s, o->out[j], &o->length[j], o->key[j], message) : s->encaps(s, o->out[j], secret, o->pk[j])),
             algorithm, o->library, "no inputs for the timed calls");
    }
  for (int operation = signs ? SIGN : KEYGEN; operation <= (signs ? VERIFY : DECAPS); operation++) measure(algorithm, operation);
  for (int l = 0; l < count; l++)
    for (int j = 0; j < INPUTS; j++) offers[l].scheme->release(offers[l].key[j]);
}

int main(int argc, char **argv) {
  static const char *const algorithms[] = {"X25519", "ML-KEM-768", "ECDH P-384", "ML-KEM-1024", "ECDSA P-384", "ML-DSA-87"};
  const struct library *libraries[LIBRARIES];
  const int loaded = argc - 1;
  if (loaded < 1 || loaded > LIBRARIES) {
    fprintf(stderr, "usage: pairs LIBRARY.so ... (up to %d)\n", LIBRARIES);
    return 2;
  }
  printf("{\"checks\": %d, \"calls\": %d, \"message_bytes\": %d, \"versions\": {", CHECKS, ROUNDS * BLOCK, MESSAGE);
  for (int l = 0; l < loaded; l++) {
    void *object = dlopen(argv[l + 1], RTLD_NOW | RTLD_LOCAL);
    if (!object) {
      fprintf(stderr, "%s\n", dlerror());
      return 1;
    }
    const struct library *(*start)(void) = (const struct library *(*)(void))dlsym(object, "library");
    libraries[l] = start ? start() : NULL;
    expect(libraries[l] != NULL, "library", argv[l + 1], "does not start");
    printf("%s\"%s\": \"%s\"", l ? ", " : "", libraries[l]->name, libraries[l]->version);
  }
  printf("}, \"rows\": [");
  for (size_t i = 0; i < sizeof algorithms / sizeof *algorithms; i++) compare(algorithms[i], libraries, loaded);
  printf("\n]}\n");
  return 0;
}
