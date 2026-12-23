/* What one library offers to pairs.c.
 *
 * OpenSSL and AWS-LC use the same function names, so each library is linked into a shared object of its own that shows
 * nothing but library(). Public keys, ciphertexts and signatures cross this interface as the bytes that TLS sends. A
 * private key stays in the form in which the library keeps it.
 *
 * Key exchange has the three steps of a KEM, as in benchmark/bench.py. On a curve, encaps makes a fresh key pair, and the
 * "ciphertext" is its public key. Functions return 1 on success; keygen returns the private key, or NULL. */
#ifndef PAIRS_H
#define PAIRS_H
#include <stddef.h>
#include <stdint.h>

enum { MESSAGE = 256, LARGEST = 4800 }; /* bytes that are signed; room for any key, ciphertext or signature */

struct scheme {
  const char *algorithm;
  int id;                /* the library's own */
  size_t pk, ct, secret; /* sizes in bytes; ct is 0 if the scheme signs */
  void *(*keygen)(const struct scheme *, uint8_t *pk);
  int (*encaps)(const struct scheme *, uint8_t *ct, uint8_t *secret, const uint8_t *pk);
  int (*decaps)(const struct scheme *, uint8_t *secret, void *key, const uint8_t *ct);
  int (*sign)(const struct scheme *, uint8_t *signature, size_t *length, void *key, const uint8_t *message);
  int (*verify)(const struct scheme *, const uint8_t *pk, const uint8_t *message, const uint8_t *signature, size_t length);
  void (*release)(void *key);
};

struct library {
  const char *name, *version;
  const struct scheme *schemes;
  size_t count;
};

/* NULL if the library does not start on this machine. */
__attribute__((visibility("default"))) const struct library *library(void);

#endif
