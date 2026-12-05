# Post-quantum cryptography, measured

**How much bigger and slower are NIST's post-quantum algorithms than RSA and elliptic curves?**
This project measures it with [Open Quantum Safe](https://openquantumsafe.org/) and explains the results
in an interactive page.

**Live page: https://tonieeie.github.io/pqc-benchmark/**  ·  中文学习笔记: [NOTES.zh-CN.md](NOTES.zh-CN.md)

A large enough quantum computer running Shor's algorithm would break RSA and elliptic-curve cryptography.
NIST standardised replacements in August 2024: **ML-KEM** (FIPS 203) for key establishment and **ML-DSA**
(FIPS 204) for signatures, with **SLH-DSA** (FIPS 205) as a hash-based alternative. Australia's ASD guidance
is to stop using traditional asymmetric cryptography by the end of 2030. This repository answers a practical
question for that migration: *what does switching cost, in bytes and in time?*

## What I found

| | Classical | Post-quantum | Ratio |
|---|---|---|---|
| Key-exchange public key | X25519: 32 B | ML-KEM-768: 1,184 B | **37×** |
| Key-exchange ciphertext | X25519: 32 B | ML-KEM-768: 1,088 B | 34× |
| Signature | ECDSA P-256: 64 B | ML-DSA-65: 3,309 B | **52×** |
| Signing public key | ECDSA P-256: 65 B | ML-DSA-65: 1,952 B | 30× |
| Public-key bytes in a TLS 1.3 handshake¹ | X25519 + ECDSA: 514 B | X25519+ML-KEM-768 + ML-DSA-65: 22,785 B | 44× |
| Full key exchange (keygen + encaps + decaps)² | X25519: 150 µs | ML-KEM-768: 61 µs | **2.5× faster** |
| Sign / verify² | Ed25519: 36 / 115 µs | ML-DSA-65: 121 / 57 µs | 3.4× slower / 2× faster |

¹ Key shares, two certificates (2 public keys + 2 signatures), CertificateVerify and two Certificate Transparency
signatures. Other certificate fields not counted.
² Median on a GitHub Actions runner (AMD EPYC 7763, ubuntu-24.04), liboqs 0.16.0 with AVX2, OpenSSL via
`cryptography`, all called from Python. Absolute times vary by machine; the ratios are what carries over.

- **Size, not speed, is the cost.** ML-KEM is fast: a full ML-KEM-768 exchange took 61 µs, less than half of
  X25519's 150 µs and a tiny fraction of RSA-2048 key generation (about 40 ms). What grows is the number of bytes, which is what breaks packet limits,
  constrained devices and protocols with fixed-size fields.
- **Key exchange is the easy part.** Hybrid X25519 + ML-KEM-768 adds about 2.2 KB per handshake and is already
  on by default in major browsers.
- **Signatures are the hard part.** A certificate chain carries several keys and signatures, so ML-DSA pushes the
  server's handshake past TCP's typical 10-packet initial window, which costs an extra round trip.
- Every measured size is checked against the parameter sets in FIPS 203 / 204 / 205; the run fails if any differ.

See the live page for every algorithm, the spread across runs, and the machine details.

## What the page shows

1. **Sizes** of public keys, ciphertexts, signatures and secret keys, linear or log scale.
2. **Squares**: each square is 32 bytes, so a 37× difference is something you can see.
3. **Anatomy**: where ML-KEM's and ML-DSA's bytes come from, derived from the FIPS parameter sets and checked
   against the measured sizes (e.g. 1,184 = 3 × 256 × 12 / 8 + 32).
4. **Speed**: median time for key generation, encapsulation/signing and decapsulation/verification.
5. **TLS calculator**: pick a key exchange and a signature scheme and see the handshake size against packet and
   congestion-window limits.
6. **Method and full data tables.**

## Algorithms

| Key establishment | Signatures |
|---|---|
| RSA-2048, RSA-3072 (RSA-OAEP) | RSA-2048, RSA-3072 (RSA-PSS) |
| ECDH P-256, X25519 | ECDSA P-256, Ed25519 |
| **ML-KEM-512 / 768 / 1024** | **ML-DSA-44 / 65 / 87** |
| X25519 + ML-KEM-768 (hybrid, as in TLS) | Falcon-512 (FN-DSA) |
| Classic McEliece 348864, HQC-128 (if enabled in liboqs) | SLH-DSA-SHA2-128s / 128f |

Classical schemes are measured through the same KEM interface as ML-KEM (as HPKE, RFC 9180, does): for
Diffie-Hellman the "ciphertext" is an ephemeral public key; for RSA it is RSA-OAEP encryption of a 32-byte secret.

## Run it yourself

With Docker (builds liboqs 0.16.0 from source):

```bash
docker build -t pqc-benchmark .
docker run --rm -v "$PWD/results:/app/results" pqc-benchmark
cp results/results.json docs/data/results.json
```

Without Docker, on Linux or macOS: build and install [liboqs](https://github.com/open-quantum-safe/liboqs) as a
shared library, then

```bash
pip install -r benchmark/requirements.txt
python benchmark/bench.py --out results/results.json   # add --quick for a short smoke test
```

To view the page locally: `python -m http.server --directory docs`, then open http://localhost:8000.

## Method and caveats

- Post-quantum algorithms: liboqs 0.16.0 via `liboqs-python`. Classical algorithms: OpenSSL via `cryptography`.
- Each operation runs for at least one second and at least 15 times; the page reports the median and the
  interquartile range.
- All timings pass through Python, which adds about a microsecond per call for both libraries.
- On Linux, liboqs is built with `OQS_DIST_BUILD` (AVX2 code chosen at run time). The Windows run uses portable C;
  the page always states which build produced the numbers it shows.
- This compares performance, not security. liboqs is intended for prototyping and experimentation.

### A benchmarking lesson

The first run was on Windows, with liboqs compiled using the Zig C compiler. ML-KEM key generation came out
several times slower than decapsulation, which is backwards: decapsulation does more arithmetic. Timing the
random-number generator showed each call cost about 110 µs in that build, against roughly 40 µs for the key
generation arithmetic. Decapsulation is deterministic, so it was unaffected. That run is kept in
[`results/windows-portable-c.json`](results/windows-portable-c.json) and can be viewed on the page with
`?run=windows-portable-c`.

## Repository layout

```
benchmark/bench.py        the benchmark (sizes, timings, checks against FIPS parameter sets)
Dockerfile                reproducible environment: liboqs + liboqs-python + cryptography
NOTES.zh-CN.md            study notes in Chinese: why every number looks the way it does
results/                  raw JSON output of each run
docs/                     the interactive page (plain HTML, CSS and JavaScript, no dependencies)
docs/data/results.json    the run the page shows
```

## References

- NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA)
- Australian Signals Directorate, [Planning for post-quantum cryptography](https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography)
- IETF draft, [Hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
- Open Quantum Safe: [liboqs](https://github.com/open-quantum-safe/liboqs), [liboqs-python](https://github.com/open-quantum-safe/liboqs-python)

## License

MIT
