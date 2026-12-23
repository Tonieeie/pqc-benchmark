# Post-quantum cryptography, measured

**How much bigger and slower are NIST's post-quantum algorithms than RSA and elliptic curves?**
This project measures it with [Open Quantum Safe](https://openquantumsafe.org/) and explains the results
in an interactive page.

**Live page: https://tonieeie.github.io/pqc-benchmark/**  ·  中文学习笔记: [NOTES.zh-CN.md](NOTES.zh-CN.md)

<a href="https://tonieeie.github.io/pqc-benchmark/"><img src="docs/img/preview.png" alt="The interactive page: a 37 times larger key-exchange public key, a 52 times larger signature, 2.5 times faster key exchange, and 22.3 KB more per TLS handshake" width="100%"></a>

<sub>The charts below are static snapshots. The [interactive page](https://tonieeie.github.io/pqc-benchmark/) adds hover
details, toggles between algorithms and parameter sets, and a TLS handshake calculator.</sub>

A large enough quantum computer running Shor's algorithm would break RSA and elliptic-curve cryptography.
NIST standardised replacements in August 2024: **ML-KEM** (FIPS 203) for key establishment and **ML-DSA**
(FIPS 204) for signatures, with **SLH-DSA** (FIPS 205) as a hash-based alternative. Australia's ASD guidance
is to stop using traditional asymmetric cryptography by the end of 2030. This repository answers a practical
question for that migration: *what does switching cost, in bytes and in time?*

## What I found

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/squares-dark.svg">
  <img src="docs/img/squares-light.svg" alt="Squares of 32 bytes: X25519 public key 1 square, ML-KEM-768 public key 37 squares; ECDSA P-256 signature 2 squares, ML-DSA-65 signature about 103 squares" width="100%">
</picture>

| | Classical | Post-quantum | Ratio |
|---|---|---|---|
| Key-exchange public key | X25519: 32 B | ML-KEM-768: 1,184 B | **37×** |
| Key-exchange ciphertext | X25519: 32 B | ML-KEM-768: 1,088 B | 34× |
| Signature | ECDSA P-256: 64 B | ML-DSA-65: 3,309 B | **52×** |
| Signing public key | ECDSA P-256: 65 B | ML-DSA-65: 1,952 B | 30× |
| Public-key bytes in a TLS 1.3 handshake¹ | X25519 + ECDSA: 514 B | X25519+ML-KEM-768 + ML-DSA-65: 22,785 B | 44× |
| Whole TLS 1.3 handshake, measured³ | X25519 + ECDSA: 2,003 B | X25519MLKEM768 + ML-DSA-65: 17,753 B | 8.9× |
| Handshake time with a 50 ms round trip³ | 51 ms (1 round trip) | 101 ms (2 round trips) | **+1 round trip** |
| Full key exchange (keygen + encaps + decaps)² | X25519: 150 µs | ML-KEM-768: 60 µs | **2.5× faster** |
| Sign / verify² | Ed25519: 36 / 115 µs | ML-DSA-65: 122 / 57 µs | 3.4× slower / 2× faster |

¹ Key shares, two certificates (2 public keys + 2 signatures), CertificateVerify and two Certificate Transparency
signatures. Other certificate fields not counted.
² Median on a GitHub Actions runner (AMD EPYC 7763, ubuntu-24.04), liboqs 0.16.0 with AVX2, OpenSSL via
`cryptography`, all called from Python. Times vary by machine, and the ratios
[also by library](#would-faster-classical-code-change-the-answer).
³ Real handshakes between OpenSSL 3.5 `s_server` and `s_client`, leaf + issuing CA chain, no Certificate
Transparency signatures, captured with tcpdump. See [Real handshakes](#real-handshakes-measured-on-the-wire).

- **Size, not speed, is the cost.** A full ML-KEM-768 exchange took 60 µs in liboqs, one with X25519 150 µs in OpenSSL,
  and generating an RSA-2048 key about 40 ms. [Other libraries](#would-faster-classical-code-change-the-answer) change
  the ratio, but not the scale. What grows is the number of bytes, which is what breaks packet limits, constrained
  devices and protocols with fixed-size fields.
- **For the curve that Australia's ISM prefers, P-384, the replacement is faster in every library tested**: an
  ML-KEM-1024 exchange took 4× to 8× less time.
- **Key exchange is the easy part.** Hybrid X25519 + ML-KEM-768 adds about 2.2 KB per handshake and is already
  on by default in major browsers.
- **Signatures are the hard part.** A certificate chain carries several keys and signatures, so ML-DSA pushes the
  server's handshake past TCP's typical 10-packet initial window, which costs an extra round trip. Measured: with
  ML-DSA-65 the server's first flight is 13 packets, and the handshake took 101 ms instead of 51 ms over a 50 ms
  round trip.
- Every measured size is checked against the parameter sets in FIPS 203 / 204 / 205; the run fails if any differ.

See the live page for every algorithm, the spread across runs, and the machine details.

### Size

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/sizes-dark.svg">
  <img src="docs/img/sizes-light.svg" alt="Bar chart of bytes sent: key exchange (public key plus ciphertext) and signatures (public key plus signature) for classical, hybrid and post-quantum algorithms" width="100%">
</picture>

### Speed

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/speed-dark.svg">
  <img src="docs/img/speed-light.svg" alt="Log-scale bar charts of median time for a full key exchange, signing and verifying, classical versus post-quantum" width="100%">
</picture>

### How much faster could it get?

The numbers above use liboqs.
[Note 000003](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000003-fast-mlkem-mldsa)
in Anthropic's crypto-notes describes fastpq, a library tuned for individual processors.
[`implementations/`](implementations/compare.c) runs the two side by side, called from C and given the same random
bytes. Before anything is timed, their keys, ciphertexts, shared secrets and signatures have to be identical, 1,000
times per parameter set. They were, on every machine.

| AMD EPYC 7763, median | liboqs 0.16.0 | fastpq | Faster by |
|---|---:|---:|---:|
| ML-KEM-768 exchange | 47 µs | 19 µs | 2.4× |
| ML-KEM-1024 exchange | 67 µs | 29 µs | 2.3× |
| ML-DSA-65 sign | 115 µs | 51 µs | 2.3× |
| ML-DSA-65 verify | 53 µs | 24 µs | 2.2× |
| ML-DSA-87 sign | 147 µs | 68 µs | 2.2× |
| ML-DSA-87 verify | 85 µs | 40 µs | 2.1× |

- **Faster code does not shrink the messages.** The standards fix every size, so the extra round trip stays.
- On 31 machines with six kinds of processor (AMD EPYC 7763, 9V45 and 9V74; Intel Xeon Platinum 8573C, 6973P-C
  and 6975P-C), fastpq was 1.4× to 3.2× as fast in these rows: least on the Xeon Platinum 8573C, most on the EPYC 9V45.
- The note's own timings held up. Its best times for a full ML-KEM-768 exchange are 6.9 µs on Zen 5, 9.4 µs on Granite
  Rapids, 11.1 µs on Zen 4 and 17.3 µs on Zen 3; the best runs here took 7.2, 9.3, 11.1 and 19.2 µs.
- The note is published as is, as working notes. fastpq is research code to learn from, not a library to deploy.

### Would faster classical code change the answer?

The chart sets ML-KEM in liboqs against elliptic curves in OpenSSL, so it compares two libraries as much as two kinds of
algorithm. [`implementations/pairs.c`](implementations/pairs.c) times each classical algorithm next to its replacement
inside one library, in OpenSSL and in [AWS-LC](https://github.com/aws/aws-lc), which ship both, and with the fastest code
found for each side. For P-384, the curve that the ISM prefers (ISM-1761, ISM-1763), that is the library of
[note 000002](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000002-fast-p521-p384).
Before anything is timed, the three have to finish each other's key exchanges and accept each other's signatures, 1,000
times per algorithm.

| AMD EPYC 7763, median, from C | OpenSSL 4.1.1 | AWS-LC 5.19.0 | Fastest code of each |
|---|---:|---:|---:|
| X25519 → ML-KEM-768, full exchange | 144 → 113 µs, 1.3× faster | 72 → 42 µs, 1.7× faster | 72 → 19 µs, 3.7× faster |
| P-384 → ML-KEM-1024, full exchange | 1,259 → 161 µs, 7.8× faster | 434 → 58 µs, 7.5× faster | 196 → 29 µs, 6.8× faster |
| ECDSA P-384 → ML-DSA-87, sign | 246 → 322 µs, 1.3× slower | 95 → 139 µs, 1.5× slower | 18 → 68 µs, 3.7× slower |
| ECDSA P-384 → ML-DSA-87, verify | 570 → 154 µs, 3.7× faster | 221 → 70 µs, 3.1× faster | 64 → 40 µs, 1.6× faster |

- **For the ISM's curve the answer holds.** On 15 machines with five kinds of processor, ML-KEM-1024 was 4.1× to 7.8×
  faster than P-384, inside either library and with the fastest code.
- **Between X25519 and ML-KEM-768 the code decides.** ML-KEM came out anywhere from 1.5× slower (OpenSSL on an EPYC 9V45)
  to 5.8× faster (AWS-LC's X25519 against fastpq on the same processor).
- **Signatures split.** ML-DSA-87 verified 1.2× to 7.1× faster than ECDSA with P-384. It signed 1.1× faster at best and 5.5×
  slower at worst.
- Fastest of each means AWS-LC for X25519, note 000002 for P-384, and fastpq for ML-KEM and ML-DSA. fastpq draws its random
  bytes from a small generator and the others from their own, which favours it slightly.
- OpenSSL is built with the options of the copy inside the Python package. On x86-64 it has assembly for X25519, but its
  P-384 and its ML-KEM arithmetic are C.

### Where the bytes come from

ML-KEM and ML-DSA are built from polynomials with 256 coefficients each, and a public key or signature has to send
all of them. Working the sizes out from the FIPS parameter sets reproduces the measured numbers exactly:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/anatomy-dark.svg">
  <img src="docs/img/anatomy-light.svg" alt="Segmented bars breaking down the ML-KEM-768 public key and ciphertext and the ML-DSA-65 public key and signature into their components" width="100%">
</picture>

## Real handshakes, measured on the wire

The size benchmark only adds up keys and signatures. As a second step I ran real TLS 1.3 handshakes with
OpenSSL 3.5, which supports ML-KEM, ML-DSA and the hybrid `X25519MLKEM768` group natively: `s_server` with a
root → issuing CA → leaf chain, `s_client` verifying it, on a Linux machine in GitHub Actions, every byte
captured with tcpdump and the encrypted messages read through `s_client -msg`. The code, every step and the
pitfalls are in [`tls-demo/`](tls-demo/README.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/handshake-dark.svg">
  <img src="docs/img/handshake-light.svg" alt="Stacked bars of measured TLS 1.3 handshake bytes for eight configurations, split into key shares, certificate keys and signatures, other certificate fields, and TLS framing; ML-DSA-65 and ML-DSA-87 need an extra round trip" width="100%">
</picture>

| Key exchange + certificates | Whole handshake | Calculator estimate | Server's first flight | 50 ms RTT |
|---|---:|---:|---:|---:|
| X25519 + ECDSA P-256 | 2,003 B | 386 B (19%) | 2 packets | 51 ms |
| X25519 + RSA-2048 | 2,978 B | 1,372 B (46%) | 2 packets | 52 ms |
| X25519MLKEM768 + ECDSA P-256 | 4,266 B | 2,658 B (62%) | 2 packets | 52 ms |
| X25519MLKEM768 + ML-DSA-44 | 13,805 B | 12,220 B (89%) | 9 packets | 52 ms |
| X25519MLKEM768 + ML-DSA-65 | 17,753 B | 16,167 B (91%) | 13 packets | 101 ms |
| X25519MLKEM768 + ML-DSA-87 | 22,987 B | 21,401 B (93%) | 17 packets | 103 ms |
| ML-KEM-1024 + ML-DSA-87 | 23,787 B | 22,201 B (93%) | 18 packets | 102 ms |

- **The calculator is exact for what it counts**, and everything it leaves out (names, validity, extensions,
  algorithm identifiers and DER encoding in two certificates, plus TLS's own messages and framing) is about
  **1.6 KB, whatever the algorithm**. So the cryptography is a fifth of a classical handshake and 90% of a
  post-quantum one.
- **Hybrid key exchange is cheap**: +2.3 KB, and still one round trip. Offering X25519MLKEM768 alone, OpenSSL's
  ClientHello is 1,417 bytes and fits in one packet; OpenSSL 3.5's default adds an X25519 share as a fallback and
  needs two (1,475 bytes).
- **ML-DSA certificates cost a round trip.** ML-DSA-44 just fits in the server's 10-packet initial window; ML-DSA-65
  and -87 overflow it, the server waits for an acknowledgement, and the handshake takes two round trips. Real
  certificates also carry Certificate Transparency signatures; if those were ML-DSA too, ML-DSA-44 would overflow
  as well.
- **ASD's 2030 target, ML-KEM-1024 with ML-DSA-87, is 23,787 B**, about 12 times a classical handshake. That is only
  800 bytes more than the hybrid with ML-DSA-87 and the same two round trips, but the ClientHello grows to 1,769 bytes
  and no longer fits in one packet.
- CPU time is not the problem: over loopback a full ML-DSA-65 handshake took 2.0 ms against 1.0 ms for
  X25519 + ECDSA.

## Who is using it in Australia

Few Australian organisations have announced an ML-KEM deployment by name, so this project measures instead. On
2026-12-23 it tested 60 well-known Australian websites (government, the big four banks and their login pages, telcos,
universities, retail, media, health, energy) with one TLS 1.3 handshake each that offers **only** `X25519MLKEM768`, the
hybrid group Chrome, Edge and Firefox send by default, and another that offers only ML-KEM-1024, alone or paired with
P-384. An ordinary connection followed redirects and read headers and DNS records to identify the hosting provider. Script: [`scan/scan_au.mjs`](scan/scan_au.mjs) (Node.js 24 ships
OpenSSL 3.5); raw data: [`results/au-scan.json`](results/au-scan.json).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/australia-dark.svg">
  <img src="docs/img/australia-light.svg" alt="Bar charts: 54 of 60 Australian websites negotiate hybrid ML-KEM; by sector and by hosting provider, where CDN-hosted sites almost all do and one of three self-hosted ones does; none accepts ML-KEM-1024" width="100%">
</picture>

- **54 of 60 sites already negotiate hybrid ML-KEM**, including all twelve banking hosts tested and 11 of 12
  government sites. On 6 December it was 53.
- **None accepts ML-KEM-1024**, the size that the ISM asks new products to support by 2030. The same test succeeds
  against Open Quantum Safe's public test server, and the scan does not start until it has.
- **It follows the hosting provider, not the organisation.** 53 of the 54 sit behind a CDN (Cloudflare 15/15, Amazon
  CloudFront 13/13, Imperva 5/5, Akamai 18/20, Fastly 2/3). Of three sites on their own servers one supports it, the
  University of Queensland, which has switched it on since 6 December. Five sites are still on TLS 1.2, which cannot
  carry the hybrid key share at all.
- **What it does not show:** only the front door (browser to edge server) is visible. Certificates are still RSA or
  ECDSA everywhere, and the systems behind the CDN, which ASD's 2030 deadline is really about, cannot be seen from
  outside.

### In the news

Each item checked against its source; reports that could not be traced to one were left out.

- **Dec 2026, UNSW Sydney** launched the Australian PQC Observatory, scanning 250,000+ Australian domains every month
  until 2030. Its study found about 57% of sampled government domains (UK: 47%) and 53% of national domains negotiating
  hybrid post-quantum key exchange by March 2026, driven by hosting infrastructure.
  [UNSW Newsroom](https://www.unsw.edu.au/newsroom/news/2026/12/australia-has-a-plan-for-quantum-safe-security-but-how-do-we-know-if-its-working) ·
  [paper](https://arxiv.org/abs/2607.29005)
- **Dec 2026, Senetas** (ASX-listed encryption maker) said its network encryptors support the 2024 US post-quantum
  standards and can be updated in the field by software.
  [SecurityBrief Australia](https://securitybrief.com.au/story/senetas-says-encryptors-ready-for-post-quantum-standards)
- **Dec 2026, ASD** asked vendors for crypto-agile products supporting ASD-approved algorithms including ML-KEM-1024
  and ML-DSA-87; milestones are a refined plan by end 2026, critical systems migrating by end 2028 and no traditional
  public-key cryptography after 2030.
  [ASD blog](https://www.cyber.gov.au/blog/acting-now-on-post-quantum-cryptography) ·
  [planning guidance](https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography)
- **To 2030/31, AusPayNet** is moving card payments (1,073,000 terminals, 21,100 ATMs) from Triple DES to AES, the
  symmetric half of being quantum-ready; the public-key side is a separate step.
  [AusPayNet AES Migration](https://auspaynet.com.au/insights/AES_Migration)

## Readiness report

**https://tonieeie.github.io/pqc-benchmark/readiness/** reads a cryptographic bill of materials (CBOM, CycloneDX JSON)
and compares every algorithm in it with the cryptography section of the Australian
[Information security manual](https://www.cyber.gov.au/ism) (ISM), release 2026.12.18. Files are read in the browser and
never uploaded.

- **The 2030 line is stricter than "use post-quantum".** The ISM stops approving RSA, DH, ECDH and ECDSA after 2030, and
  also ML-KEM-768, ML-DSA-65, SHA-256 and AES-128. ML-KEM-512, ML-DSA-44 and SLH-DSA are not approved at all.
- **Which system first?** A scan cannot know what matters, so the page asks three questions per system: is it critical,
  must its data stay secret beyond 2030, is it slow to update.
- **What it costs.** Bytes for each replacement come from the measurements in this repository.
- **It says when the scanner is guessing.** In a real [CBOMkit](https://github.com/cbomkit/cbomkit) scan of
  [paramiko 5.1.0](https://tonieeie.github.io/pqc-benchmark/readiness/?sample=paramiko), the line that calls
  `MLKEM768PrivateKey.generate()` is reported as X25519, X448, Ed25519 and Ed448, and ML-KEM is missing. Lines like that
  are listed for checking by hand instead of being counted.
- **It leaves out what is not yours to replace.** An `nginx:alpine` image carries 118 public root certificates. They are
  counted and skipped, while a private CA in the same bundle stays in the report. Test files are skipped too, unless you
  ask for them.

It is a reading aid, not a compliance assessment. The rules are in [`docs/readiness/rules.js`](docs/readiness/rules.js);
`node --test "tests/*.test.mjs"` tests them, and `node scripts/check_ism.mjs --latest` reports which cited controls
changed in ASD's newest ISM release.

## When to migrate, and what it costs

Nobody knows when a quantum computer able to break RSA or elliptic curves will exist, but the best known attacks keep
getting cheaper on paper, faster than the hardware is improving.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/threat-dark.svg">
  <img src="docs/img/threat-light.svg" alt="Log-scale chart: estimated physical qubits to break RSA-2048 fell from about 20 million (2019) to under 1 million (2025) and under 100,000 (2026); 256-bit elliptic curves under 500,000 (2026); today's error-correction experiments use 98 to 448 qubits" width="100%">
</picture>

- **Algorithms move the date, not just hardware.** Breaking RSA-2048 went from about 20 million physical qubits
  ([Gidney & Ekerå 2019](https://arxiv.org/abs/1905.09749)) to under a million ([Gidney 2025](https://arxiv.org/abs/2505.15917))
  to under 100,000 ([Iceberg Quantum, Pinnacle, 2026](https://arxiv.org/abs/2602.11457)), all on paper.
- **Elliptic curves look easier than RSA.** [Google Quantum AI (2026)](https://arxiv.org/abs/2603.28846) estimates a
  256-bit curve, the family behind X25519 and ECDSA here, falls in minutes to under half a million qubits.
- **The gap is still large.** The leading error-correction experiments use 98 to 448 physical qubits
  ([Willow](https://blog.google/technology/research/google-willow-quantum-chip/),
  [Helios](https://www.quantinuum.com/press-releases/quantinuum-announces-commercial-launch-of-new-helios-quantum-computer-that-offers-unprecedented-accuracy-to-enable-generative-quantum-ai-genqai),
  [Harvard/MIT/QuEra](https://cua.mit.edu/publications/a-fault-tolerant-neutral-atom-architecture-for-universal-quantum-computation)).
  Raw qubit counts are only a rough guide; error rates, cycle speed and connectivity matter as much.
- **Experts' odds:** 28–49% within 10 years and 51–70% within 15
  ([Global Risk Institute, 2026](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/)).
- **Mosca's inequality:** if the years data must stay secret plus the years migration takes exceed the years until such
  a machine exists, data encrypted today is already at risk. The page has an interactive calculator.

| What migrating buys | What it costs |
|---|---|
| Protection for long-lived data against harvest-now-decrypt-later | Keys and signatures roughly 30–50 times larger: hard for smart cards, IoT and fixed-size protocol fields |
| Compliance with ASD's 2030 deadline and APRA's expectations | ML-DSA-65 certificates add 13.5 KB to a measured handshake and an extra round trip |
| Almost no CPU cost: a full ML-KEM-768 exchange takes well under a millisecond in every library tested | Larger ClientHellos have broken some servers and middleboxes |
| Hybrid key exchange is at least as strong as today's | HSMs, smart cards and embedded devices may need replacing; migration takes years |
| The cryptographic inventory makes the next algorithm change easier | Younger algorithms, and open questions: FN-DSA and HQC are not finished, and Chrome plans [a new kind of certificate](https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/) for the public web |

The estimates and their sources are in [`docs/data/threat.json`](docs/data/threat.json).

## What the page shows

1. **Sizes** of public keys, ciphertexts, signatures and secret keys, linear or log scale.
2. **Squares**: each square is 32 bytes, so a 37× difference is something you can see.
3. **Anatomy**: where ML-KEM's and ML-DSA's bytes come from, derived from the FIPS parameter sets and checked
   against the measured sizes (e.g. 1,184 = 3 × 256 × 12 / 8 + 32).
4. **Speed**: median time for key generation, encapsulation/signing and decapsulation/verification, the same
   operations in a faster library, and each classical algorithm next to its replacement inside one library and with the
   fastest code of each.
5. **TLS calculator**: pick a key exchange and a signature scheme and see the handshake size against packet and
   congestion-window limits.
6. **A real handshake**: measured bytes against the calculator's estimate, what the estimate leaves out, and
   handshake times with and without a 50 ms round trip.
7. **Australia**: which well-known Australian websites already negotiate hybrid ML-KEM, by sector and hosting
   provider, whether any accepts ML-KEM-1024, every site listed, and verified news items.
8. **When to migrate**: falling resource estimates against today's hardware, an interactive Mosca's-inequality
   calculator, and what migrating buys and costs.
9. **Method and full data tables.**

## Algorithms

| Key establishment | Signatures |
|---|---|
| RSA-2048, RSA-3072 (RSA-OAEP) | RSA-2048, RSA-3072 (RSA-PSS) |
| ECDH P-256 and P-384, X25519 | ECDSA P-256 and P-384, Ed25519 |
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

To repeat the Australian website scan: `node scan/scan_au.mjs` (needs Node.js built with OpenSSL 3.5 or later,
such as Node 24), then `python scripts/readme_charts.py` to redraw the charts.

The README charts are drawn from the same JSON by `python scripts/readme_charts.py` (standard library only); both
workflows rerun it after each benchmark, so the images stay in step with the data.

To repeat the comparisons with other libraries on Linux, with liboqs installed as above:
`bash implementations/compare.sh <liboqs install dir>`. It fetches and builds the others, which takes a few minutes the
first time.

The real-handshake demo needs Linux, OpenSSL 3.5 or later and tcpdump; the easiest way is the "TLS handshake demo"
workflow in the Actions tab. To run it by hand, see [`tls-demo/README.md`](tls-demo/README.md#run-it-yourself).

## Method and caveats

- Post-quantum algorithms: liboqs 0.16.0 via `liboqs-python`. Classical algorithms: OpenSSL via `cryptography`.
- Each operation runs for at least one second and at least 15 times; the page reports the median and the
  interquartile range.
- The main benchmark's timings pass through Python. For liboqs, Python, the wrapper and the system's random generator
  add 3 to 6 µs per call, measured by making the same calls from C (AMD EPYC 7763; without signing, whose work varies
  from call to call).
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
implementations/          other libraries, called from C: check that they agree, then time them (compare.c, pairs.c)
tls-demo/handshake.py     real TLS 1.3 handshakes with OpenSSL 3.5: capture, parse, check, write JSON
tls-demo/make-certs.sh    root -> issuing CA -> leaf chains (ECDSA, RSA, ML-DSA)
scan/scan_au.mjs          tests Australian websites for hybrid ML-KEM and ML-KEM-1024 (sites in scan/sites.json)
.github/workflows/        the benchmarks, the handshake demo and the rule tests, run on GitHub Actions
NOTES.zh-CN.md            study notes in Chinese: why every number looks the way it does
results/                  raw JSON output of each run
docs/                     the interactive page (plain HTML, CSS and JavaScript, no dependencies)
docs/readiness/           the readiness report: rules.js (what the ISM says), page and sample CBOMs
docs/data/results.json    the run the page shows
docs/data/tls.json        the handshake measurements the page shows
docs/data/implementations.json  the comparisons with other libraries, one entry per machine
docs/img/                 static charts for this README (light and dark), plus a screenshot of the page
scripts/readme_charts.py  draws those charts from docs/data/*.json
scripts/check_ism.mjs     compares the controls the rules cite with ASD's machine-readable ISM
tests/                    tests for the readiness rules
```

## References

- NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA)
- Australian Signals Directorate, [Planning for post-quantum cryptography](https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography)
- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024), hybrid key agreement for TLS 1.3 (`X25519MLKEM768`, `SecP384r1MLKEM1024`); [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881), ML-DSA in X.509 certificates
- IETF draft, [Use of ML-DSA in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) (approved, in the RFC Editor's queue in December 2026); RFC 6928, [Increasing TCP's Initial Window](https://www.rfc-editor.org/rfc/rfc6928)
- [OpenSSL 3.5](https://www.openssl.org/) (`s_server`, `s_client`), [tcpdump](https://www.tcpdump.org/)
- [AWS-LC](https://github.com/aws/aws-lc), Amazon's cryptographic library
- Claude (Anthropic), crypto-notes: [000002, Fast P-384 and P-521](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000002-fast-p521-p384); [000003, Fast ML-KEM, ML-DSA and SHA-3](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000003-fast-mlkem-mldsa); [000007, ML-DSA with a security proof on the machine code](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000007-verified-ml-dsa). Working notes, published as is.
- Open Quantum Safe: [liboqs](https://github.com/open-quantum-safe/liboqs), [liboqs-python](https://github.com/open-quantum-safe/liboqs-python)

## License

MIT
