# Real TLS 1.3 handshakes, measured

The main benchmark counts key and signature sizes, and the page's TLS calculator adds them up into an estimate.
This folder runs **real TLS 1.3 handshakes** instead: OpenSSL 3.5's `s_server` and `s_client` on one Linux
machine, captured with `tcpdump`, for classical, hybrid and fully post-quantum combinations. It answers what the
estimate leaves out, and whether the extra bytes cost a network round trip.

Results are on the page, section 6: https://tonieeie.github.io/pqc-benchmark/#handshake. Raw data:
[`docs/data/tls.json`](../docs/data/tls.json).

## Results

GitHub Actions `ubuntu-24.04` runner, OpenSSL 3.5.10, loopback with a 1,500-byte MTU. Bytes are TLS record bytes
from the ClientHello to the client's Finished, both directions. The estimate is the page's calculator for the same
algorithms, without Certificate Transparency signatures (the demo certificates have none).

| Key exchange + certificates | ClientHello | Server's first flight | Packets | Whole handshake | Estimate | 50 ms RTT |
|---|---:|---:|---:|---:|---:|---:|
| X25519 + ECDSA P-256 | 241 B | 1,682 B | 2 | 2,003 B | 386 B (19%) | 51.5 ms |
| X25519 + RSA-2048 | 241 B | 2,657 B | 2 | 2,978 B | 1,372 B (46%) | 52.0 ms |
| X25519MLKEM768 + ECDSA P-256 | 1,417 B | 2,769 B | 2 | 4,266 B | 2,658 B (62%) | 51.7 ms |
| ML-KEM-768 + ECDSA P-256 | 1,385 B | 2,737 B | 2 | 4,202 B | 2,594 B (62%) | 51.5 ms |
| X25519MLKEM768 + ML-DSA-44 | 1,417 B | 12,308 B | 9 | 13,805 B | 12,220 B (89%) | 51.9 ms |
| X25519MLKEM768 + ML-DSA-65 | 1,417 B | 16,256 B | **13** | 17,753 B | 16,167 B (91%) | **101.4 ms** |
| X25519MLKEM768 + ML-DSA-87 | 1,417 B | 21,490 B | **17** | 22,987 B | 21,401 B (93%) | **102.5 ms** |
| ML-KEM-1024 + ML-DSA-87 | 1,769 B | 21,938 B | **18** | 23,787 B | 22,201 B (93%) | **102.4 ms** |

- **The estimate is exact for what it counts.** Key shares, public keys and signatures on the wire match the
  calculator to the byte. Everything else (names, validity, extensions, algorithm identifiers and ASN.1 encoding in
  the two certificates, plus the rest of the TLS messages and record framing) adds **1.6 KB to every combination**,
  whatever the algorithm.
- So with classical algorithms the cryptography is only a fifth of the handshake; with ML-DSA it is about 90%.
- **The extra round trip is real.** Linux lets a server send 10 packets before it must wait for an
  acknowledgement. ML-DSA-44's chain fits in 9 packets and the handshake takes one round trip; ML-DSA-65 needs 13
  and ML-DSA-87 17, so the server stops after 10, waits, and the handshake takes two round trips: 101 ms instead
  of 51 ms with a 50 ms round trip.
- **The ClientHello.** With X25519MLKEM768 alone, OpenSSL's ClientHello is 1,417 bytes and still fits in one
  packet. OpenSSL 3.5's default also sends an X25519 key share as a fallback, which makes it 1,475 bytes and two
  packets. Browsers send more extensions, so theirs no longer fit in one packet either.
- **ASD's 2030 target.** ML-KEM-1024 with ML-DSA-87 adds 800 bytes to X25519MLKEM768 with ML-DSA-87 and takes the same
  two round trips. Its ClientHello is 1,769 bytes, so it needs two packets even with a single key share.
- On loopback, with no network delay, a whole handshake takes 1.0 ms with X25519 + ECDSA and 2.0 ms with
  X25519MLKEM768 + ML-DSA-65. The cost of post-quantum TLS is round trips, not CPU time.

## What the script does, step by step

[`handshake.py`](handshake.py) (Python standard library only) drives everything; the workflow
[`.github/workflows/tls-demo.yml`](../.github/workflows/tls-demo.yml) prepares the machine.

1. **Build OpenSSL 3.5.** It is the first release with ML-KEM, ML-DSA and the `X25519MLKEM768` hybrid group in
   the default provider, so no `oqs-provider` is needed. Ubuntu 24.04 ships OpenSSL 3.0, so the workflow builds
   3.5.10 from source, statically (`no-shared`), and caches it.
2. **Issue certificate chains.** [`make-certs.sh`](make-certs.sh) creates root CA → issuing CA → leaf for
   `www.example.com`, with one algorithm throughout: ECDSA P-256, RSA-2048, ML-DSA-44, ML-DSA-65 or ML-DSA-87.
   The extensions in [`certs.cnf`](certs.cnf) follow a public web certificate: subject alternative names, key usage,
   extended key usage, key identifiers, the issuer's URL, a CRL URL and the domain-validated policy. For ML-DSA
   it is just `openssl genpkey -algorithm ML-DSA-65`, then the usual `req` and `x509 -req`.
3. **Make loopback look like Ethernet.** `ip link set dev lo mtu 1500` and
   `ethtool -K lo tso off gso off gro off`, so TCP sends 1,448-byte segments (1,460 minus TCP timestamps) and the
   capture shows them one by one.
4. **Run the handshakes.** For each combination:
   `openssl s_server -tls1_3 -groups <group> -cert leaf.crt -key leaf.key -cert_chain issuing.crt -num_tickets 0`
   and, per handshake,
   `openssl s_client -tls1_3 -groups <group> -servername www.example.com -verify_hostname www.example.com -CAfile root.crt -verify_return_error -brief`.
   The first handshake also runs with `-msg`; then 200 more are timed. `tcpdump --immediate-mode` captures all of
   them.
5. **Read the bytes.** The script parses the pcap itself: Ethernet → IPv4 → TCP, reassembles each direction of
   each connection, and splits it into TLS records. Everything after the ServerHello is encrypted, so for the
   certificates it reads the decrypted handshake messages from `s_client -msg`, parses the Certificate message,
   and walks each certificate's DER to sort its bytes into key, signature, names, validity, extensions, algorithm
   identifiers and encoding.
6. **Check everything.** The run fails unless: the ClientHello and ServerHello in the capture equal the `-msg`
   dump byte for byte; the encrypted records add up to the decrypted messages plus 17 bytes each (content type and
   AEAD tag); key shares, public keys and signatures have their FIPS 203 / 204 sizes; the parts add up exactly to
   the total; the negotiated group and signature scheme are the ones asked for; and no TCP segment is larger than
   the MSS.
7. **Add a round trip.** `tc qdisc add dev lo root netem delay 25ms` delays every packet by 25 ms each way, and 20
   handshakes per combination are repeated. A gap of more than half a round trip inside the server's first flight
   means the server stopped and waited for an acknowledgement.

## Run it yourself

On Linux with OpenSSL 3.5 or later, `tcpdump`, and `sudo` for the network settings (as in the workflow):

```bash
sudo ip link set dev lo mtu 1500
sudo ethtool -K lo tso off gso off gro off
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)"
python3 tls-demo/handshake.py --openssl /path/to/openssl --out results/tls.json --rtt-ms 50
```

Restore loopback afterwards with `sudo ip link set dev lo mtu 65536`. Or run the "TLS handshake demo" workflow
from the Actions tab: with "commit" ticked it updates `docs/data/tls.json` and the page.

## Pitfalls I hit

1. **No post-quantum TLS in the system OpenSSL.** Ubuntu 24.04 has OpenSSL 3.0, which knows neither ML-KEM nor
   ML-DSA, and my Windows machine has 1.1.1 (and Docker Desktop does not start there), so everything runs in CI on
   a self-built 3.5. It is built statically: the system's `libssl.so.3` has the same file name, and a dynamically
   linked binary can quietly load the wrong library.
2. **The certificates are encrypted.** In TLS 1.3 everything after the ServerHello is encrypted, so the capture
   shows an 11,600-byte "application data" record for the ML-DSA-65 chain, not two certificates. `s_client -msg` prints every handshake
   message after decryption; the script parses those and cross-checks them against the capture.
3. **The default ClientHello sends two key shares.** Without `-groups`, OpenSSL 3.5's client offers
   X25519MLKEM768 *and* X25519 key shares, which would count the X25519 share twice. Every measured run pins one
   group; the default is measured separately (1,475 bytes, two packets).
4. **Session tickets.** By default `s_server` sends two NewSessionTicket messages right after the handshake. They
   are not part of the handshake, so they are turned off with `-num_tickets 0`.
5. **One giant "packet".** Loopback has a 65,536-byte MTU and segmentation offload, so a whole 16 KB server flight
   shows up as a single packet. Hence the MTU and `ethtool` settings above; the script refuses to run if it sees a
   segment larger than the MSS.
6. **tcpdump lost the last connections.** The first CI run found 182 connections where 201 were made. Without
   `--immediate-mode`, libpcap hands packets over in blocks about once a second, and the block still in the kernel
   when tcpdump is stopped is thrown away. Immediate mode and a one-second pause before stopping fixed it.
7. **Ports are reused.** On loopback Linux may reuse a client port still in TIME_WAIT
   (`net.ipv4.tcp_tw_reuse = 2`), so connections are split at every new SYN, not just by port.
8. **"Address already in use", once in four runs.** The servers first listened on ports 44330 and up, inside
   Linux's ephemeral range (32768–60999) from which clients take their ports. After 1,400 handshakes one of those
   ports was still held by a client connection in TIME_WAIT, and `s_server` could not bind it. The servers now use
   ports from 4430, outside that range.
9. **`s_server` stops when its input ends.** It treats end-of-file on stdin as "quit" (`apps/s_server.c`), so
   with stdin from `/dev/null` it would quit during the first connection. The script keeps its stdin an open pipe that is never
   written to. (On Windows, `s_server` polls stdin instead and took the pipe as finished straight away, so a quick
   local test there failed.)
10. **Is Nagle's algorithm distorting the timings?** `s_client` turns it off, `s_server` does not
   (`apps/lib/s_socket.c`), and the server writes a large flight in 4 KB pieces, so a partial last packet could in
   theory wait for an acknowledgement. To check, I built a second `s_server` with `TCP_NODELAY` and repeated the
   50 ms runs: all seven medians agreed within 0.1 ms, and ML-DSA-44's 9 packets left in one burst either way. The
   stock build is used.

## Good to know

- **No digest option for ML-DSA.** ML-DSA signs the message itself ("pure" mode), so `openssl x509 -req` gets no
  `-sha256`; ECDSA and RSA default to SHA-256 anyway.
- **PEM is not what is sent.** Certificate files are base64 PEM, a third larger than the DER bytes on the wire.
  `make-certs.sh` prints the DER sizes.
- **Not on the wire:** the root certificate (the client already trusts it), TCP's own handshake (one more round
  trip before the ClientHello), and anything after the client's Finished.
- **Certificate compression** (RFC 8879) is off here, since OpenSSL was built without zlib, Brotli or zstd. It
  would shrink names and extensions, but ML-DSA keys and signatures look random and barely compress.

## Limits

- Loopback with an emulated delay is a clean network: no loss, no jitter, Linux's default initial window of 10
  packets. Real paths differ, but the 10-packet window is common (RFC 6928) and the overflow is a property of the
  byte counts, not of the test.
- The demo certificates have no Certificate Transparency signatures. Public certificates embed two or three; with
  ECDSA logs that is about 250 more bytes, and if CT logs ever sign with ML-DSA, several kilobytes more.
- OpenSSL's ClientHello is lean. Browsers add GREASE values, ALPN, encrypted ClientHello and more.
- Timings come from one CI machine per run, and the CPU differs between runs. Byte counts do not change.
