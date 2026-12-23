#!/usr/bin/env python3
"""
Classical vs post-quantum public-key cryptography: sizes and speed.

Measures, on the machine it runs on:
  * key-establishment schemes (RSA-OAEP, ECDH P-256 and P-384, X25519, ML-KEM, hybrid
    X25519+ML-KEM-768, and optionally HQC / Classic McEliece)
  * signature schemes (RSA-PSS, ECDSA P-256 and P-384, Ed25519, ML-DSA, and optionally
    Falcon / SLH-DSA)

For every algorithm it records the size of the public key, secret key and
ciphertext / signature in bytes, and the median time of key generation,
encapsulation / signing and decapsulation / verification.

Classical algorithms run on OpenSSL through the `cryptography` package.
Post-quantum algorithms run on liboqs through `liboqs-python`
(Open Quantum Safe). Both are called from Python, so every timing carries a
small per-call overhead: a few microseconds for liboqs, measured by
implementations/compare.py.

Usage:
    python benchmark/bench.py --out results/results.json
    python benchmark/bench.py --quick           # fewer iterations, for a smoke test
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path
from typing import Callable

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import oqs

MESSAGE = os.urandom(256)  # what every signature scheme signs (about a TLS CertificateVerify)

# ---------------------------------------------------------------------------
# Timing
# ---------------------------------------------------------------------------

SETTINGS = {"min_time_s": 1.0, "min_iters": 15, "max_iters": 20000, "warmup": 3}


def bench(fn: Callable[[], object]) -> dict:
    """Run fn repeatedly; return median and interquartile range in microseconds."""
    for _ in range(SETTINGS["warmup"]):
        fn()
    samples: list[int] = []
    clock = time.perf_counter_ns
    deadline = time.perf_counter() + SETTINGS["min_time_s"]
    while len(samples) < SETTINGS["max_iters"] and (
        len(samples) < SETTINGS["min_iters"] or time.perf_counter() < deadline
    ):
        t0 = clock()
        fn()
        samples.append(clock() - t0)
    q = statistics.quantiles(samples, n=4)
    return {
        "median_us": round(statistics.median(samples) / 1000, 3),
        "p25_us": round(q[0] / 1000, 3),
        "p75_us": round(q[2] / 1000, 3),
        "iterations": len(samples),
    }


# ---------------------------------------------------------------------------
# Algorithm metadata (what the site shows next to the numbers)
# ---------------------------------------------------------------------------
# group: "classical" (broken by Shor's algorithm), "pq" (post-quantum),
#        "hybrid" (classical + post-quantum together)
# nist_level: NIST post-quantum security category (1 ~ AES-128, 3 ~ AES-192,
#        5 ~ AES-256); None for classical schemes, which have no quantum security.
# classical_bits: approximate security against classical computers.

KEM_META = {
    "RSA-2048": dict(group="classical", family="Integer factoring", standard="PKCS #1 v2.2 (RSA-OAEP)", classical_bits=112, nist_level=None),
    "RSA-3072": dict(group="classical", family="Integer factoring", standard="PKCS #1 v2.2 (RSA-OAEP)", classical_bits=128, nist_level=None),
    "ECDH P-256": dict(group="classical", family="Elliptic curve", standard="NIST SP 800-56A", classical_bits=128, nist_level=None),
    # The curve that the Australian Information security manual prefers (ISM-1761, ISM-1763)
    "ECDH P-384": dict(group="classical", family="Elliptic curve", standard="NIST SP 800-56A", classical_bits=192, nist_level=None),
    "X25519": dict(group="classical", family="Elliptic curve", standard="RFC 7748", classical_bits=128, nist_level=None),
    "ML-KEM-512": dict(group="pq", family="Lattice (Module-LWE)", standard="NIST FIPS 203", classical_bits=128, nist_level=1),
    "ML-KEM-768": dict(group="pq", family="Lattice (Module-LWE)", standard="NIST FIPS 203", classical_bits=192, nist_level=3),
    "ML-KEM-1024": dict(group="pq", family="Lattice (Module-LWE)", standard="NIST FIPS 203", classical_bits=256, nist_level=5),
    "X25519 + ML-KEM-768": dict(group="hybrid", family="Hybrid (EC + lattice)", standard="X25519MLKEM768 (TLS 1.3)", classical_bits=128, nist_level=3),
    "HQC-128": dict(group="pq", family="Code-based", standard="Selected by NIST in 2025 (standard in progress)", classical_bits=128, nist_level=1, extra=True),
    "Classic-McEliece-348864": dict(group="pq", family="Code-based", standard="ISO standardisation candidate", classical_bits=128, nist_level=1, extra=True),
}

SIG_META = {
    "RSA-2048": dict(group="classical", family="Integer factoring", standard="PKCS #1 v2.2 (RSA-PSS)", classical_bits=112, nist_level=None),
    "RSA-3072": dict(group="classical", family="Integer factoring", standard="PKCS #1 v2.2 (RSA-PSS)", classical_bits=128, nist_level=None),
    "ECDSA P-256": dict(group="classical", family="Elliptic curve", standard="FIPS 186-5", classical_bits=128, nist_level=None),
    "ECDSA P-384": dict(group="classical", family="Elliptic curve", standard="FIPS 186-5", classical_bits=192, nist_level=None),
    "Ed25519": dict(group="classical", family="Elliptic curve", standard="RFC 8032 / FIPS 186-5", classical_bits=128, nist_level=None),
    "ML-DSA-44": dict(group="pq", family="Lattice (Module-LWE/SIS)", standard="NIST FIPS 204", classical_bits=128, nist_level=2),
    "ML-DSA-65": dict(group="pq", family="Lattice (Module-LWE/SIS)", standard="NIST FIPS 204", classical_bits=192, nist_level=3),
    "ML-DSA-87": dict(group="pq", family="Lattice (Module-LWE/SIS)", standard="NIST FIPS 204", classical_bits=256, nist_level=5),
    "Falcon-512": dict(group="pq", family="Lattice (NTRU)", standard="FN-DSA (NIST FIPS 206, in progress)", classical_bits=128, nist_level=1, extra=True),
    "SLH-DSA-SHA2-128s": dict(group="pq", family="Hash-based", standard="NIST FIPS 205", classical_bits=128, nist_level=1, extra=True),
    "SLH-DSA-SHA2-128f": dict(group="pq", family="Hash-based", standard="NIST FIPS 205", classical_bits=128, nist_level=1, extra=True),
}

# Sizes fixed by the standards, used to check that what we measured is right.
EXPECTED = {
    "ML-KEM-512": dict(public_key=800, secret_key=1632, ciphertext=768, shared_secret=32),
    "ML-KEM-768": dict(public_key=1184, secret_key=2400, ciphertext=1088, shared_secret=32),
    "ML-KEM-1024": dict(public_key=1568, secret_key=3168, ciphertext=1568, shared_secret=32),
    "ML-DSA-44": dict(public_key=1312, secret_key=2560, signature=2420),
    "ML-DSA-65": dict(public_key=1952, secret_key=4032, signature=3309),
    "ML-DSA-87": dict(public_key=2592, secret_key=4896, signature=4627),
    "SLH-DSA-SHA2-128s": dict(public_key=32, secret_key=64, signature=7856),
    "SLH-DSA-SHA2-128f": dict(public_key=32, secret_key=64, signature=17088),
}

# liboqs has renamed some mechanisms between releases; try each spelling.
OQS_NAMES = {
    "ML-KEM-512": ["ML-KEM-512"],
    "ML-KEM-768": ["ML-KEM-768"],
    "ML-KEM-1024": ["ML-KEM-1024"],
    "HQC-128": ["HQC-128"],
    "Classic-McEliece-348864": ["Classic-McEliece-348864"],
    "ML-DSA-44": ["ML-DSA-44"],
    "ML-DSA-65": ["ML-DSA-65"],
    "ML-DSA-87": ["ML-DSA-87"],
    "Falcon-512": ["Falcon-512"],
    "SLH-DSA-SHA2-128s": ["SLH_DSA_PURE_SHA2_128S", "SLH-DSA-SHA2-128s", "SPHINCS+-SHA2-128s-simple"],
    "SLH-DSA-SHA2-128f": ["SLH_DSA_PURE_SHA2_128F", "SLH-DSA-SHA2-128f", "SPHINCS+-SHA2-128f-simple"],
}


def oqs_name(label: str, enabled: list[str]) -> str | None:
    for candidate in OQS_NAMES[label]:
        if candidate in enabled:
            return candidate
    return None


def entry(label: str, meta: dict, sizes: dict, timings: dict, impl: str) -> dict:
    row = {"name": label, **{k: v for k, v in meta.items() if k != "extra"}}
    row["extra"] = bool(meta.get("extra", False))
    row["implementation"] = impl
    row["sizes"] = sizes
    row["timings"] = timings
    if label in EXPECTED:
        exp = EXPECTED[label]
        row["matches_standard"] = all(sizes.get(k) == v for k, v in exp.items())
    return row


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Key establishment
# ---------------------------------------------------------------------------
# Every scheme is measured through the same three-step KEM interface:
#   keygen  -> (public key, secret key)        done by the receiver
#   encaps  -> (ciphertext, shared secret)     done by the sender, using the public key
#   decaps  -> shared secret                   done by the receiver, using the ciphertext
# Diffie-Hellman maps onto it the way HPKE (RFC 9180) does: "encaps" makes a
# fresh ephemeral key pair and the "ciphertext" is the ephemeral public key.
# RSA maps onto it as RSA-OAEP encryption of a random 32-byte secret.


def kem_rsa(bits: int) -> dict:
    label = f"RSA-{bits}"
    sk = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pk = sk.public_key()
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    def encaps():
        secret = os.urandom(32)
        return pk.encrypt(secret, oaep), secret

    ct, ss = encaps()
    assert sk.decrypt(ct, oaep) == ss
    sizes = {
        "public_key": len(pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)),
        "secret_key": len(sk.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())),
        "ciphertext": len(ct),
        "shared_secret": len(ss),
    }
    timings = {
        "keygen": bench(lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits)),
        "encaps": bench(encaps),
        "decaps": bench(lambda: sk.decrypt(ct, oaep)),
    }
    return entry(label, KEM_META[label], sizes, timings, "OpenSSL via cryptography")


def kem_ecdh(label: str, curve: ec.EllipticCurve) -> dict:
    sk = ec.generate_private_key(curve)
    pk = sk.public_key()
    enc = serialization.Encoding.X962
    fmt = serialization.PublicFormat.UncompressedPoint

    def encaps():
        eph = ec.generate_private_key(curve)
        return eph.public_key().public_bytes(enc, fmt), eph.exchange(ec.ECDH(), pk)

    def decaps(ct: bytes):
        peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, ct)
        return sk.exchange(ec.ECDH(), peer)

    ct, ss = encaps()
    assert decaps(ct) == ss
    sizes = {
        "public_key": len(pk.public_bytes(enc, fmt)),
        "secret_key": curve.key_size // 8,  # the private scalar
        "ciphertext": len(ct),
        "shared_secret": len(ss),
    }
    timings = {
        "keygen": bench(lambda: ec.generate_private_key(curve)),
        "encaps": bench(encaps),
        "decaps": bench(lambda: decaps(ct)),
    }
    return entry(label, KEM_META[label], sizes, timings, "OpenSSL via cryptography")


def _x25519_parts():
    raw = serialization.Encoding.Raw
    sk = x25519.X25519PrivateKey.generate()
    pk_bytes = sk.public_key().public_bytes(raw, serialization.PublicFormat.Raw)

    def encaps(pk_b: bytes):
        eph = x25519.X25519PrivateKey.generate()
        peer = x25519.X25519PublicKey.from_public_bytes(pk_b)
        return eph.public_key().public_bytes(raw, serialization.PublicFormat.Raw), eph.exchange(peer)

    def decaps(ct: bytes):
        return sk.exchange(x25519.X25519PublicKey.from_public_bytes(ct))

    def keygen():
        k = x25519.X25519PrivateKey.generate()
        return k.public_key().public_bytes(raw, serialization.PublicFormat.Raw)

    return pk_bytes, keygen, encaps, decaps


def kem_x25519() -> dict:
    label = "X25519"
    pk_bytes, keygen, encaps, decaps = _x25519_parts()
    ct, ss = encaps(pk_bytes)
    assert decaps(ct) == ss
    sizes = {"public_key": len(pk_bytes), "secret_key": 32, "ciphertext": len(ct), "shared_secret": len(ss)}
    timings = {
        "keygen": bench(keygen),
        "encaps": bench(lambda: encaps(pk_bytes)),
        "decaps": bench(lambda: decaps(ct)),
    }
    return entry(label, KEM_META[label], sizes, timings, "OpenSSL via cryptography")


def kem_oqs(label: str, mech: str) -> dict:
    with oqs.KeyEncapsulation(mech) as receiver, oqs.KeyEncapsulation(mech) as sender, oqs.KeyEncapsulation(mech) as kg:
        pk = receiver.generate_keypair()
        sk = receiver.export_secret_key()
        ct, ss = sender.encap_secret(pk)
        assert receiver.decap_secret(ct) == ss
        sizes = {"public_key": len(pk), "secret_key": len(sk), "ciphertext": len(ct), "shared_secret": len(ss)}
        timings = {
            "keygen": bench(kg.generate_keypair),
            "encaps": bench(lambda: sender.encap_secret(pk)),
            "decaps": bench(lambda: receiver.decap_secret(ct)),
        }
    return entry(label, KEM_META[label], sizes, timings, f"liboqs ({mech})")


def kem_hybrid() -> dict:
    """X25519 + ML-KEM-768 run side by side, as in the TLS 1.3 X25519MLKEM768 group.

    The key share the client sends is the ML-KEM public key followed by the X25519
    public key; the server answers with the ML-KEM ciphertext and its X25519
    public key. The two 32-byte secrets are concatenated and fed to the TLS key
    schedule, so the session stays safe as long as either scheme is unbroken.
    """
    label = "X25519 + ML-KEM-768"
    x_pk, x_keygen, x_encaps, x_decaps = _x25519_parts()
    with oqs.KeyEncapsulation("ML-KEM-768") as receiver, oqs.KeyEncapsulation("ML-KEM-768") as sender, oqs.KeyEncapsulation("ML-KEM-768") as kg:
        m_pk = receiver.generate_keypair()
        m_sk = receiver.export_secret_key()

        def keygen():
            return kg.generate_keypair() + x_keygen()

        def encaps():
            m_ct, m_ss = sender.encap_secret(m_pk)
            x_ct, x_ss = x_encaps(x_pk)
            return m_ct + x_ct, m_ss + x_ss

        def decaps(ct: bytes):
            return receiver.decap_secret(ct[:-32]) + x_decaps(ct[-32:])

        ct, ss = encaps()
        assert decaps(ct) == ss
        sizes = {
            "public_key": len(m_pk) + len(x_pk),
            "secret_key": len(m_sk) + 32,
            "ciphertext": len(ct),
            "shared_secret": len(ss),
        }
        timings = {"keygen": bench(keygen), "encaps": bench(encaps), "decaps": bench(lambda: decaps(ct))}
    return entry(label, KEM_META[label], sizes, timings, "liboqs + OpenSSL")


# ---------------------------------------------------------------------------
# Signatures
# ---------------------------------------------------------------------------


def sig_rsa(bits: int) -> dict:
    label = f"RSA-{bits}"
    sk = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pk = sk.public_key()
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)

    def sign():
        return sk.sign(MESSAGE, pss, hashes.SHA256())

    sig = sign()
    pk.verify(sig, MESSAGE, pss, hashes.SHA256())
    sizes = {
        "public_key": len(pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)),
        "secret_key": len(sk.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())),
        "signature": len(sig),
    }
    timings = {
        "keygen": bench(lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits)),
        "sign": bench(sign),
        "verify": bench(lambda: pk.verify(sig, MESSAGE, pss, hashes.SHA256())),
    }
    return entry(label, SIG_META[label], sizes, timings, "OpenSSL via cryptography")


def sig_ecdsa(label: str, curve: ec.EllipticCurve, digest: hashes.HashAlgorithm) -> dict:
    size = curve.key_size // 8
    sk = ec.generate_private_key(curve)
    pk = sk.public_key()
    alg = ec.ECDSA(digest)
    der = sk.sign(MESSAGE, alg)
    pk.verify(der, MESSAGE, alg)
    r, s = decode_dss_signature(der)
    raw_len = len(r.to_bytes(size, "big") + s.to_bytes(size, "big"))
    der_lengths = [len(sk.sign(MESSAGE, alg)) for _ in range(200)]
    sizes = {
        "public_key": len(pk.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)),
        "secret_key": size,
        "signature": raw_len,  # fixed-size r||s; X.509 and TLS wrap it in DER (see below)
        "signature_der_mean": round(statistics.mean(der_lengths), 1),
    }
    timings = {
        "keygen": bench(lambda: ec.generate_private_key(curve)),
        "sign": bench(lambda: sk.sign(MESSAGE, alg)),
        "verify": bench(lambda: pk.verify(der, MESSAGE, alg)),
    }
    return entry(label, SIG_META[label], sizes, timings, "OpenSSL via cryptography")


def sig_ed25519() -> dict:
    label = "Ed25519"
    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key()
    sig = sk.sign(MESSAGE)
    pk.verify(sig, MESSAGE)
    sizes = {
        "public_key": len(pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
        "secret_key": 32,
        "signature": len(sig),
    }
    timings = {
        "keygen": bench(ed25519.Ed25519PrivateKey.generate),
        "sign": bench(lambda: sk.sign(MESSAGE)),
        "verify": bench(lambda: pk.verify(sig, MESSAGE)),
    }
    return entry(label, SIG_META[label], sizes, timings, "OpenSSL via cryptography")


def sig_oqs(label: str, mech: str) -> dict:
    with oqs.Signature(mech) as signer, oqs.Signature(mech) as verifier, oqs.Signature(mech) as kg:
        pk = signer.generate_keypair()
        sk = signer.export_secret_key()
        sig = signer.sign(MESSAGE)
        assert verifier.verify(MESSAGE, sig, pk)
        sizes = {"public_key": len(pk), "secret_key": len(sk), "signature": len(sig)}
        if signer.details.get("length_signature") != len(sig):
            # Falcon signatures vary in length; report the mean and the maximum too.
            lengths = [len(signer.sign(MESSAGE)) for _ in range(200)]
            sizes["signature"] = round(statistics.mean(lengths))
            sizes["signature_max"] = signer.details["length_signature"]
        timings = {
            "keygen": bench(kg.generate_keypair),
            "sign": bench(lambda: signer.sign(MESSAGE)),
            "verify": bench(lambda: verifier.verify(MESSAGE, sig, pk)),
        }
    return entry(label, SIG_META[label], sizes, timings, f"liboqs ({mech})")


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    if sys.platform == "win32":
        try:
            import winreg

            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        except OSError:
            pass
    return platform.processor() or platform.machine()


def openssl_version() -> str:
    try:
        from cryptography.hazmat.backends.openssl.backend import backend

        return backend.openssl_version_text()
    except Exception:  # pragma: no cover - depends on cryptography internals
        return "unknown"


def environment() -> dict:
    return {
        "cpu": cpu_model(),
        "cpu_count": os.cpu_count(),
        "os": platform.platform(),
        "python": platform.python_version(),
        "liboqs": oqs.oqs_version(),
        "liboqs_python": oqs.oqs_python_version(),
        "cryptography": cryptography.__version__,
        "openssl": openssl_version(),
        "note": os.environ.get("BENCH_NOTE", ""),
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="results/results.json", help="where to write the JSON results")
    parser.add_argument("--quick", action="store_true", help="short run for a smoke test")
    parser.add_argument("--no-extra", action="store_true", help="skip HQC, Classic McEliece, Falcon and SLH-DSA")
    args = parser.parse_args()

    if args.quick:
        SETTINGS.update(min_time_s=0.1, min_iters=5, max_iters=2000)

    enabled_kems = oqs.get_enabled_kem_mechanisms()
    enabled_sigs = oqs.get_enabled_sig_mechanisms()

    kem_jobs: list[tuple[str, Callable[[], dict]]] = [
        ("RSA-2048", lambda: kem_rsa(2048)),
        ("RSA-3072", lambda: kem_rsa(3072)),
        ("ECDH P-256", lambda: kem_ecdh("ECDH P-256", ec.SECP256R1())),
        ("ECDH P-384", lambda: kem_ecdh("ECDH P-384", ec.SECP384R1())),
        ("X25519", kem_x25519),
    ]
    sig_jobs: list[tuple[str, Callable[[], dict]]] = [
        ("RSA-2048", lambda: sig_rsa(2048)),
        ("RSA-3072", lambda: sig_rsa(3072)),
        ("ECDSA P-256", lambda: sig_ecdsa("ECDSA P-256", ec.SECP256R1(), hashes.SHA256())),
        ("ECDSA P-384", lambda: sig_ecdsa("ECDSA P-384", ec.SECP384R1(), hashes.SHA384())),
        ("Ed25519", sig_ed25519),
    ]
    for label, meta in KEM_META.items():
        if meta["group"] == "pq" and not (args.no_extra and meta.get("extra")):
            mech = oqs_name(label, enabled_kems)
            if mech:
                kem_jobs.append((label, lambda label=label, mech=mech: kem_oqs(label, mech)))
            else:
                log(f"skip {label}: not enabled in this liboqs build")
    kem_jobs.append(("X25519 + ML-KEM-768", kem_hybrid))
    for label, meta in SIG_META.items():
        if meta["group"] == "pq" and not (args.no_extra and meta.get("extra")):
            mech = oqs_name(label, enabled_sigs)
            if mech:
                sig_jobs.append((label, lambda label=label, mech=mech: sig_oqs(label, mech)))
            else:
                log(f"skip {label}: not enabled in this liboqs build")

    started = time.perf_counter()
    results = {"kem": [], "sig": []}
    for kind, jobs in (("kem", kem_jobs), ("sig", sig_jobs)):
        for label, job in jobs:
            log(f"[{kind}] {label} ...")
            row = job()
            t = row["timings"]
            log("    sizes " + json.dumps(row["sizes"]) + "  |  " + "  ".join(f"{op} {v['median_us']:.1f} us" for op, v in t.items()))
            if row.get("matches_standard") is False:
                raise SystemExit(f"{label}: measured sizes do not match the standard: {row['sizes']}")
            results[kind].append(row)

    out = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(time.perf_counter() - started, 1),
        "settings": {**SETTINGS, "message_bytes": len(MESSAGE), "quick": args.quick},
        "environment": environment(),
        **results,
    }
    path = Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    log(f"wrote {path} in {out['duration_s']} s")


if __name__ == "__main__":
    main()
