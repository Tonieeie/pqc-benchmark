#!/usr/bin/env python3
"""Real TLS 1.3 handshakes, measured on the wire.

Starts `openssl s_server` and `openssl s_client` on 127.0.0.1 for several key-exchange and
certificate combinations, captures every connection with tcpdump, and reads the decrypted
handshake messages from s_client's -msg output. Writes the sizes, TCP segment counts and
handshake times to JSON for the web page.

    python3 tls-demo/handshake.py --openssl ~/openssl/bin/openssl --out results/tls.json

Linux only, standard library only. Needs OpenSSL 3.5 or later and a tcpdump that can capture
on the loopback interface without sudo; see tls-demo/README.md for the setup. With --rtt-ms it
repeats the handshakes with an emulated network round trip (tc netem, through sudo).
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import signal
import statistics
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER_NAME = "www.example.com"
# Below Linux's ephemeral range (32768-60999): a port in that range may still be held by an
# earlier client connection in TIME_WAIT, and s_server then fails with "Address already in use".
BASE_PORT = 4430

# Combinations to measure. kem_ref / sig_ref name the rows of docs/data/results.json that the
# page's TLS calculator uses, so the page can put the estimate next to the measurement.
CONFIGS = [
    {"id": "x25519-ecdsa", "kex": "X25519", "cert": "ecdsa-p256",
     "kem_ref": "X25519", "sig_ref": "ECDSA P-256", "role": "Typical today"},
    {"id": "x25519-rsa", "kex": "X25519", "cert": "rsa-2048",
     "kem_ref": "X25519", "sig_ref": "RSA-2048", "role": "Typical today, RSA certificates"},
    {"id": "hybrid-ecdsa", "kex": "X25519MLKEM768", "cert": "ecdsa-p256",
     "kem_ref": "X25519 + ML-KEM-768", "sig_ref": "ECDSA P-256", "role": "What browsers negotiate now"},
    {"id": "mlkem-ecdsa", "kex": "MLKEM768", "cert": "ecdsa-p256",
     "kem_ref": "ML-KEM-768", "sig_ref": "ECDSA P-256", "role": "Post-quantum key exchange alone"},
    {"id": "hybrid-mldsa44", "kex": "X25519MLKEM768", "cert": "ml-dsa-44",
     "kem_ref": "X25519 + ML-KEM-768", "sig_ref": "ML-DSA-44", "role": "Fully post-quantum, level 2"},
    {"id": "hybrid-mldsa65", "kex": "X25519MLKEM768", "cert": "ml-dsa-65",
     "kem_ref": "X25519 + ML-KEM-768", "sig_ref": "ML-DSA-65", "role": "Fully post-quantum, level 3"},
    {"id": "hybrid-mldsa87", "kex": "X25519MLKEM768", "cert": "ml-dsa-87",
     "kem_ref": "X25519 + ML-KEM-768", "sig_ref": "ML-DSA-87", "role": "Fully post-quantum, level 5"},
    # What the Australian ISM asks new products to support by 2030 (ISM-1917). It advises against hybrids.
    {"id": "mlkem1024-mldsa87", "kex": "MLKEM1024", "cert": "ml-dsa-87",
     "kem_ref": "ML-KEM-1024", "sig_ref": "ML-DSA-87", "role": "ASD's 2030 target, no hybrid"},
]

# Expected sizes. The run fails if what is on the wire disagrees.
#   X25519: RFC 7748. ML-KEM-768: FIPS 203 (encapsulation key 1,184 B, ciphertext 1,088 B).
#   ML-KEM-1024: FIPS 203 (encapsulation key and ciphertext 1,568 B each).
#   X25519MLKEM768: draft-ietf-tls-ecdhe-mlkem, the ML-KEM part first, then the X25519 part.
KEX = {
    "X25519": {"code": 0x001D, "label": "X25519", "client": 32, "server": 32},
    "X25519MLKEM768": {"code": 0x11EC, "label": "X25519MLKEM768", "client": 1184 + 32, "server": 1088 + 32},
    "MLKEM768": {"code": 0x0201, "label": "ML-KEM-768", "client": 1184, "server": 1088},
    "MLKEM1024": {"code": 0x0202, "label": "ML-KEM-1024", "client": 1568, "server": 1568},
}
# Raw sizes as the page's calculator counts them: P-256 point uncompressed, ECDSA as r||s,
# RSA public key as DER RSAPublicKey (what sits inside the certificate's BIT STRING),
# ML-DSA per FIPS 204. TLS signature scheme code points: RFC 8446 and draft-ietf-tls-mldsa.
CERT = {
    "ecdsa-p256": {"label": "ECDSA P-256", "scheme": 0x0403, "public_key": 65, "signature": 64},
    "rsa-2048": {"label": "RSA-2048", "scheme": 0x0804, "public_key": 270, "signature": 256},
    "ml-dsa-44": {"label": "ML-DSA-44", "scheme": 0x0904, "public_key": 1312, "signature": 2420},
    "ml-dsa-65": {"label": "ML-DSA-65", "scheme": 0x0905, "public_key": 1952, "signature": 3309},
    "ml-dsa-87": {"label": "ML-DSA-87", "scheme": 0x0906, "public_key": 2592, "signature": 4627},
}

HS_TYPES = {1: "client_hello", 2: "server_hello", 4: "new_session_ticket", 8: "encrypted_extensions",
            11: "certificate", 13: "certificate_request", 15: "certificate_verify", 20: "finished",
            24: "key_update", 25: "compressed_certificate"}
EXT_NAMES = {0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
             13: "signature_algorithms", 16: "alpn", 18: "signed_certificate_timestamp", 21: "padding",
             22: "encrypt_then_mac", 23: "extended_master_secret", 27: "compress_certificate",
             35: "session_ticket", 41: "pre_shared_key", 42: "early_data", 43: "supported_versions",
             44: "cookie", 45: "psk_key_exchange_modes", 49: "post_handshake_auth",
             50: "signature_algorithms_cert", 51: "key_share", 65281: "renegotiation_info"}
OID_NAMES = {"2.5.29.14": "subjectKeyIdentifier", "2.5.29.15": "keyUsage", "2.5.29.17": "subjectAltName",
             "2.5.29.19": "basicConstraints", "2.5.29.31": "cRLDistributionPoints",
             "2.5.29.32": "certificatePolicies", "2.5.29.35": "authorityKeyIdentifier",
             "2.5.29.37": "extKeyUsage", "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
             "1.3.6.1.4.1.11129.2.4.2": "signedCertificateTimestampList"}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def log(*a):
    print(*a, flush=True)


def u16(b, p):
    return int.from_bytes(b[p:p + 2], "big")


def u24(b, p):
    return int.from_bytes(b[p:p + 3], "big")


def wait_for(cond, timeout, what):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {what}")


def quartiles(xs):
    xs = sorted(xs)
    if len(xs) < 4:
        return xs[0], statistics.median(xs), xs[-1]
    q = statistics.quantiles(xs, n=4, method="inclusive")
    return q[0], q[1], q[2]


# ---------------------------------------------------------------------------
# Processes: server, client, capture, network emulation
# ---------------------------------------------------------------------------
class Server:
    """openssl s_server for one configuration. stdin stays an open pipe: s_server treats
    end-of-file on stdin as "quit", so /dev/null would stop it after the first connection."""

    def __init__(self, openssl, cfg, certs, port, log_path):
        self.cmd = [openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-tls1_3",
                    "-groups", cfg["kex"], "-cert", certs / "leaf.crt", "-key", certs / "leaf.key",
                    "-cert_chain", certs / "issuing.crt", "-num_tickets", "0"]
        self.log_path = log_path

    def __enter__(self):
        self.log = open(self.log_path, "w")
        self.proc = subprocess.Popen([str(c) for c in self.cmd], stdin=subprocess.PIPE,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        wait_for(lambda: self.proc.poll() is not None or "ACCEPT" in self.log_path.read_text(),
                 10, "s_server to listen")
        if self.proc.poll() is not None:
            raise RuntimeError(f"s_server exited:\n{self.log_path.read_text()}")
        return self

    def __exit__(self, *exc):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()


def run_client(openssl, cfg, certs, port, msg_file=None, groups="pinned"):
    cmd = [openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", SERVER_NAME,
           "-verify_hostname", SERVER_NAME, "-CAfile", certs / "root.crt", "-verify_return_error",
           "-tls1_3", "-brief"]
    # Offer only the group being measured. By default OpenSSL 3.5 sends two key shares
    # (X25519MLKEM768 and X25519), which would count the X25519 share twice.
    if groups == "pinned":
        cmd += ["-groups", cfg["kex"]]
    if msg_file:
        cmd += ["-msg", "-msgfile", msg_file]
    # stdin at end-of-file: s_client finishes the handshake, sends close_notify and exits.
    p = subprocess.run([str(c) for c in cmd], stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, timeout=60)
    if p.returncode != 0 or "Verification: OK" not in p.stderr:
        raise RuntimeError(f"s_client failed ({p.returncode}):\n{p.stderr}\n{p.stdout[-2000:]}")
    return p.stderr


class Capture:
    """tcpdump on the loopback interface for one TCP port."""

    def __init__(self, tcpdump, pcap, port):
        # --immediate-mode: without it libpcap hands packets over in blocks every second or so,
        # and whatever is still in the kernel buffer when tcpdump is stopped is lost.
        self.cmd = [tcpdump, "-i", "lo", "-n", "-s", "0", "-U", "--immediate-mode",
                    "--time-stamp-precision=nano", "-w", str(pcap), f"tcp port {port}"]
        self.log_path = pcap.with_suffix(".tcpdump.txt")

    def __enter__(self):
        self.log = open(self.log_path, "w")
        self.proc = subprocess.Popen(self.cmd, stdout=subprocess.DEVNULL, stderr=self.log)
        wait_for(lambda: self.proc.poll() is not None or "listening on" in self.log_path.read_text(),
                 10, "tcpdump to start")
        if self.proc.poll() is not None:
            raise RuntimeError(f"tcpdump exited:\n{self.log_path.read_text()}")
        return self

    def __exit__(self, *exc):
        time.sleep(1.0)  # let the last packets reach the capture file
        self.proc.send_signal(signal.SIGINT)
        self.proc.wait(10)
        self.log.close()
        m = re.search(r"(\d+) packets? dropped by kernel", self.log_path.read_text())
        if exc[0] is None and m and int(m.group(1)) > 0:
            raise RuntimeError(f"tcpdump dropped {m.group(1)} packets; rerun with fewer --runs")


class Netem:
    """Delay every packet on the loopback interface by rtt/2, so a round trip takes rtt."""

    def __init__(self, rtt_ms):
        self.delay = f"{rtt_ms / 2:g}ms"

    def __enter__(self):
        subprocess.run(["sudo", "tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", self.delay],
                       check=True, capture_output=True, text=True)
        return self

    def __exit__(self, *exc):
        subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)


# ---------------------------------------------------------------------------
# pcap: packets -> TCP connections -> TLS records
# ---------------------------------------------------------------------------
def read_pcap(path):
    data = Path(path).read_bytes()
    magic = data[:4]
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\x4d\x3c\xb2\xa1": ("<", 1),
               b"\xa1\xb2\xc3\xd4": (">", 1000), b"\xa1\xb2\x3c\x4d": (">", 1)}
    if magic not in formats:
        raise ValueError(f"{path}: not a classic pcap file")
    endian, to_ns = formats[magic]
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    packets, off = [], 24
    while off + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        pkt = decode_packet(linktype, data[off:off + incl])
        off += incl
        if pkt:
            pkt["t"] = sec * 1_000_000_000 + frac * to_ns
            packets.append(pkt)
    return packets


def decode_packet(linktype, b):
    if linktype == 1:  # Ethernet (what Linux reports for lo)
        ethertype, off = u16(b, 12), 14
    elif linktype == 113:  # Linux cooked capture
        ethertype, off = u16(b, 14), 16
    elif linktype == 276:  # Linux cooked capture v2
        ethertype, off = u16(b, 0), 20
    else:
        raise ValueError(f"unsupported link type {linktype}")
    if ethertype == 0x0800:
        ihl = (b[off] & 0x0F) * 4
        ip_len = u16(b, off + 2)
        if b[off + 9] != 6:
            return None
        tcp = off + ihl
    elif ethertype == 0x86DD:
        ip_len = 40 + u16(b, off + 4)
        if b[off + 6] != 6:
            return None
        tcp = off + 40
    else:
        return None
    sport, dport, seq, ack, offflags = struct.unpack("!HHIIH", b[tcp:tcp + 14])
    thl = (offflags >> 12) * 4
    mss = None
    opts = b[tcp + 20:tcp + thl]
    i = 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if kind == 2 and i + 4 <= len(opts):
            mss = u16(opts, i + 2)
        i += max(2, opts[i + 1] if i + 1 < len(opts) else 2)
    return {"sport": sport, "dport": dport, "seq": seq, "ack": ack, "flags": offflags & 0x1FF,
            "payload": bytes(b[tcp + thl:off + ip_len]), "ip_len": ip_len, "mss": mss}


SYN, ACK = 0x02, 0x10


def reassemble(packets, isn):
    """One direction of a TCP connection -> (byte stream, list of data segments)."""
    stream, segs = bytearray(), []
    for p in packets:
        if not p["payload"]:
            continue
        start = (p["seq"] - isn - 1) % 2**32
        end = start + len(p["payload"])
        if start > len(stream):
            raise RuntimeError("gap in a TCP stream: packets missing from the capture")
        if end <= len(stream):
            continue  # retransmission
        stream += p["payload"][len(stream) - start:]
        segs.append({"t": p["t"], "start": start, "end": end, "bytes": len(p["payload"])})
    return bytes(stream), segs


def tls_records(stream):
    recs, off = [], 0
    while off + 5 <= len(stream):
        n = u16(stream, off + 3)
        if off + 5 + n > len(stream):
            break
        recs.append({"type": stream[off], "start": off, "end": off + 5 + n, "body": stream[off + 5:off + 5 + n]})
        off += 5 + n
    return recs


def sent_at(segs, offset):
    for s in segs:
        if s["start"] <= offset < s["end"]:
            return s["t"]
    raise RuntimeError(f"no segment carries stream byte {offset}")


def segments_between(segs, a, b):
    return [s for s in segs if s["start"] < b and s["end"] > a]


def connections(packets, port):
    # Group by client port, but start a new connection at every new SYN: on loopback Linux
    # reuses ports still in TIME_WAIT (net.ipv4.tcp_tw_reuse = 2), so one port can carry
    # several consecutive connections in a single capture.
    conns, current = [], {}
    for p in packets:
        client_port = p["sport"] if p["dport"] == port else p["dport"]
        new_syn = p["dport"] == port and p["flags"] & SYN and not p["flags"] & ACK
        cur = current.get(client_port)
        if cur is None or (new_syn and cur[0]["seq"] != p["seq"]):
            cur = current[client_port] = [p]
            conns.append(cur)
        else:
            cur.append(p)
    out = []
    for pkts in conns:
        try:
            out.append(analyse_connection(pkts, port))
        except Exception as e:  # noqa: BLE001 - report and continue; the caller checks the count
            log(f"  skipped a connection: {e}")
    return sorted(out, key=lambda c: c["t_syn"])


def analyse_connection(pkts, port):
    c2s = [p for p in pkts if p["dport"] == port]
    s2c = [p for p in pkts if p["sport"] == port]
    syn = next(p for p in c2s if p["flags"] & SYN and not p["flags"] & ACK)
    synack = next(p for p in s2c if p["flags"] & SYN and p["flags"] & ACK)
    c_stream, c_segs = reassemble(c2s, syn["seq"])
    s_stream, s_segs = reassemble(s2c, synack["seq"])
    c_recs, s_recs = tls_records(c_stream), tls_records(s_stream)
    if not c_recs or c_recs[0]["type"] != 22:
        raise RuntimeError("client did not start with a handshake record")
    fin_i = next(i for i, r in enumerate(c_recs) if r["type"] == 23)  # first encrypted record = Finished
    c_hs = c_recs[:fin_i + 1]
    t_ch = sent_at(c_segs, 0)
    t_cfin = sent_at(c_segs, c_hs[-1]["end"] - 1)
    # The server sends nothing after its first flight until it has the client's Finished
    # (no session tickets), so its handshake records are those sent before that.
    s_hs = [r for r in s_recs if sent_at(s_segs, r["end"] - 1) <= t_cfin]
    if not s_hs or s_hs[0]["type"] != 22:
        raise RuntimeError("server flight not found")
    ch_end = c_recs[0]["end"]
    s_end = s_hs[-1]["end"]
    flight_segs = segments_between(s_segs, 0, s_end)
    upto = [p for p in pkts if p["t"] <= t_cfin]
    return {
        "t_syn": syn["t"], "t_ch": t_ch, "t_cfin": t_cfin,
        "t_server_done": sent_at(s_segs, s_end - 1),
        "c_recs": c_hs, "s_recs": s_hs,
        "client_bytes": sum(r["end"] - r["start"] for r in c_hs),
        "server_bytes": sum(r["end"] - r["start"] for r in s_hs),
        "client_hello_bytes": ch_end,
        "client_hello_segments": len(segments_between(c_segs, 0, ch_end)),
        "server_flight_segments": len(flight_segs),
        "server_flight_seg_times": [s["t"] for s in flight_segs],
        "client_finished_segments": len(segments_between(c_segs, c_hs[1]["start"] if len(c_hs) > 1 else ch_end, c_hs[-1]["end"])),
        "packets": len(upto),
        "ip_bytes": sum(p["ip_len"] for p in upto),
        "mss": syn["mss"],
        "max_payload": max([s["bytes"] for s in c_segs + s_segs] or [0]),
    }


# ---------------------------------------------------------------------------
# s_client -msg output -> decrypted handshake messages
# ---------------------------------------------------------------------------
MSG_LINE = re.compile(r"^(>>>|<<<) (.*) \[length ([0-9a-fA-F]+)\]")
HEX_LINE = re.compile(r"^\s+[0-9a-f]{2}( [0-9a-f]{2})*\s*$")


def handshake_messages(msg_text):
    entries = []
    for line in msg_text.splitlines():
        m = MSG_LINE.match(line)
        if m:
            entries.append({"sent": m.group(1) == ">>>", "head": m.group(2), "length": int(m.group(3), 16),
                            "data": bytearray()})
        elif entries and HEX_LINE.match(line):
            entries[-1]["data"] += bytes.fromhex(line)
    msgs = []
    for e in entries:
        if len(e["data"]) != e["length"]:
            raise RuntimeError(f"-msg dump of '{e['head']}' has {len(e['data'])} bytes, expected {e['length']}")
        if ", Handshake" in e["head"]:
            d = bytes(e["data"])
            if len(d) != 4 + u24(d, 1):
                raise RuntimeError("handshake message length does not match its header")
            msgs.append({"sent": e["sent"], "type": HS_TYPES.get(d[0], str(d[0])), "data": d})
    return msgs


def parse_hello(msg, client):
    p = 4 + 2 + 32
    p += 1 + msg[p]  # session id
    if client:
        p += 2 + u16(msg, p)  # cipher suites
        p += 1 + msg[p]  # compression methods
    else:
        p += 3  # cipher suite, compression method
    end = p + 2 + u16(msg, p)
    p += 2
    exts = []
    while p < end:
        t, n = u16(msg, p), u16(msg, p + 2)
        exts.append({"type": t, "name": EXT_NAMES.get(t, f"0x{t:04x}"), "bytes": 4 + n, "data": msg[p + 4:p + 4 + n]})
        p += 4 + n
    if end != len(msg):
        raise RuntimeError("hello message does not end where its extensions end")
    return exts


def client_key_shares(exts):
    ks = next(e for e in exts if e["name"] == "key_share")["data"]
    shares, p = [], 2
    while p < len(ks):
        g, n = u16(ks, p), u16(ks, p + 2)
        shares.append({"group": g, "bytes": n})
        p += 4 + n
    return shares


def parse_certificate_msg(msg):
    p = 4
    p += 1 + msg[p]  # certificate_request_context
    end = p + 3 + u24(msg, p)
    p += 3
    ders = []
    while p < end:
        n = u24(msg, p)
        ders.append(bytes(msg[p + 3:p + 3 + n]))
        p += 3 + n
        p += 2 + u16(msg, p)  # per-certificate extensions
    return ders


# ---------------------------------------------------------------------------
# X.509 certificates: where the bytes go
# ---------------------------------------------------------------------------
def tlv(b, p):
    n, h = b[p + 1], 2
    if n & 0x80:
        k = n & 0x7F
        n, h = int.from_bytes(b[p + 2:p + 2 + k], "big"), 2 + k
    return {"tag": b[p], "pos": p, "hdr": h, "len": n, "size": h + n, "val": p + h}


def children(b, node):
    out, q, end = [], node["val"], node["val"] + node["len"]
    while q < end:
        c = tlv(b, q)
        out.append(c)
        q += c["size"]
    return out


def oid_text(raw):
    parts = [min(raw[0] // 40, 2), raw[0] - 40 * min(raw[0] // 40, 2)]
    v = 0
    for x in raw[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def raw_signature_size(alg, sig):
    """Signature size as the calculator counts it; checks the encoding on the way."""
    spec = CERT[alg]
    if alg.startswith("ecdsa"):
        seq = tlv(sig, 0)
        ints = children(sig, seq)
        if seq["tag"] != 0x30 or len(ints) != 2 or seq["size"] != len(sig) or any(i["len"] > 33 for i in ints):
            raise RuntimeError("malformed ECDSA signature")
        return spec["signature"]
    if len(sig) != spec["signature"]:
        raise RuntimeError(f"{spec['label']} signature is {len(sig)} bytes, expected {spec['signature']}")
    return len(sig)


def cert_anatomy(der, alg):
    spec = CERT[alg]
    root = tlv(der, 0)
    if root["size"] != len(der):
        raise RuntimeError("certificate DER length mismatch")
    tbs, sig_alg, sig_val = children(der, root)
    f = children(der, tbs)
    version = f.pop(0)["size"] if f[0]["tag"] == 0xA0 else 0
    serial, tbs_alg, issuer, validity, subject, spki = f[:6]
    ext_node = next((x for x in f[6:] if x["tag"] == 0xA3), None)
    spki_alg, key_bits = children(der, spki)
    key = der[key_bits["val"] + 1:key_bits["val"] + key_bits["len"]]
    sig = der[sig_val["val"] + 1:sig_val["val"] + sig_val["len"]]
    if len(key) != spec["public_key"]:
        raise RuntimeError(f"{spec['label']} public key is {len(key)} bytes, expected {spec['public_key']}")
    extensions = []
    if ext_node:
        for e in children(der, children(der, ext_node)[0]):
            oid_node = children(der, e)[0]
            o = oid_text(der[oid_node["val"]:oid_node["val"] + oid_node["len"]])
            extensions.append({"name": OID_NAMES.get(o, o), "bytes": e["size"]})
    parts = {
        "public_key": spec["public_key"],
        "signature": raw_signature_size(alg, sig),
        "names": issuer["size"] + subject["size"],
        "validity": validity["size"],
        "extensions": ext_node["size"] if ext_node else 0,
        "algorithm_ids": tbs_alg["size"] + sig_alg["size"] + spki_alg["size"],
        "serial_version": version + serial["size"],
    }
    parts["encoding"] = len(der) - sum(parts.values())  # SEQUENCE/BIT STRING headers, DER of ECDSA r and s
    if parts["encoding"] < 0:
        raise RuntimeError("certificate parts add up to more than the certificate")
    return {"der": len(der), **parts, "extensions_list": extensions}


# ---------------------------------------------------------------------------
# One configuration: detailed handshake + timed handshakes
# ---------------------------------------------------------------------------
def describe_handshake(cfg, conn, msg_text, brief):
    """Exact byte accounting of one handshake, cross-checked between the pcap and -msg."""
    kex, cert = KEX[cfg["kex"]], CERT[cfg["cert"]]
    msgs = handshake_messages(msg_text)

    def one(kind, sent):
        found = [m["data"] for m in msgs if m["type"] == kind and m["sent"] == sent]
        if len(found) != 1:
            raise RuntimeError(f"expected one {kind} ({'sent' if sent else 'received'}), found {len(found)}")
        return found[0]

    ch, sh = one("client_hello", True), one("server_hello", False)
    ee, cm, cv = one("encrypted_extensions", False), one("certificate", False), one("certificate_verify", False)
    sfin, cfin = one("finished", False), one("finished", True)
    if sh[6:38] == HRR_RANDOM:
        raise RuntimeError("server asked for a HelloRetryRequest; client and server groups differ")

    # The plaintext hellos in the capture must be byte-for-byte what -msg printed.
    c_recs, s_recs = conn["c_recs"], conn["s_recs"]
    if c_recs[0]["body"] != ch or s_recs[0]["body"] != sh:
        raise RuntimeError("ClientHello/ServerHello in the capture differ from the -msg dump")
    # Encrypted records: plaintext + 1 content-type byte + 16-byte AEAD tag (no padding).
    enc_plain = sum(len(r["body"]) - 17 for r in s_recs if r["type"] == 23)
    if enc_plain != len(ee) + len(cm) + len(cv) + len(sfin):
        raise RuntimeError(f"encrypted server records carry {enc_plain} bytes, -msg shows "
                           f"{len(ee) + len(cm) + len(cv) + len(sfin)}")

    ch_ext, sh_ext = parse_hello(ch, True), parse_hello(sh, False)
    shares = client_key_shares(ch_ext)
    sks = next(e for e in sh_ext if e["name"] == "key_share")["data"]
    group, server_share = u16(sks, 0), u16(sks, 2)
    client_share = next(s["bytes"] for s in shares if s["group"] == group)
    if group != kex["code"] or len(shares) != 1:
        raise RuntimeError(f"negotiated group 0x{group:04x} with {len(shares)} client key shares")
    if (client_share, server_share) != (kex["client"], kex["server"]):
        raise RuntimeError(f"key shares {client_share}/{server_share} bytes, expected {kex['client']}/{kex['server']}")

    ders = parse_certificate_msg(cm)
    if len(ders) != 2:
        raise RuntimeError(f"server sent {len(ders)} certificates, expected leaf + issuing CA")
    certs = [cert_anatomy(d, cfg["cert"]) for d in ders]
    scheme, cv_len = u16(cv, 4), u16(cv, 6)
    if scheme != cert["scheme"]:
        raise RuntimeError(f"CertificateVerify used scheme 0x{scheme:04x}, expected 0x{cert['scheme']:04x}")
    cv_sig = raw_signature_size(cfg["cert"], cv[8:8 + cv_len])

    total = conn["client_bytes"] + conn["server_bytes"]
    all_msgs = [ch, sh, ee, cm, cv, sfin, cfin]
    framing = {
        "client_hello_other": len(ch) - client_share,
        "server_hello_other": len(sh) - server_share,
        "encrypted_extensions": len(ee),
        "certificate_list": len(cm) - sum(len(d) for d in ders),
        "certificate_verify_header": len(cv) - cv_sig,
        "finished": len(sfin) + len(cfin),
        "record_layer": total - sum(len(m) for m in all_msgs),
    }
    cert_fields = {k: sum(c[k] for c in certs) for k in
                   ("names", "validity", "extensions", "algorithm_ids", "serial_version", "encoding")}
    parts = {
        "key_exchange": client_share + server_share,
        "keys_signatures": sum(c["public_key"] + c["signature"] for c in certs) + cv_sig,
        "certificate_fields": sum(cert_fields.values()),
        "tls_framing": sum(framing.values()),
    }
    if sum(parts.values()) != total:
        raise RuntimeError(f"byte accounting is off: parts {sum(parts.values())} vs total {total}")

    def brief_field(name):
        m = re.search(rf"^{name}: (.+)$", brief, re.M)
        return m.group(1).strip() if m else None

    for c, role in zip(certs, ("leaf", "issuing CA")):
        c["role"] = role
    return {
        "negotiated": {
            "protocol": brief_field("Protocol version"),
            "cipher": brief_field("Ciphersuite"),
            "group": f"{kex['label']} (0x{group:04x})",
            "signature_scheme": f"{brief_field('Signature type') or cert['label']} (0x{scheme:04x})",
            "verification": "OK",
        },
        "bytes": {
            "client_hello": conn["client_hello_bytes"],
            "server_flight": conn["server_bytes"],
            "client_finished": conn["client_bytes"] - conn["client_hello_bytes"],
            "total": total,
            "ip_total": conn["ip_bytes"],
        },
        "messages": {"client_hello": len(ch), "server_hello": len(sh), "encrypted_extensions": len(ee),
                     "certificate": len(cm), "certificate_verify": len(cv), "server_finished": len(sfin),
                     "client_finished": len(cfin)},
        "segments": {"client_hello": conn["client_hello_segments"],
                     "server_flight": conn["server_flight_segments"],
                     "client_finished": conn["client_finished_segments"],
                     "packets_total": conn["packets"]},
        "parts": parts,
        "certificate_fields": cert_fields,
        "tls_framing": framing,
        "certificates": certs,
        "client_hello_extensions": [{"name": e["name"], "bytes": e["bytes"]} for e in ch_ext],
    }


def timing_summary(conns, rtt_ms=None):
    hs = [(c["t_cfin"] - c["t_ch"]) / 1e6 for c in conns]
    tcp = [(c["t_cfin"] - c["t_syn"]) / 1e6 for c in conns]
    p25, med, p75 = quartiles(hs)
    out = {"median_ms": round(med, 3), "p25_ms": round(p25, 3), "p75_ms": round(p75, 3),
           "with_tcp_median_ms": round(statistics.median(tcp), 3), "runs": len(conns)}
    if rtt_ms:
        # Bursts of the server's first flight: a gap of more than half a round trip between two
        # segments means the server stopped and waited for the client's acknowledgement.
        bursts = []
        for c in conns:
            ts = c["server_flight_seg_times"]
            bursts.append(1 + sum(1 for a, b in zip(ts, ts[1:]) if (b - a) / 1e6 > rtt_ms / 2))
        out["rtt_ms"] = rtt_ms
        out["server_flight_bursts"] = statistics.median_low(bursts)
        out["round_trips"] = round(med / rtt_ms, 2)
    return out


PHASE_PORTS = {"loopback": 0, "rtt": 100, "default": 200}


def measure(args, cfg, index, certs, phase, runs, client_groups="pinned"):
    port = BASE_PORT + PHASE_PORTS[phase] + index
    stem = Path(args.work) / f"{cfg['id']}-{phase}"
    pcap = stem.with_suffix(".pcap")
    with Server(args.openssl, cfg, certs, port, stem.with_suffix(".server.txt")), \
            Capture(args.tcpdump, pcap, port):
        brief = run_client(args.openssl, cfg, certs, port, msg_file=stem.with_suffix(".msg.txt"),
                           groups=client_groups)
        for _ in range(runs):
            run_client(args.openssl, cfg, certs, port)
    conns = connections(read_pcap(pcap), port)
    if len(conns) != runs + 1:
        raise RuntimeError(f"found {len(conns)} connections in {pcap}, expected {runs + 1}")
    return brief, conns


def default_client_hello(args, cfg, index, certs):
    """The ClientHello s_client sends with OpenSSL 3.5's default groups (no -groups option)."""
    _, conns = measure(args, cfg, index, certs, "default", 0, client_groups=None)
    msgs = handshake_messages((Path(args.work) / f"{cfg['id']}-default.msg.txt").read_text())
    ch = next(m["data"] for m in msgs if m["type"] == "client_hello" and m["sent"])
    exts = parse_hello(ch, True)
    names = {k["code"]: k["label"] for k in KEX.values()}
    groups = next(e["data"] for e in exts if e["name"] == "supported_groups")
    return {
        "bytes": conns[0]["client_hello_bytes"],
        "segments": conns[0]["client_hello_segments"],
        "key_shares": [{"group": names.get(s["group"], f"0x{s['group']:04x}"), "bytes": s["bytes"]}
                       for s in client_key_shares(exts)],
        "groups_offered": (len(groups) - 2) // 2,
    }


def environment(args, mss, max_payload):
    def read(path, default=None):
        try:
            return Path(path).read_text().strip()
        except OSError:
            return default

    cpu = next((line.split(":", 1)[1].strip() for line in (read("/proc/cpuinfo", "") or "").splitlines()
                if line.startswith("model name")), platform.processor())
    version = subprocess.run([args.openssl, "version"], capture_output=True, text=True).stdout.strip()
    return {
        "openssl": version,
        "os": platform.platform(),
        "cpu": cpu,
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "note": os.environ.get("TLS_NOTE", ""),
        "loopback_mtu": int(read("/sys/class/net/lo/mtu", "0")),
        "mss": mss,
        "max_segment_payload": max_payload,
        "tcp_timestamps": read("/proc/sys/net/ipv4/tcp_timestamps") == "1",
        "initial_cwnd": "Linux default (10 segments)",
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ binary")
    ap.add_argument("--tcpdump", default="tcpdump")
    ap.add_argument("--out", default="results/tls.json")
    ap.add_argument("--work", default="results/tls-work", help="certificates, pcaps and logs go here")
    ap.add_argument("--runs", type=int, default=200, help="timed handshakes per combination on plain loopback")
    ap.add_argument("--rtt-ms", type=float, default=0, help="also run with this emulated round-trip time (needs sudo tc)")
    ap.add_argument("--rtt-runs", type=int, default=20)
    ap.add_argument("--only", help="comma-separated configuration ids, for debugging")
    args = ap.parse_args()

    started = time.time()
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    version = subprocess.run([args.openssl, "version"], capture_output=True, text=True, check=True).stdout
    m = re.search(r"OpenSSL (\d+)\.(\d+)", version)
    if not m or (int(m.group(1)), int(m.group(2))) < (3, 5):
        sys.exit(f"Need OpenSSL 3.5 or later for ML-KEM and ML-DSA, found: {version.strip()}")
    log(version.strip())

    configs = [c for c in CONFIGS if not args.only or c["id"] in args.only.split(",")]
    for alg in sorted({c["cert"] for c in configs}):
        log(f"Issuing a {CERT[alg]['label']} chain")
        subprocess.run(["bash", str(HERE / "make-certs.sh"), args.openssl, alg, str(work / "certs" / alg)], check=True)

    out_configs, mss, max_payload = [], None, 0
    for i, cfg in enumerate(configs):
        certs = work / "certs" / cfg["cert"]
        log(f"{cfg['id']}: 1 detailed + {args.runs} timed handshakes on loopback")
        brief, conns = measure(args, cfg, i, certs, "loopback", args.runs)
        detail = describe_handshake(cfg, conns[0], (work / f"{cfg['id']}-loopback.msg.txt").read_text(), brief)
        mss = mss or conns[0]["mss"]
        max_payload = max(max_payload, max(c["max_payload"] for c in conns))
        entry = {
            "id": cfg["id"],
            "label": f"{KEX[cfg['kex']]['label']} + {CERT[cfg['cert']]['label']}",
            "kex": KEX[cfg["kex"]]["label"],
            "cert": CERT[cfg["cert"]]["label"],
            "role": cfg["role"],
            "kem_ref": cfg["kem_ref"],
            "sig_ref": cfg["sig_ref"],
            **detail,
            "latency": {"loopback": timing_summary(conns[1:]), "rtt": None},
        }
        b, s, lat = entry["bytes"], entry["segments"], entry["latency"]["loopback"]
        log(f"  {entry['label']}: ClientHello {b['client_hello']} B, server flight {b['server_flight']} B "
            f"in {s['server_flight']} segments, total {b['total']} B, median {lat['median_ms']} ms")
        out_configs.append(entry)

    if mss and max_payload > mss:
        sys.exit(f"Saw a {max_payload}-byte TCP segment with MSS {mss}: turn off segmentation offload on lo "
                 "(sudo ethtool -K lo tso off gso off gro off), or the segment counts are meaningless.")

    default_hello = None
    hybrid = next((i for i, c in enumerate(configs) if c["kex"] == "X25519MLKEM768"), None)
    if hybrid is not None:
        cfg = configs[hybrid]
        default_hello = default_client_hello(args, cfg, hybrid, work / "certs" / cfg["cert"])
        log(f"Default ClientHello: {default_hello['bytes']} B in {default_hello['segments']} segment(s), "
            f"key shares {default_hello['key_shares']}")

    rtt = None
    if args.rtt_ms:
        try:
            with Netem(args.rtt_ms):
                rtt = args.rtt_ms
                for i, (cfg, entry) in enumerate(zip(configs, out_configs)):
                    log(f"{cfg['id']}: {args.rtt_runs} handshakes with a {args.rtt_ms:g} ms round trip")
                    _, conns = measure(args, cfg, i, work / "certs" / cfg["cert"], "rtt", args.rtt_runs)
                    r = entry["latency"]["rtt"] = timing_summary(conns[1:], args.rtt_ms)
                    log(f"  median {r['median_ms']} ms = {r['round_trips']} round trips, "
                        f"server flight in {r['server_flight_bursts']} burst(s)")
        except subprocess.CalledProcessError as e:
            log(f"Could not emulate a round trip with tc netem, skipping: {e.stderr}")

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(time.time() - started, 1),
        "settings": {
            "runs": args.runs,
            "rtt_ms": rtt,
            "rtt_runs": args.rtt_runs if rtt else 0,
            "server_name": SERVER_NAME,
            "chain": "leaf + issuing CA sent; root CA trusted by the client",
            "session_tickets": 0,
        },
        "environment": environment(args, mss, max_payload),
        "configs": out_configs,
        "default_client_hello": default_hello,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    log(f"Wrote {args.out} in {result['duration_s']} s")


if __name__ == "__main__":
    main()
