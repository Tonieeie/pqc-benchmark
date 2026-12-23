// node --test "tests/*.test.mjs"
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { analyse, assess, countByStatus, identify, isTestPath, ISM, parseCbom, rank, STATUS } from "../docs/readiness/rules.js";

const read = (p) => readFileSync(fileURLToPath(new URL(`../${p}`, import.meta.url)), "utf8");
const status = (name, props) => assess(identify(name, props)).status;

const alg = (ref, name, props = {}, occ = [["src/app.py", 1, "generate"]]) => ({
  type: "cryptographic-asset",
  "bom-ref": ref,
  name,
  cryptoProperties: { assetType: "algorithm", algorithmProperties: props },
  evidence: { occurrences: occ.map(([location, line, additionalContext]) => ({ location, line, additionalContext })) },
});
const bom = (...components) => ({ bomFormat: "CycloneDX", specVersion: "1.7", components });

test("status of each algorithm follows the ISM's cryptography section", () => {
  const cases = [
    // traditional public-key: approved until 2030 when large enough
    ["RSA-2048", { parameterSetIdentifier: "2048" }, "replace"],
    ["RSA-4096", {}, "replace"],
    ["RSA", {}, "replace"],
    ["RSA-1024", {}, "not-approved"],
    ["RSA-PKCS1-1.5-SHA-256-2048", { algorithmFamily: "RSASSA-PKCS1", parameterSetIdentifier: "2048" }, "replace"],
    ["EC-secp256r1", { curve: "secp256r1", ellipticCurve: "nist/P-256" }, "replace"],
    ["EC-secp192r1", { curve: "secp192r1" }, "not-approved"],
    ["ECDSA-SHA-256", { algorithmFamily: "ECDSA" }, "replace"],
    ["x25519", { algorithmFamily: "ECDH", curve: "Curve25519" }, "replace"],
    ["FFDH-2048", {}, "replace"],
    ["DH-1024", {}, "not-approved"],
    // not on ASD's list at all
    ["Ed25519", { algorithmFamily: "EdDSA" }, "not-approved"],
    ["DSA-512", { algorithmFamily: "DSA" }, "not-approved"],
    ["ChaCha20-Poly1305", { algorithmFamily: "ChaCha20" }, "not-approved"],
    ["3DES", {}, "not-approved"],
    ["MD5", {}, "not-approved"],
    ["SHA-1", {}, "not-approved"],
    ["SLH-DSA-SHA2-128s", {}, "not-approved"],
    ["Kyber768", {}, "not-approved"],
    // post-quantum
    ["ML-KEM-512", { algorithmFamily: "ML-KEM", parameterSetIdentifier: "512" }, "not-approved"],
    ["ML-KEM-768", {}, "until2030"],
    ["ML-KEM-1024", {}, "target"],
    ["ML-KEM", { algorithmFamily: "ML-KEM" }, "check"],
    ["ML-DSA-44", {}, "not-approved"],
    ["ML-DSA-65", {}, "until2030"],
    ["ML-DSA-87", {}, "target"],
    // hybrids are allowed, not recommended
    ["X25519MLKEM768", {}, "until2030"],
    ["SecP256r1MLKEM768", {}, "until2030"],
    ["SecP384r1MLKEM1024", {}, "target"],
    ["mlkem768x25519-sha256", {}, "until2030"],
    // symmetric and hashes
    ["AES-128-CBC-PKCS7", { algorithmFamily: "AES", parameterSetIdentifier: "128", mode: "cbc" }, "until2030"],
    ["AES-256-GCM", { algorithmFamily: "AES", parameterSetIdentifier: "256", mode: "gcm" }, "target"],
    ["AES-256-ECB", { algorithmFamily: "AES", parameterSetIdentifier: "256", mode: "ecb" }, "not-approved"],
    ["AES", { algorithmFamily: "AES" }, "check"],
    ["SHA-256", { algorithmFamily: "SHA-2", parameterSetIdentifier: "256" }, "until2030"],
    ["SHA-384", {}, "target"],
    ["SHA-512", { algorithmFamily: "SHA-2", parameterSetIdentifier: "512" }, "target"],
    ["SHA-512/256", { algorithmFamily: "SHA-2" }, "until2030"],
    ["HMAC-SHA-256", { algorithmFamily: "HMAC" }, "until2030"],
    ["HMAC-SHA-1", { algorithmFamily: "HMAC" }, "not-approved"],
    ["SHAKE256", { algorithmFamily: "SHA-3", parameterSetIdentifier: "256" }, "check"],
    ["SHA3-256", {}, "check"],
    ["PBKDF2", {}, "check"],
    ["Unknown", { primitive: "unknown" }, "check"],
  ];
  for (const [name, props, want] of cases) assert.equal(status(name, props), want, name);
});

test("everything Shor's algorithm breaks is marked, and nothing else", () => {
  const shor = (n, p) => assess(identify(n, p)).shor;
  for (const n of ["RSA-2048", "RSA-1024", "ECDSA", "x25519", "Ed25519", "DH-2048", "DSA-2048", "EC-secp384r1"]) assert.equal(shor(n), true, n);
  for (const n of ["ML-KEM-512", "ML-KEM-768", "X25519MLKEM768", "ML-DSA-87", "AES-128", "SHA-256", "MD5", "PBKDF2"]) assert.equal(shor(n), false, n);
});

test("names from other tools: Java, X.509, OpenSSL, TLS and CycloneDX's own examples", () => {
  // [name, parameterSetIdentifier, label]
  const cases = [
    ["SHA512withRSA", "512", "RSA"], // in CycloneDX's certificate example, where 512 is the hash
    ["RSA-PKCS1-1.5-SHA512-2048", "512", "RSA-2048"], // likewise
    ["RSA-PKCS1-1.5-SHA512", "512", "RSA"],
    ["RSA-PKCS1-1.5-SHA-256-512", "512", "RSA-512"], // CBOMkit, a real 512-bit key
    ["RSA-PSS-SHA-256-MGF1-SHA-256-32-3072", "", "RSA-3072"],
    ["rsa-2048@1.2.840.113549.1.1.1", "2048", "RSA-2048"],
    ["RSA/ECB/PKCS1Padding", "", "RSA"],
    ["sha256WithRSAEncryption", "", "RSA"],
    ["sha1-with-rsa-signature", "", "RSA"],
    ["rsaEncryption", "", "RSA"],
    ["rsa_pss_rsae_sha256", "", "RSA"],
    ["SHA256withECDSA", "", "ECDSA"],
    ["ecdsa-with-SHA384", "", "ECDSA"],
    ["ecdsaWithSHA256", "", "ECDSA"],
    ["ecdsa_secp256r1_sha256", "", "ECDSA P-256"],
    ["ECDSA-P256", "", "ECDSA P-256"],
    ["id-ecPublicKey", "", "EC key"],
    ["secp384r1", "", "EC key, P-384"],
    ["ED25519", "", "Ed25519"],
    ["SHA1withDSA", "", "DSA"],
    ["FFDHE-ffdhe3072", "", "DH-3072"],
    ["dhKeyAgreement", "", "DH"],
    ["EC-ElGamal-secp256r1", "", "EC-ElGamal-secp256r1"],
    ["ECDH-brainpoolP160r1", "", "ECDH brainpoolP160r1"],
  ];
  for (const [name, set, label] of cases) {
    const a = identify(name, { parameterSetIdentifier: set });
    assert.equal(a.label, label, name);
    assert.equal(assess(a).shor, true, `${name} is broken by Shor's algorithm`);
    assert.ok(["replace", "not-approved"].includes(assess(a).status), `${name} must be replaced`);
  }
  assert.equal(status("ECDH-brainpoolP160r1"), "not-approved"); // 160 bits
  const same = { sha256: "SHA-256", "SHA2-256": "SHA-256", hmacWithSHA256: "HMAC-SHA-256", HmacSHA1: "HMAC-SHA-1", "aes128-GCM": "AES-128", "id-alg-ml-kem-768": "ML-KEM-768", "id-ml-dsa-87": "ML-DSA-87", MLKEM1024: "ML-KEM-1024" };
  for (const [name, label] of Object.entries(same)) assert.equal(identify(name).label, label, name);
  assert.equal(status("ML-DSA-65-RSA-PSS-3072-SHA-512"), "until2030"); // composite signature
  assert.equal(status("PBKDF2WithHmacSHA256"), "check");
});

test("the hash inside a signature name is judged too", () => {
  const get = (r, l) => r.findings.find((f) => f.algorithm.label === l)?.status;
  const r = analyse(bom(alg("a", "SHA1withRSA", {}, [["src/Sign.java", 9, "getInstance"]])));
  assert.deepEqual([get(r, "RSA"), get(r, "SHA-1"), r.guessedPlaces.length], ["replace", "not-approved", 0]);
});

test("keys count even when no algorithm is linked", () => {
  const key = (ref, name, props) => ({ type: "cryptographic-asset", "bom-ref": ref, name, cryptoProperties: { assetType: "related-crypto-material", relatedCryptoMaterialProperties: { type: "private-key", ...props } }, evidence: { occurrences: [{ location: `etc/${ref}.pem`, line: 1 }] } });
  const r = analyse(bom(key("a", "RSA-4096-Revoked-CA-Key", { size: 4096 }), key("b", "private-key@7f3a", {}), key("c", "private-key@91bc", { algorithmRef: "alg" }), alg("alg", "EC-secp256r1", { curve: "secp256r1" }, [])));
  assert.deepEqual(r.findings.map((f) => [f.algorithm.label, f.status, f.places.map((p) => p.path).join()]), [
    ["EC key, P-256", "replace", "etc/c.pem"],
    ["RSA-4096", "replace", "etc/a.pem"],
    ["Key, algorithm not given", "check", "etc/b.pem"],
  ]);
});

test("assets nested inside other components are found", () => {
  const r = analyse(parseCbom({ bomFormat: "CycloneDX", components: [{ type: "application", name: "app", components: [alg("a", "RSA-2048")] }] }));
  assert.deepEqual(r.findings.map((f) => f.algorithm.label), ["RSA-2048"]);
});

test("signature and key-exchange uses get the matching replacement", () => {
  const target = (n, p) => assess(identify(n, p)).target;
  assert.equal(target("x25519"), "ML-KEM-1024");
  assert.equal(target("ECDSA"), "ML-DSA-87");
  assert.equal(target("RSA-OAEP", { algorithmFamily: "RSAES-OAEP" }), "ML-KEM-1024");
  assert.equal(target("RSA-PSS", { algorithmFamily: "RSASSA-PSS" }), "ML-DSA-87");
  assert.match(target("RSA-2048"), /ML-KEM-1024.*ML-DSA-87/);
});

test("every cited control is in the ISM table", () => {
  const names = ["RSA-2048", "DH-2048", "x25519", "ECDSA", "EC-secp256r1", "EC-brainpoolP256r1", "Ed25519", "ML-KEM-1024", "ML-KEM-768", "ML-KEM-512", "ML-DSA-87", "ML-DSA-44", "Falcon-512", "X25519MLKEM768", "SHA-256", "SHA-1", "SHAKE128", "AES-128", "AES-128-ECB", "RC4"];
  for (const n of names) for (const id of assess(identify(n)).controls) assert.ok(ISM.controls[id], `${n} cites ${id}`);
  for (const n of names) assert.ok(STATUS[status(n)], n);
});

test("an impossible key size is a scanner error, not a finding", () => {
  const f = assess(identify("RSA-96", { parameterSetIdentifier: "96" }));
  assert.equal(f.status, "check");
  // certbot's test data holds a real 256-bit key, so the scanner is not always the one at fault.
  assert.match(f.why, /misread.*test key/);
});

test("one source line reported as several algorithms goes to 'check by hand'", () => {
  const line = [["kex_mlkem.py", 75, "generate"]];
  const r = analyse(bom(alg("a", "x25519", { algorithmFamily: "ECDH" }, [...line, ["kex_curve25519.py", 30, "generate"]]), alg("b", "x448", { algorithmFamily: "ECDH" }, line), alg("c", "Ed25519", { algorithmFamily: "EdDSA" }, line), alg("d", "SHA-512", { algorithmFamily: "SHA-2" }, line)));
  const get = (l) => r.findings.find((f) => f.algorithm.label === l);
  assert.equal(get("X25519").status, "replace"); // also found on a line of its own
  assert.deepEqual(get("X25519").places.map((p) => p.path), ["kex_curve25519.py"]);
  for (const l of ["X448", "Ed25519", "SHA-512"]) assert.deepEqual([get(l).status, get(l).unsure], ["check", true], l);
  assert.deepEqual(r.guessedPlaces, [{ path: "kex_mlkem.py", line: 75, names: ["Ed25519", "X25519", "X448"] }]);
});

test("a guess between ciphers is caught too", () => {
  // authlib: one generate_key() call reported as ChaCha20-Poly1305 and as Fernet's AES-128 and HMAC
  const line = [["jose/_jwe_algorithms.py", 117, "generate_key"]];
  const own = [["jose/_jwe_enc_cryptodome.py", 34, "new"]];
  const r = analyse(bom(alg("a", "ChaCha20-Poly1305", { algorithmFamily: "ChaCha20" }, [...line, ...own]), alg("b", "AES-128-CBC-PKCS7", { algorithmFamily: "AES", parameterSetIdentifier: "128" }, line), alg("c", "SHA-256", { algorithmFamily: "SHA-2" }, line)));
  const get = (l) => r.findings.find((f) => f.algorithm.label === l);
  assert.deepEqual([get("ChaCha20-Poly1305").status, get("ChaCha20-Poly1305").places.length], ["not-approved", 1]);
  for (const l of ["AES-128", "SHA-256"]) assert.equal(get(l).unsure, true, l);
});

test("a config line may list many algorithms without being a guess", () => {
  const line = [["etc/ssl/openssl.cnf", 10, "CipherString"]];
  const r = analyse(bom(alg("a", "AES-128-GCM", { algorithmFamily: "AES", parameterSetIdentifier: "128" }, line), alg("b", "ChaCha20-Poly1305", { algorithmFamily: "ChaCha20" }, line), alg("c", "ECDSA-SHA-256", { algorithmFamily: "ECDSA" }, line), alg("d", "RSA", {}, line)));
  assert.equal(r.guessedPlaces.length, 0);
  assert.ok(r.findings.every((f) => f.status !== "check"));
});

test("X25519 on the same line as ML-KEM may be half of a hybrid", () => {
  // CBOMkit writes the same two components for "Groups = X25519MLKEM768" and "Groups = X25519MLKEM768:X25519"
  const line = [["etc/ssl/openssl.cnf", 8, "system_default_sect:Groups"]];
  const kem = alg("a", "ML-KEM-768", { algorithmFamily: "ML-KEM", parameterSetIdentifier: "768" }, line);
  const get = (r, l) => r.findings.find((f) => f.algorithm.label === l);
  const alone = analyse(bom(kem, alg("b", "x25519", { algorithmFamily: "ECDH", curve: "Curve25519" }, line)));
  assert.equal(get(alone, "ML-KEM-768").status, "until2030");
  assert.equal(get(alone, "X25519").status, "check");
  assert.match(get(alone, "X25519").why, /hybrid/);
  const also = analyse(bom(kem, alg("b", "x25519", { algorithmFamily: "ECDH", curve: "Curve25519" }, [...line, ["vpn/wg.conf", 2, ""]])));
  assert.equal(get(also, "X25519").status, "replace"); // also used somewhere without ML-KEM
});

test("one row per algorithm, whether it was found as a key or as a signature", () => {
  const cert = [["pki/ca.pem", 1, ""]];
  const key = alg("a", "RSA-2048", { parameterSetIdentifier: "2048" }, [...cert, ["pki/key.pem", 1, ""]]);
  const signature = alg("b", "RSA-PKCS1-1.5-SHA-256-2048", { algorithmFamily: "RSASSA-PKCS1", parameterSetIdentifier: "2048" }, cert);
  for (const order of [[key, signature], [signature, key]]) {
    const rows = analyse(bom(...order)).findings.filter((f) => f.shor);
    assert.equal(rows.length, 1);
    assert.match(rows[0].target, /ML-KEM-1024.*ML-DSA-87/);
    assert.deepEqual(rows[0].places.map((p) => p.path).sort(), ["pki/ca.pem", "pki/key.pem"]);
  }
});

test("a certificate holding several algorithms is not treated as a guess", () => {
  const at = [["etc/server.pem", 1, ""]];
  const r = analyse(bom(alg("a", "RSA-2048", { parameterSetIdentifier: "2048" }, at), alg("b", "ECDSA-SHA-256", { algorithmFamily: "ECDSA" }, at)));
  assert.equal(r.guessedPlaces.length, 0);
  assert.deepEqual(r.findings.map((f) => [f.algorithm.label, f.status]), [["ECDSA", "replace"], ["RSA-2048", "replace"], ["SHA-256", "until2030"]]);
});

test("test files are left out unless asked for, and counted", () => {
  for (const p of ["tests/a.py", "src/_internal/tests/x.py", "pkg/testdata/k.pem", "a/foo_test.go", "a/test_foo.py", "web/a.spec.ts", "acme/examples/http01_example.py", "ci/certbot_integration_tests/assets/key.pem", "unit-tests/a.py"]) assert.ok(isTestPath(p), p);
  for (const p of ["src/latest/a.py", "src/contest.py", "attestation/key.py", "src/inspect.py", "contests/a.py", "src/fastest/b.py"]) assert.ok(!isTestPath(p), p);
  const b = bom(alg("a", "RSA-2048", {}, [["tests/a.py", 1, "generate_private_key"]]), alg("b", "AES-256", {}, [["src/a.py", 2, "encrypt"]]));
  assert.deepEqual(analyse(b).findings.map((f) => f.algorithm.label), ["AES-256"]);
  assert.equal(analyse(b).testPlaces, 1);
  assert.equal(analyse(b, { includeTests: true }).findings.length, 2);
});

test("certificates that outlive 2030 are listed", () => {
  const cert = (ref, notValidAfter, sig) => ({
    type: "cryptographic-asset", "bom-ref": ref, name: ref,
    cryptoProperties: { assetType: "certificate", certificateProperties: { subjectName: `CN=${ref}`, notValidAfter, signatureAlgorithmRef: sig } },
    evidence: { occurrences: [{ location: `etc/${ref}.pem` }] },
  });
  const r = analyse(bom(alg("rsa", "RSA-3072", {}, [["etc/x.pem", 1, ""]]), alg("pq", "ML-DSA-87", {}, [["etc/y.pem", 1, ""]]), cert("root", "2034-01-01T00:00:00Z", "rsa"), cert("leaf", "2030-12-31T23:59:59Z", "rsa"), cert("pqroot", "2040-01-01T00:00:00Z", "pq")));
  assert.equal(r.certificates.total, 3);
  assert.deepEqual(r.certificates.late.map((c) => [c.name, c.until, c.algorithms]), [["CN=root", "2034-01-01", ["RSA-3072"]]]);
});

test("public root certificates are left out, a private CA in the same bundle is not", () => {
  const bundle = "etc/ssl/certs/ca-certificates.crt";
  const cert = (ref, line, sig, programs) => ({
    type: "cryptographic-asset", "bom-ref": ref, name: ref,
    properties: [{ name: "cbomkit:trustAnchor", value: "true" }, ...programs.map((value) => ({ name: "cbomkit:rootPrograms", value }))],
    cryptoProperties: { assetType: "certificate", certificateProperties: { subjectName: `CN=${ref}`, notValidAfter: "2040-01-01T00:00:00Z", signatureAlgorithmRef: sig } },
    evidence: { occurrences: [{ location: bundle, line }] },
  });
  const r = analyse(bom(
    alg("r4", "RSA-4096", { parameterSetIdentifier: "4096" }, [[bundle, 1, ""]]),
    alg("r3", "RSA-3072", { parameterSetIdentifier: "3072" }, [[bundle, 40, ""]]),
    cert("Public Root", 1, "r4", ["Mozilla", "Chrome"]),
    cert("Company Root", 40, "r3", []),
  ));
  assert.deepEqual(r.findings.map((f) => f.algorithm.label), ["RSA-3072"]);
  assert.deepEqual(r.certificates.late.map((c) => c.name), ["CN=Company Root"]);
  assert.equal(r.publicCertificates, 1);
});

test("TLS groups in a protocol component are read", () => {
  const r = analyse(bom({ type: "cryptographic-asset", "bom-ref": "t", name: "TLS", cryptoProperties: { assetType: "protocol", protocolProperties: { type: "tls", cipherSuites: [{ tlsGroups: ["X25519MLKEM768", "x25519", "secp256r1", "ffdhe2048"] }] } }, evidence: { occurrences: [{ location: "nginx.conf", line: 3 }] } }));
  assert.deepEqual(r.findings.map((f) => [f.algorithm.label, f.status]), [["DH-2048", "replace"], ["ECDH P-256", "replace"], ["X25519", "replace"], ["X25519MLKEM768", "until2030"]]);
});

test("ranking: long-lived data behind a breakable key exchange goes first, finished systems last", () => {
  const f = (name) => ({ algorithm: identify(name), ...assess(identify(name)), places: [], unsure: false });
  const order = rank([
    { name: "done", answers: { critical: true, longlived: true, slow: true }, findings: [f("ML-KEM-1024")] },
    { name: "signing", answers: { critical: true, slow: true }, findings: [f("ECDSA")] },
    { name: "records", answers: { longlived: true }, findings: [f("x25519")] },
    { name: "wiki", answers: {}, findings: [f("RSA-2048")] },
  ]);
  assert.deepEqual(order.map((s) => s.name), ["records", "signing", "wiki", "done"]);
  assert.equal(order[0].harvest, true);
});

test("a wrong file gives a message, not a stack trace", () => {
  assert.throws(() => parseCbom("not json"), /not JSON/);
  assert.throws(() => parseCbom("{}"), /not a CycloneDX/);
  assert.throws(() => parseCbom('{"bomFormat":"CycloneDX","components":[{"type":"library","name":"x"}]}'), /no cryptographic assets/);
});

test("the bundled samples load", () => {
  const paramiko = parseCbom(read("docs/readiness/samples/paramiko-5.1.0.cbom.json"));
  const p = analyse(paramiko);
  // paramiko/kex_mlkem.py calls MLKEM768PrivateKey.generate(); the scanner lists other algorithms there.
  assert.ok(p.guessedPlaces.some((g) => g.path === "paramiko/kex_mlkem.py"));
  assert.deepEqual(p.findings.filter((f) => f.status === "replace").map((f) => f.algorithm.label).sort(), ["RSA", "X25519"]);

  const org = JSON.parse(read("docs/readiness/samples/example-organisation.json"));
  const counts = { "not-approved": 0, replace: 0, until2030: 0, target: 0, check: 0 };
  for (const s of org.systems) {
    const c = countByStatus(analyse(parseCbom(s.cbom)).findings);
    for (const k of Object.keys(counts)) counts[k] += c[k];
  }
  for (const [k, v] of Object.entries(counts)) if (k !== "check") assert.ok(v > 0, `the example shows ${k}`);
});
