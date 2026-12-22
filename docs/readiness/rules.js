/* Rules that compare a cryptographic bill of materials (CycloneDX CBOM) with the cryptography
   section of ASD's Information security manual (ISM).

   No DOM and no dependencies: the page and the tests (tests/readiness.test.mjs) import this file.
   scripts/check_ism.mjs compares ISM.controls below with ASD's published catalogue. */

// ---------------------------------------------------------------------------
// The ISM release these rules were written against
// ---------------------------------------------------------------------------
// `rev` is the control's own revision number, so a later release that changes a control is noticed.
// Summaries are paraphrased; the wording that counts is ASD's.
export const ISM = {
  release: "2026.12.18",
  source: "https://github.com/AustralianCyberSecurityCentre/ism-oscal/releases/tag/v2026.12.18",
  page: "https://www.cyber.gov.au/ism",
  controls: {
    "ISM-0471": { rev: 9, summary: "Only ASD-approved (or high assurance) algorithms are used." },
    "ISM-0472": { rev: 7, summary: "DH uses a modulus of at least 2048 bits." },
    "ISM-0474": { rev: 7, summary: "ECDH uses a key size of at least 224 bits." },
    "ISM-0475": { rev: 7, summary: "ECDSA uses a key size of at least 224 bits." },
    "ISM-0476": { rev: 8, summary: "RSA uses a modulus of at least 2048 bits." },
    "ISM-0479": { rev: 5, summary: "Block ciphers are not used in ECB mode." },
    "ISM-1446": { rev: 3, summary: "Elliptic curves come from NIST SP 800-186." },
    "ISM-1766": { rev: 1, summary: "SHA-2 has an output of at least 224 bits, preferably SHA-384 or SHA-512." },
    "ISM-1769": { rev: 1, summary: "AES-128, AES-192 or AES-256 is used, preferably AES-256." },
    "ISM-1917": { rev: 3, summary: "New equipment, applications and libraries support ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by 2030." },
    "ISM-1991": { rev: 0, summary: "ML-DSA-65 or ML-DSA-87 is used, preferably ML-DSA-87." },
    "ISM-1995": { rev: 0, summary: "ML-KEM-768 or ML-KEM-1024 is used, preferably ML-KEM-1024." },
    "ISM-1996": { rev: 0, summary: "In a hybrid scheme, at least one of the two algorithms is ASD-approved." },
    "ISM-2073": { rev: 0, summary: "A post-quantum transition plan is developed, implemented and maintained." },
    "ISM-2083": { rev: 0, summary: "A CBOM is produced and made available to consumers of software." },
  },
};

// Ordered from most to least urgent.
export const STATUS = {
  "not-approved": { label: "Not approved today", icon: "crit" },
  replace: { label: "Quantum-vulnerable, approved until 2030", icon: "crit" },
  until2030: { label: "Approved until 2030", icon: "warn" },
  target: { label: "Meets the 2030 target", icon: "good" },
  check: { label: "Check by hand", icon: "ask" },
};
export const STATUS_ORDER = Object.keys(STATUS);

const TARGET = {
  exchange: "ML-KEM-1024",
  signature: "ML-DSA-87",
  either: "ML-KEM-1024 for key exchange, ML-DSA-87 for signatures",
  hash: "SHA-384 or SHA-512",
  cipher: "AES-256",
};

// ---------------------------------------------------------------------------
// Which algorithm is this component?
// ---------------------------------------------------------------------------
// NIST SP 800-186 curves by the names scanners use, with the key size ISM's minimum refers to.
const CURVES = [
  [/(secp|nist\/?p-?|^p-?|prime)(224|256|384|521)(r1|v1)?$/i, (m) => ({ curve: `P-${m[2]}`, bits: Number(m[2]) })],
  [/^(other\/)?curve25519$|^x25519$/i, () => ({ curve: "Curve25519", bits: 252 })],
  [/^(other\/)?curve448$|^x448$/i, () => ({ curve: "Curve448", bits: 446 })],
  [/(secp|nist\/?p-?|^p-?|prime)192(r1|v1)?$/i, () => ({ curve: "P-192", bits: 192 })],
];
export function curveOf(...names) {
  for (const n of names) {
    if (!n) continue;
    for (const [re, make] of CURVES) {
      const m = String(n).match(re);
      if (m) return make(m);
    }
  }
  const raw = names.find(Boolean);
  return raw ? { curve: String(raw).replace(/^[a-z]+\//i, ""), bits: null, unknown: true } : { curve: null, bits: null };
}
const num = (v) => (/^\d+$/.test(String(v ?? "")) ? Number(v) : null);

/** Name + CycloneDX algorithmProperties -> { family, label, use, bits, ... }. */
export function identify(name = "", props = {}) {
  const n = String(name).trim();
  const fam = props.algorithmFamily || "";
  const set = props.parameterSetIdentifier;
  const has = (re) => re.test(n) || re.test(fam);

  // Hybrids first: their names contain the names of both halves.
  const hybrid =
    n.match(/^(X25519|SecP256r1|SecP384r1)_?ML-?KEM-?(512|768|1024)$/i) ||
    n.match(/^ML-?KEM-?(512|768|1024)(x25519|nistp256|nistp384)/i) ||
    (/^X-?Wing$/i.test(n) ? ["", "", "768"] : null);
  if (hybrid) {
    const kem = hybrid.slice(1).find((x) => /^(512|768|1024)$/.test(x));
    return { family: "hybrid", label: n, use: "exchange", kem: Number(kem) };
  }

  if (has(/^(ML-?KEM|Kyber)/i)) {
    const k = num(set) ?? num((n.match(/(512|768|1024)/) || [])[1]);
    const draft = /kyber/i.test(n);
    return { family: draft ? "Kyber" : "ML-KEM", label: k && !draft ? `ML-KEM-${k}` : n, use: "exchange", set: k };
  }
  if (has(/^(Hash)?ML-?DSA|^Dilithium/i)) {
    const k = num(set) ?? num((n.match(/DSA-?(44|65|87)/i) || [])[1]);
    const draft = /dilithium/i.test(n);
    return { family: draft ? "Dilithium" : "ML-DSA", label: k && !draft ? `ML-DSA-${k}` : n, use: "signature", set: k };
  }
  if (has(/^(Hash)?SLH-?DSA|^SPHINCS|^(LMS|HSS|XMSS)|^(Falcon|FN-?DSA|MAYO)/i)) return { family: "other-pq", label: n, use: "signature" };
  if (has(/^(HQC|BIKE|FrodoKEM|NTRU|sntrup|Classic[- ]?McEliece)/i)) return { family: "other-pq", label: n, use: "exchange" };

  if (has(/^HMAC/i)) {
    const inner = identify(n.replace(/^HMAC[-_ ]?/i, "") || "unknown");
    if (inner.family === "SHA-2" || inner.family === "weak-hash") return { ...inner, label: n, mac: true };
    return { family: "unassessed", label: n, use: "hash" };
  }
  if (has(/^RSA/i)) {
    const bits = num(set) ?? num((n.match(/^RSA[-_ ]?(\d{2,5})$/i) || [])[1]);
    const use = /RSASSA|PSS|PKCS1-1\.5-SHA/i.test(`${fam} ${n}`) ? "signature" : /RSAES|OAEP/i.test(`${fam} ${n}`) ? "exchange" : "either";
    return { family: "RSA", label: bits ? `RSA-${bits}` : "RSA", use, bits };
  }
  if (has(/^ECDSA/i)) {
    const c = curveOf(props.curve, props.ellipticCurve, (n.match(/^ECDSA-(P-?\d+|secp\w+)/i) || [])[1]);
    return { family: "ECDSA", label: c.curve ? `ECDSA ${c.curve}` : "ECDSA", use: "signature", ...c };
  }
  if (has(/^(EdDSA|Ed25519|Ed448)/i)) return { family: "EdDSA", label: /^Ed\d/i.test(n) ? n : "EdDSA", use: "signature" };
  if (/^X(25519|448)$/i.test(n)) return { family: "ECDH", label: n.toUpperCase(), use: "exchange", ...curveOf(n) };
  if (has(/^(ECDHE?|XDH|ECIES|ECMQV|MQV)/i)) {
    const c = curveOf(props.curve, props.ellipticCurve, (n.match(/^ECDHE?-(P-?\d+|secp\w+)/i) || [])[1]);
    return { family: "ECDH", label: c.curve ? `ECDH ${c.curve}` : n, use: "exchange", ...c };
  }
  if (/^EC(-|$)/i.test(n)) {
    const c = curveOf(props.curve, props.ellipticCurve, n.replace(/^EC-?/i, ""));
    return { family: "EC", label: c.curve ? `EC key, ${c.curve}` : "EC key", use: "either", ...c };
  }
  if (has(/^(FFDH|DHE?|Diffie-?Hellman|ffdhe\d+|modp\d+)(-|\d|$)/i)) {
    const bits = num(set) ?? num((n.match(/(\d{3,5})/) || [])[1]);
    return { family: "DH", label: bits ? `DH-${bits}` : "DH", use: "exchange", bits };
  }
  if (has(/^DSA(-|$)/i)) return { family: "legacy-asym", label: n, use: "signature" };
  if (has(/^(ElGamal|SM2)/i)) return { family: "legacy-asym", label: n, use: "either" };

  if (has(/^(3DES|DES|TripleDES|RC2|RC4|Blowfish|ChaCha20|Poly1305|Camellia|SM4|CAST5|IDEA|Salsa20)/i)) return { family: "other-cipher", label: n, use: "cipher" };
  if (has(/^AES/i)) {
    const bits = num(set) ?? num((n.match(/AES[-_]?(128|192|256)/i) || [])[1]);
    const ecb = /^ecb$/i.test(props.mode || "") || /(^|[-_/])ECB([-_/]|$)/i.test(n);
    return { family: "AES", label: bits ? `AES-${bits}${ecb ? "-ECB" : ""}` : `AES${ecb ? "-ECB" : ""}`, use: "cipher", bits, ecb };
  }
  if (has(/^(MD2|MD4|MD5|SHA-?1|RIPEMD|Whirlpool|SM3|BLAKE)/i) && !/^SHA-?1\d/i.test(n)) return { family: "weak-hash", label: n, use: "hash" };
  if (has(/^(SHA-?3|SHAKE|Keccak)/i) && !/^SHA-?384/i.test(n)) return { family: "SHA-3", label: n, use: "hash" };
  if (has(/^SHA-?(2|224|256|384|512)/i)) {
    // SHA-512/256 has a 256-bit output: the number after the slash is the one that counts.
    const bits = num((n.match(/SHA-?512\/(224|256)/i) || [])[1]) ?? num((n.match(/SHA-?(224|256|384|512)/i) || [])[1]) ?? num(set);
    return { family: "SHA-2", label: /^SHA-?\d{3}/i.test(n) ? n : bits ? `SHA-${bits}` : "SHA-2", use: "hash", bits };
  }
  return { family: "unassessed", label: n || "Unnamed component", use: "other" };
}

// ---------------------------------------------------------------------------
// What does the ISM say about it?
// ---------------------------------------------------------------------------
// Minimums are the ones for non-classified to PROTECTED data; SECRET and TOP SECRET have stricter ones.
const verdict = (status, why, controls, extra = {}) => ({ status, why, controls, shor: false, ...extra });
const UNTIL = "ASD will not approve it beyond 2030.";

export function assess(a) {
  const target = TARGET[a.use] || null;
  const broken = { shor: true, target };
  switch (a.family) {
    case "RSA":
      if (a.bits !== null && a.bits < 512) return verdict("check", `${a.bits} bits is far too small for a real RSA key. Either the scanner misread the code or this is a test key, so look at the file.`, ["ISM-0476"], broken);
      if (a.bits !== null && a.bits < 2048) return verdict("not-approved", `Below the 2048-bit minimum, and broken by Shor's algorithm.`, ["ISM-0476"], broken);
      return verdict("replace", `Broken by Shor's algorithm. ${UNTIL}${a.bits === null ? " The scan gives no key size, so today's 2048-bit minimum is unchecked." : ""}`, ["ISM-0476"], broken);
    case "DH":
      if (a.bits !== null && a.bits < 2048) return verdict("not-approved", "Below the 2048-bit minimum, and broken by Shor's algorithm.", ["ISM-0472"], broken);
      return verdict("replace", `Broken by Shor's algorithm. ${UNTIL}${a.bits === null ? " The scan gives no group size, so today's 2048-bit minimum is unchecked." : ""}`, ["ISM-0472"], broken);
    case "ECDH":
    case "ECDSA":
    case "EC": {
      const ids = a.family === "ECDH" ? ["ISM-0474"] : a.family === "ECDSA" ? ["ISM-0475"] : ["ISM-0474", "ISM-0475"];
      if (a.bits && a.bits < 224) return verdict("not-approved", "Below the 224-bit minimum, and broken by Shor's algorithm.", ids, broken);
      if (a.unknown) return verdict("replace", `Broken by Shor's algorithm. ${UNTIL} Check that the curve ${a.curve} is one NIST SP 800-186 recommends.`, [...ids, "ISM-1446"], broken);
      return verdict("replace", `Broken by Shor's algorithm. ${UNTIL}`, ids, broken);
    }
    case "EdDSA":
      return verdict("not-approved", "Not on ASD's list of approved algorithms (ECDSA is), and broken by Shor's algorithm.", ["ISM-0471"], broken);
    case "legacy-asym":
      return verdict("not-approved", "Not on ASD's list of approved algorithms, and broken by Shor's algorithm.", ["ISM-0471"], broken);

    case "ML-KEM":
      if (a.set === 1024) return verdict("target", "The parameter set ASD wants supported by 2030.", ["ISM-1995", "ISM-1917"]);
      if (a.set === 768) return verdict("until2030", `Safe against known quantum attacks, but ${UNTIL}`, ["ISM-1995", "ISM-1917"], { target: "ML-KEM-1024" });
      if (a.set === 512) return verdict("not-approved", "Post-quantum, but ASD approves only ML-KEM-768 and ML-KEM-1024.", ["ISM-1995"], { target: "ML-KEM-1024" });
      return verdict("check", "The scan does not say which parameter set. Only ML-KEM-1024 stays approved beyond 2030.", ["ISM-1995"], { target: "ML-KEM-1024" });
    case "ML-DSA":
      if (a.set === 87) return verdict("target", "The parameter set ASD wants supported by 2030.", ["ISM-1991", "ISM-1917"]);
      if (a.set === 65) return verdict("until2030", `Safe against known quantum attacks, but ${UNTIL}`, ["ISM-1991", "ISM-1917"], { target: "ML-DSA-87" });
      if (a.set === 44) return verdict("not-approved", "Post-quantum, but ASD approves only ML-DSA-65 and ML-DSA-87.", ["ISM-1991"], { target: "ML-DSA-87" });
      return verdict("check", "The scan does not say which parameter set. Only ML-DSA-87 stays approved beyond 2030.", ["ISM-1991"], { target: "ML-DSA-87" });
    case "Kyber":
    case "Dilithium":
      return verdict("not-approved", "A draft version from before the NIST standard; it does not interoperate with the final algorithm.", ["ISM-0471"], { target });
    case "other-pq":
      return verdict("not-approved", "Post-quantum, but not on ASD's list of approved algorithms.", ["ISM-0471"], { target });
    case "hybrid":
      if (a.kem === 1024) return verdict("target", "Uses ML-KEM-1024. ASD allows hybrids but does not recommend them, so plan for ML-KEM-1024 alone.", ["ISM-1996", "ISM-1995"]);
      if (a.kem === 768) return verdict("until2030", "Protected by ML-KEM-768, which ASD will not approve beyond 2030. ASD allows hybrids but does not recommend them.", ["ISM-1996", "ISM-1995"], { target: "ML-KEM-1024" });
      return verdict("check", "ML-KEM-512 is not approved; whether the hybrid is allowed depends on its classical half.", ["ISM-1996", "ISM-1995"], { target: "ML-KEM-1024" });

    case "SHA-2":
      if (a.bits === null) return verdict("check", "The scan does not say which output size.", ["ISM-1766"], { target });
      if (a.bits >= 384) return verdict("target", "One of the hash sizes ASD wants supported by 2030.", ["ISM-1766", "ISM-1917"]);
      return verdict("until2030", `Not threatened by quantum computers, but ${UNTIL}`, ["ISM-1766", "ISM-1917"], { target });
    case "SHA-3":
      return verdict("check", "ASD approves SHA-3 only inside ML-KEM and ML-DSA. Anywhere else, use SHA-2.", ["ISM-0471"], { target });
    case "weak-hash":
      return verdict("not-approved", "Not on ASD's list of approved algorithms; SHA-2 is the only general-purpose hash.", ["ISM-0471"], { target });
    case "AES":
      if (a.ecb) return verdict("not-approved", "ECB mode shows patterns in the data.", ["ISM-0479"], { target: "AES-256 in another mode, such as GCM" });
      if (a.bits === null) return verdict("check", "The scan does not say which key size.", ["ISM-1769"], { target });
      if (a.bits === 256) return verdict("target", "The key size ASD wants supported by 2030.", ["ISM-1769", "ISM-1917"]);
      return verdict("until2030", `Not broken by quantum computers, but ${UNTIL}`, ["ISM-1769", "ISM-1917"], { target });
    case "other-cipher":
      return verdict("not-approved", "Not on ASD's list of approved algorithms; AES is the only approved symmetric cipher.", ["ISM-0471"], { target });
    default:
      return verdict("check", "These rules do not cover this component.", []);
  }
}

// ---------------------------------------------------------------------------
// From a CBOM to a list of findings
// ---------------------------------------------------------------------------
const TEST_PATH = /(^|[/\\])((?:[\w.-]*[_-])?tests?|testing|testdata|testsuite|__tests__|specs?|fixtures?|examples?|samples?)([/\\]|$)|(^|[/\\])(test_[^/\\]*|[^/\\]*[._-](test|spec))\.[a-z]+$/i;
export const isTestPath = (p) => TEST_PATH.test(p || "");

const ASYM = new Set(["RSA", "DH", "ECDH", "ECDSA", "EC", "EdDSA", "legacy-asym", "ML-KEM", "ML-DSA", "hybrid", "other-pq"]);
const SOURCE_FILE = /\.(py|java|kt|scala|cs|go|c|cc|cpp|h|hpp|rs|js|mjs|ts|rb|php|swift)$/i;

function occurrences(c) {
  return (c.evidence?.occurrences || []).map((o) => ({ path: o.location || "", line: o.line ?? null, context: o.additionalContext || "" }));
}
const placeKey = (o) => `${o.path}\u0000${o.line ?? ""}`;
// Operating systems and container images ship over a hundred public root certificates. The
// authorities behind them will replace them, so they say nothing about the scanned system. CBOMkit
// marks the ones in a root programme; a company's own CA in the same bundle has no such mark.
const isPublicCa = (c) => (c.properties || []).some((p) => p.name === "cbomkit:rootPrograms" || p.name === "cbomkit:intermediatePrograms");

/** Throws with a message a person can act on when the file is not a usable CBOM. */
export function parseCbom(text) {
  let bom;
  try {
    bom = typeof text === "string" ? JSON.parse(text) : text;
  } catch {
    throw new Error("This file is not JSON. Export the CBOM as CycloneDX JSON.");
  }
  if (!bom || bom.bomFormat !== "CycloneDX") throw new Error("This JSON is not a CycloneDX file (bomFormat is missing).");
  const crypto = (bom.components || []).filter((c) => c && c.cryptoProperties);
  if (!crypto.length) throw new Error("This CycloneDX file lists no cryptographic assets. Scan with a CBOM tool, such as CBOMkit.");
  return bom;
}

/** One finding per algorithm: { algorithm, status, why, controls, target, shor, places, unsure }. */
export function analyse(bom, { includeTests = false } = {}) {
  const comps = (bom.components || []).filter((c) => c && c.cryptoProperties);
  const byRef = new Map(comps.map((c) => [c["bom-ref"], c]));
  const publicCas = comps.filter((c) => c.cryptoProperties.certificateProperties && isPublicCa(c));
  const publicPlaces = new Set(publicCas.flatMap(occurrences).map(placeKey));

  const assets = [];
  const add = (name, props, found) => {
    const places = found.filter((o) => !publicPlaces.has(placeKey(o)));
    if (places.length || !found.length) assets.push({ algorithm: identify(name, props), places });
  };
  for (const c of comps) {
    const cp = c.cryptoProperties;
    if (cp.assetType === "algorithm") add(c.name, cp.algorithmProperties || {}, occurrences(c));
    else if (cp.assetType === "protocol") {
      // The TLS groups are the only place a hybrid key exchange shows up by name.
      const groups = new Set((cp.protocolProperties?.cipherSuites || []).flatMap((s) => s.tlsGroups || []));
      for (const g of groups) add(g, {}, occurrences(c));
    }
  }

  // What is reported at each place? Two things there change how far a result can be trusted.
  const at = new Map();
  for (const { algorithm: a, places } of assets) {
    for (const o of places) {
      const k = placeKey(o);
      if (!at.has(k)) at.set(k, { code: false, asym: new Set(), ciphers: new Map(), kem: null, hybrid: false });
      const p = at.get(k);
      p.code ||= SOURCE_FILE.test(o.path) && /^[A-Za-z_]\w*$/.test(o.context);
      if (ASYM.has(a.family)) p.asym.add(a.label);
      if (a.family === "AES" || a.family === "other-cipher") p.ciphers.set(a.label, a.family);
      if (a.family === "ML-KEM") p.kem = a.label;
      if (a.family === "hybrid") p.hybrid = true;
    }
  }
  // 1. One call in source code cannot be X25519 and Ed448 at once, nor AES and ChaCha20: the scanner
  //    went by a method name such as generate(). Certificates and config files do put several
  //    algorithms in one place, so only calls count.
  const guessed = new Map();
  for (const [k, p] of at) {
    if (!p.code) continue;
    const names = [...(p.asym.size > 1 ? p.asym : []), ...(new Set(p.ciphers.values()).size > 1 ? p.ciphers.keys() : [])];
    if (names.length) guessed.set(k, names);
  }
  // 2. CBOMkit splits the TLS group X25519MLKEM768 into X25519 and ML-KEM-768, exactly as if both were
  //    offered separately. The classical half is protected by the other one; X25519 alone is not.
  const maybeHalf = (a, o) => {
    const p = at.get(placeKey(o));
    return a.family === "ECDH" && Boolean(p.kem) && !p.hybrid && !p.code;
  };

  const findings = new Map();
  let testPlaces = 0;
  for (const { algorithm, places } of assets) {
    const kept = [];
    for (const o of places) {
      const test = isTestPath(o.path);
      if (test) testPlaces += 1;
      if (!test || includeTests) kept.push({ ...o, test, guessed: guessed.has(placeKey(o)), half: maybeHalf(algorithm, o) });
    }
    if (places.length && !kept.length) continue; // only in tests
    const f = findings.get(algorithm.label);
    if (!f) findings.set(algorithm.label, { algorithm: { ...algorithm }, places: kept });
    else {
      if (f.algorithm.use !== algorithm.use) f.algorithm.use = "either"; // say, a key and a signature made with it
      f.places.push(...kept);
    }
  }

  const out = [...findings.values()].map(({ algorithm, places }) => {
    const f = { algorithm, ...assess(algorithm), places: [...new Map(places.map((p) => [placeKey(p), p])).values()], unsure: false };
    const sure = f.places.filter((p) => !p.guessed);
    if (f.places.length && !sure.length) {
      return { ...f, status: "check", unsure: true, why: "The scanner reports several different algorithms for the same line, so it is guessing. Read the source." };
    }
    if (sure.length && sure.every((p) => p.half)) {
      const kem = at.get(placeKey(sure[0])).kem;
      return { ...f, places: sure, status: "check", controls: ["ISM-1996"], target: null, why: `Listed together with ${kem}, so it may only be the classical half of a hybrid, which is allowed. Check whether it is also offered on its own.` };
    }
    return { ...f, places: sure };
  });
  out.sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) || Number(b.shor) - Number(a.shor) || b.places.length - a.places.length || a.algorithm.label.localeCompare(b.algorithm.label));

  const guessedPlaces = [...guessed]
    .map(([k, names]) => ({ path: k.split("\u0000")[0], line: num(k.split("\u0000")[1]), names: names.sort() }))
    .filter((g) => includeTests || !isTestPath(g.path));

  return { findings: out, guessedPlaces, testPlaces, publicCertificates: publicCas.length, certificates: certificates(comps, byRef, includeTests) };
}

/** Certificates that are still valid after 2030 and signed or keyed with an algorithm Shor breaks. */
function certificates(comps, byRef, includeTests) {
  const algorithmOf = (ref) => {
    const c = byRef.get(ref);
    if (!c) return null;
    const m = c.cryptoProperties.relatedCryptoMaterialProperties;
    if (m) return m.algorithmRef ? algorithmOf(m.algorithmRef) : null;
    return identify(c.name, c.cryptoProperties.algorithmProperties || {});
  };
  const late = [];
  let total = 0;
  for (const c of comps) {
    const p = c.cryptoProperties.certificateProperties;
    if (!p || isPublicCa(c)) continue;
    const places = occurrences(c).filter((o) => includeTests || !isTestPath(o.path));
    if (!places.length && occurrences(c).length) continue;
    total += 1;
    const end = p.notValidAfter ? new Date(p.notValidAfter) : null;
    if (!end || Number.isNaN(end.getTime()) || end.getUTCFullYear() <= 2030) continue;
    const algs = [algorithmOf(p.signatureAlgorithmRef), algorithmOf(p.subjectPublicKeyRef)].filter(Boolean);
    const weak = algs.filter((a) => assess(a).shor);
    if (weak.length) late.push({ name: p.subjectName || c.name, until: end.toISOString().slice(0, 10), algorithms: [...new Set(weak.map((a) => a.label))], places });
  }
  return { total, late };
}

export function countByStatus(findings) {
  const counts = Object.fromEntries(STATUS_ORDER.map((s) => [s, 0]));
  for (const f of findings) counts[f.status] += 1;
  return counts;
}

// ---------------------------------------------------------------------------
// Which system first?
// ---------------------------------------------------------------------------
// ASD says to start with critical systems, sensitive or long-lived data, and systems that are slow
// to change. A scan cannot know any of that, so a person answers the three questions.
export const QUESTIONS = [
  { id: "critical", label: "Critical to the organisation", reason: "it is critical" },
  { id: "longlived", label: "Data must stay secret beyond 2030", reason: "its data must stay secret beyond 2030" },
  { id: "slow", label: "Hard or slow to update", reason: "it is slow to update" },
];

/** systems: [{ name, answers: {critical, longlived, slow}, findings }] -> same objects, ranked. */
export function rank(systems) {
  const scored = systems.map((s) => {
    const sure = s.findings.filter((f) => !f.unsure);
    const broken = sure.filter((f) => f.shor && f.status !== "check");
    const exchange = broken.filter((f) => f.algorithm.use !== "signature");
    const today = sure.filter((f) => f.status === "not-approved");
    const work = sure.filter((f) => ["not-approved", "replace", "until2030"].includes(f.status));
    const yes = QUESTIONS.filter((q) => s.answers?.[q.id]);
    // Recorded traffic can be decrypted later, so long-lived data behind a breakable key exchange
    // is already exposed. Signatures only have to hold until they are checked.
    const harvest = Boolean(s.answers?.longlived) && exchange.length > 0;
    return { ...s, broken, exchange, today, work, yes, harvest };
  });
  const key = (s) => [s.work.length ? 1 : 0, s.broken.length ? 1 : 0, s.harvest ? 1 : 0, s.yes.length, s.today.length, s.broken.length];
  scored.sort((a, b) => {
    const ka = key(a);
    const kb = key(b);
    for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return kb[i] - ka[i];
    return a.name.localeCompare(b.name);
  });
  return scored;
}
