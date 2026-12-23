#!/usr/bin/env node
/*
 * Are the readiness rules still written against the current ISM?
 *
 * Downloads ASD's machine-readable ISM (OSCAL) and compares every control the rules cite with its
 * revision there. Also checks the sentences the 2030 dates come from, which are guidance text
 * around the controls and have no revision number, and what the main page says the ISM prefers.
 *
 *     node scripts/check_ism.mjs             # the release the rules were written against
 *     node scripts/check_ism.mjs --latest    # ASD's newest release: what would need a second look?
 */
import { ISM } from "../docs/readiness/rules.js";

const REPO = "AustralianCyberSecurityCentre/ism-oscal";
const get = async (url) => {
  const res = await fetch(url, { headers: { "User-Agent": "pqc-benchmark" } });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
};

const tag = process.argv.includes("--latest")
  ? (await get(`https://api.github.com/repos/${REPO}/releases/latest`)).tag_name
  : `v${ISM.release}`;
const { catalog } = await get(`https://raw.githubusercontent.com/${REPO}/${tag}/ISM_catalog.json`);

const controls = new Map();
let guidance = "";
const prose = (parts = []) => parts.map((p) => `${p.prose ?? ""}\n${prose(p.parts)}`).join("\n");
(function walk(node, inside) {
  for (const c of node.controls ?? []) {
    controls.set(c.id.toUpperCase(), { rev: Number(c.props?.find((p) => p.name === "revision")?.value), text: prose(c.parts) });
    walk(c, inside);
  }
  for (const g of node.groups ?? []) {
    const here = inside || g.title === "Cryptographic algorithms";
    if (here) guidance += prose(g.parts);
    walk(g, here);
  }
})(catalog, false);

// [text the rules rely on, the rule it supports]
const SENTENCES = [
  ...["DH", "ECDH", "ECDSA", "RSA", "ML-DSA-65", "ML-KEM-768", "SHA-224 and SHA-256", "AES-128 and AES-192"].map((a) => `${a} will not be approved beyond 2030`),
  "The use of ML-KEM-768 and ML-KEM-1024 is approved",
  "The use of ML-DSA-65 and ML-DSA-87 is approved",
  "The use of post-quantum traditional hybrid schemes is not recommended; however, it is not prohibited",
  "The only approved symmetric cryptographic algorithm is Advanced Encryption Standard",
  "approved exclusively for use within ML-DSA and ML-KEM",
];

// [control that the main page cites, the words it relies on]
const CITED = [
  ["ISM-1761", "When using ECDH for agreeing on encryption session keys, NIST P-256, P-384 or P-521 curves are used, preferably the NIST P-384 curve"],
  ["ISM-1763", "When using ECDSA for digital signatures, NIST P-256, P-384 or P-521 curves are used, preferably the NIST P-384 curve"],
];

const problems = [];
for (const [id, { rev }] of Object.entries(ISM.controls)) {
  if (!controls.has(id)) problems.push(`${id} is no longer in the ISM`);
  else if (controls.get(id).rev !== rev) problems.push(`${id} is at revision ${controls.get(id).rev}; the rules were written against ${rev}`);
}
for (const s of SENTENCES) if (!guidance.includes(s)) problems.push(`Guidance no longer says: "${s}"`);
for (const [id, s] of CITED) if (!controls.get(id)?.text.includes(s)) problems.push(`${id} no longer says: "${s}"`);

console.log(`ISM ${catalog.metadata.version}: ${Object.keys(ISM.controls).length + CITED.length} controls and ${SENTENCES.length} sentences checked`);
if (problems.length) {
  console.error(problems.map((p) => `  - ${p}`).join("\n"));
  process.exit(1);
}
console.log("All as the rules expect.");
