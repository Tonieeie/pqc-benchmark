#!/usr/bin/env node
/*
 * Are the readiness rules still written against the current ISM?
 *
 * Downloads ASD's machine-readable ISM (OSCAL) and compares every control the rules cite with its
 * revision there. Also checks the sentences the 2030 dates come from, which are guidance text
 * around the controls and have no revision number.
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
    controls.set(c.id.toUpperCase(), Number(c.props?.find((p) => p.name === "revision")?.value));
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

const problems = [];
for (const [id, { rev }] of Object.entries(ISM.controls)) {
  if (!controls.has(id)) problems.push(`${id} is no longer in the ISM`);
  else if (controls.get(id) !== rev) problems.push(`${id} is at revision ${controls.get(id)}; the rules were written against ${rev}`);
}
for (const s of SENTENCES) if (!guidance.includes(s)) problems.push(`Guidance no longer says: "${s}"`);

console.log(`ISM ${catalog.metadata.version}: ${Object.keys(ISM.controls).length} controls and ${SENTENCES.length} sentences checked`);
if (problems.length) {
  console.error(problems.map((p) => `  - ${p}`).join("\n"));
  process.exit(1);
}
console.log("All as the rules expect.");
