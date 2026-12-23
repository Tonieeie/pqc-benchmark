#!/usr/bin/env node
/*
 * Which well-known Australian websites already use post-quantum key exchange?
 *
 * For each site this opens one TLS 1.3 connection that offers ONLY the hybrid
 * group X25519MLKEM768 (X25519 + ML-KEM-768, what Chrome, Edge and Firefox send
 * by default). If the handshake succeeds, the server negotiated it. Another
 * connection offers ONLY ML-KEM-1024, alone or paired with P-384: the size that
 * the Australian Information security manual asks new products to support by 2030.
 * An ordinary connection sends one HEAD request, to follow redirects to the host
 * a visitor actually ends up on and to read the response headers that reveal the
 * hosting / CDN provider.
 *
 * "No" only means something if this client can say yes, so the ML-KEM-1024 test
 * first has to succeed against Open Quantum Safe's public test server.
 *
 * Needs Node.js built with OpenSSL 3.5 or later (Node 24 is):
 *     node scan/scan_au.mjs                     # writes results/au-scan.json and docs/data/au-scan.json
 *
 * Three handshakes and one HEAD request per site, like a single browser visit.
 */

import tls from "node:tls";
import { promises as dns } from "node:dns";
import { writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SITES = JSON.parse(readFileSync(join(ROOT, "scan", "sites.json"), "utf8"));
const PQ_GROUP = "X25519MLKEM768";
const PQ1024_GROUPS = "SecP384r1MLKEM1024:MLKEM1024"; // RFC 10024, and draft-ietf-tls-mlkem
const CONTROL_HOST = "test.openquantumsafe.org"; // offers each group on a port of its own, listed in assignments.json
const CLASSICAL_GROUPS = "X25519:P-256:P-384";
const TIMEOUT_MS = 10000;
const UA = "pqc-benchmark-scan/1.0 (one-off TLS measurement)";

// Certificates are not verified: this measures key exchange, and a site with an
// incomplete chain (which browsers repair) should not count as unreachable.
// Whether the certificate verified is recorded separately.
function connect(host, groups, minVersion, port = 443) {
  return new Promise((resolve) => {
    const started = Date.now();
    const socket = tls.connect({
      host, port, servername: host, ecdhCurve: groups,
      minVersion, ALPNProtocols: ["http/1.1"], rejectUnauthorized: false,
    });
    const done = (result) => { socket.removeAllListeners(); resolve({ ...result, socket, ms: Date.now() - started }); };
    socket.setTimeout(TIMEOUT_MS, () => { done({ ok: false, error: "timeout" }); socket.destroy(); });
    socket.once("secureConnect", () => done({
      ok: true, protocol: socket.getProtocol(), key: socket.getEphemeralKeyInfo(),
      authorized: socket.authorized, certError: socket.authorizationError ? String(socket.authorizationError) : null,
    }));
    socket.once("error", (e) => done({ ok: false, error: e.code || e.message }));
  });
}

// One HEAD request over an established TLS socket; returns status and headers.
function head(socket, host) {
  return new Promise((resolve) => {
    let buf = "";
    const finish = () => {
      socket.destroy();
      const [statusLine, ...lines] = buf.split("\r\n\r\n")[0].split("\r\n");
      const headers = {};
      for (const l of lines) {
        const i = l.indexOf(":");
        if (i > 0) headers[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
      }
      resolve({ status: Number((statusLine || "").split(" ")[1]) || 0, headers });
    };
    socket.setTimeout(TIMEOUT_MS, finish);
    socket.on("data", (d) => { buf += d.toString("latin1"); if (buf.includes("\r\n\r\n")) finish(); });
    socket.on("end", finish);
    socket.on("error", finish);
    socket.write(`HEAD / HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: ${UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
  });
}

// The ML-KEM-1024 test against a server that is known to offer it, once for each of the two groups.
async function control() {
  const ports = (await (await fetch(`https://${CONTROL_HOST}/assignments.json`, { signal: AbortSignal.timeout(TIMEOUT_MS) })).json()).ecdsap256;
  const results = [];
  for (const group of ["SecP384r1MLKEM1024", "mlkem1024"]) {
    const c = await connect(CONTROL_HOST, PQ1024_GROUPS, "TLSv1.3", ports[group]);
    c.socket.destroy();
    if (!c.ok) throw new Error(`${group} on port ${ports[group]}: ${c.error}`);
    results.push({ host: CONTROL_HOST, port: ports[group], group, ok: true });
  }
  return results;
}

const CNAME_PATTERNS = [
  [/cloudflare\.net$|cloudflare\.com$/, "Cloudflare"],
  [/cloudfront\.net$/, "Amazon CloudFront"],
  [/azurefd\.net$|azureedge\.net$|trafficmanager\.net$|msedge\.net$|t-msedge\.net$/, "Azure Front Door"],
  [/akamaiedge\.net$|edgekey\.net$|edgesuite\.net$|akamai\.net$|akamaized\.net$|akadns\.net$/, "Akamai"],
  [/fastly\.net$|fastlylb\.net$/, "Fastly"],
  [/incapdns\.net$|impervadns\.net$/, "Imperva"],
  [/vercel-dns\.com$/, "Vercel"],
  [/netlify\.(app|com)$/, "Netlify"],
  [/elb\.amazonaws\.com$|awsglobalaccelerator\.com$/, "AWS (load balancer)"],
  [/googlehosted\.com$|ghs\.google|googleusercontent\.com$/, "Google"],
];

async function cnameChain(host) {
  const chain = [];
  let name = host;
  for (let i = 0; i < 6; i++) {
    try {
      const [c] = await dns.resolveCname(name);
      if (!c || chain.includes(c)) break;
      chain.push(c);
      name = c;
    } catch {
      break;
    }
  }
  return chain;
}

function providerFromCname(chain) {
  for (const c of chain) for (const [re, name] of CNAME_PATTERNS) if (re.test(c.toLowerCase())) return name;
  return null;
}

function provider(h) {
  const server = (h.server || "").toLowerCase();
  const via = (h.via || "").toLowerCase();
  if (h["cf-ray"] || server.includes("cloudflare")) return "Cloudflare";
  if (h["x-amz-cf-id"] || via.includes("cloudfront")) return "Amazon CloudFront";
  if (h["x-azure-ref"] || h["x-msedge-ref"] || h["x-fd-int-roxy-purgeid"]) return "Azure Front Door";
  if (server.includes("akamai") || h["akamai-grn"] || h["x-akamai-transformed"] || Object.keys(h).some((k) => k.startsWith("x-akamai"))) return "Akamai";
  if ((h["x-served-by"] || "").includes("cache-") || h["x-fastly-request-id"] || via.includes("varnish") && h["x-served-by"]) return "Fastly";
  if (h["x-vercel-id"]) return "Vercel";
  if (server.includes("netlify")) return "Netlify";
  if (server.includes("google") || server === "gws" || server === "esf") return "Google";
  if (server.includes("imperva") || h["x-iinfo"] || h["x-cdn"] === "Imperva") return "Imperva";
  if (server.includes("awselb") || server.includes("amazons3")) return "AWS (load balancer)";
  if (server) return `Own servers (${h.server.split("/")[0]})`;
  return "Unknown";
}

async function scanSite(site) {
  let host = site.host;
  let status = 0;
  let headers = {};
  const hops = [host];
  // Follow up to 4 redirects to the host a visitor ends up on.
  let tlsVersion = null;
  let certOk = null;
  for (let i = 0; i < 5; i++) {
    const c = await connect(host, CLASSICAL_GROUPS, "TLSv1.2");
    if (!c.ok) {
      c.socket.destroy();
      return { ...site, final_host: host, hops, reachable: false, error: c.error };
    }
    tlsVersion = c.protocol;
    certOk = c.authorized;
    ({ status, headers } = await head(c.socket, host));
    const loc = headers.location;
    if (site.follow !== false && status >= 300 && status < 400 && loc) {
      let next;
      try { next = new URL(loc, `https://${host}/`); } catch { break; }
      if (next.protocol !== "https:" || next.hostname === host) break;
      host = next.hostname;
      hops.push(host);
      continue;
    }
    break;
  }
  const pq = await connect(host, PQ_GROUP, "TLSv1.3");
  pq.socket.destroy();
  const pq1024 = await connect(host, PQ1024_GROUPS, "TLSv1.3");
  pq1024.socket.destroy();
  const cnames = await cnameChain(host);
  return {
    ...site,
    final_host: host,
    hops,
    reachable: true,
    status,
    pq: pq.ok,
    pq_group: pq.ok ? (pq.key && pq.key.name) || PQ_GROUP : null,
    pq_error: pq.ok ? null : pq.error,
    pq1024: pq1024.ok,
    pq1024_error: pq1024.ok ? null : pq1024.error,
    tls_version: tlsVersion,
    cert_verified: certOk,
    provider: providerFromCname(cnames) || provider(headers),
    cname: cnames,
    server_header: headers.server || null,
  };
}

async function main() {
  const controls = await control().catch((e) => {
    console.error(`The ML-KEM-1024 test failed against ${CONTROL_HOST} (${e.message}), so a "no" from a website would prove nothing. Nothing was written.`);
    process.exit(1);
  });
  const results = new Array(SITES.length);
  let next = 0;
  const workers = Array.from({ length: 6 }, async () => {
    while (next < SITES.length) {
      const i = next++;
      results[i] = await scanSite(SITES[i]);
      const r = results[i];
      const mark = !r.reachable ? "unreachable" : r.pq1024 ? "1024" : r.pq ? "PQ  " : "    ";
      console.error(`${mark} ${r.sector.padEnd(14)} ${r.final_host.padEnd(32)} ${r.provider || r.error || ""}`);
    }
  });
  await Promise.all(workers);
  const out = {
    generated_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
    method: `One TLS 1.3 handshake per site offering only ${PQ_GROUP} (pq), and one offering only ML-KEM-1024 as ${PQ1024_GROUPS.replace(":", " or ")} (pq1024); success means the server negotiated it. Host = where the site's redirects end. Provider from response headers.`,
    environment: { node: process.version, openssl: process.versions.openssl, platform: process.platform },
    controls,
    sites: results,
  };
  for (const p of ["results/au-scan.json", "docs/data/au-scan.json"]) {
    mkdirSync(join(ROOT, dirname(p)), { recursive: true });
    writeFileSync(join(ROOT, p), JSON.stringify(out, null, 2) + "\n");
  }
  const ok = results.filter((r) => r.reachable);
  console.error(`\n${ok.filter((r) => r.pq).length} of ${ok.length} reachable sites negotiate ${PQ_GROUP}, ${ok.filter((r) => r.pq1024).length} accept ML-KEM-1024`);
}

main();
