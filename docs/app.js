"use strict";
/* Post-quantum cryptography, measured — charts drawn as plain SVG from data/results.json.
   No dependencies. Every label comes from the JSON and is inserted with textContent. */

const SVGNS = "http://www.w3.org/2000/svg";
const nf = new Intl.NumberFormat("en-US");
const $ = (sel, root = document) => root.querySelector(sel);

// Which results file to show. Only these keys are accepted from the URL.
const RUNS = {
  main: { file: "data/results.json" },
  "windows-portable-c": { file: "data/windows-portable-c.json", label: "Windows PC, portable C build" },
};
const TLS_FILE = "data/tls.json"; // real handshakes, from tls-demo/handshake.py
const IMPL_FILE = "data/implementations.json"; // the same operations in other libraries, from implementations/compare.py

const GROUP_ORDER = { classical: 0, hybrid: 1, pq: 2 };
const GROUP_LABEL = {
  classical: "Classical (broken by Shor)",
  hybrid: "Hybrid",
  pq: "Post-quantum",
};
// NIST levels compare attack cost, not the underlying hard problem: level 1 means
// any attack costs at least as much as an AES-128 key search, and so on.
const LEVEL_TEXT = { 1: "an AES-128 key search", 2: "a SHA-256 collision search", 3: "an AES-192 key search", 4: "a SHA-384 collision search", 5: "an AES-256 key search" };
const BASELINE = { kem: "X25519", sig: "ECDSA P-256" };
const FEATURED = { kem: "ML-KEM-768", sig: "ML-DSA-65" };
const FEATURED_WHY = { kem: "the parameter set browsers use today", sig: "the middle security level" };

const METRICS = {
  kem: [
    { id: "public_key", label: "Public key", title: "Public key size", get: (r) => r.sizes.public_key },
    { id: "ciphertext", label: "Ciphertext", title: "Ciphertext size", get: (r) => r.sizes.ciphertext },
    { id: "wire", label: "Both", title: "Public key + ciphertext: bytes sent in one exchange", get: (r) => r.sizes.public_key + r.sizes.ciphertext },
    { id: "secret_key", label: "Secret key", title: "Secret key size (never leaves the device)", get: (r) => r.sizes.secret_key },
  ],
  sig: [
    { id: "public_key", label: "Public key", title: "Public key size", get: (r) => r.sizes.public_key },
    { id: "signature", label: "Signature", title: "Signature size", get: (r) => r.sizes.signature },
    { id: "wire", label: "Both", title: "Public key + signature", get: (r) => r.sizes.public_key + r.sizes.signature },
    { id: "secret_key", label: "Secret key", title: "Secret key size (never leaves the device)", get: (r) => r.sizes.secret_key },
  ],
};

const t = (r, op) => r.timings[op].median_us;
const OPS = {
  kem: [
    { id: "keygen", label: "Key generation", title: "Key generation", get: (r) => t(r, "keygen") },
    { id: "encaps", label: "Encapsulate", title: "Encapsulate (sender)", get: (r) => t(r, "encaps") },
    { id: "decaps", label: "Decapsulate", title: "Decapsulate (receiver)", get: (r) => t(r, "decaps") },
    { id: "total", label: "Full exchange", title: "Full key exchange: key generation + encapsulate + decapsulate", get: (r) => t(r, "keygen") + t(r, "encaps") + t(r, "decaps") },
  ],
  sig: [
    { id: "keygen", label: "Key generation", title: "Key generation", get: (r) => t(r, "keygen") },
    { id: "sign", label: "Sign", title: "Sign a 256-byte message", get: (r) => t(r, "sign") },
    { id: "verify", label: "Verify", title: "Verify a signature", get: (r) => t(r, "verify") },
  ],
};

const state = {
  data: null,
  size: { kind: "kem", metric: "public_key", scale: "linear", extra: false },
  speed: { kind: "kem", op: "total", scale: "log", extra: false },
  unit: "kem-pk",
  anat: { kem: "768", sig: "65" },
  tls: { kem: "X25519 + ML-KEM-768", sig: "ML-DSA-65", sct: true },
  tlsData: null,
  hs: { scale: "bytes", pick: "hybrid-mldsa65", time: "rtt" },
};

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------
function fmtBytes(b) {
  if (b >= 100000) return `${nf.format(Math.round(b / 1000))} KB`;
  return `${nf.format(Math.round(b))} B`;
}
function fmtBytesLong(b) {
  return `${nf.format(Math.round(b))} bytes`;
}
function fmtTime(us) {
  if (us < 10) return `${us.toFixed(1)} µs`;
  if (us < 1000) return `${Math.round(us)} µs`;
  if (us < 10000) return `${(us / 1000).toFixed(2)} ms`;
  if (us < 1e6) return `${(us / 1000).toFixed(1)} ms`;
  return `${(us / 1e6).toFixed(2)} s`;
}
function fmtRatio(x) {
  if (x >= 100) return `${nf.format(Math.round(x))}×`;
  if (x >= 10) return `${Math.round(x)}×`;
  if (x >= 1) return `${x.toFixed(1).replace(/\.0$/, "")}×`;
  return `${x.toFixed(2)}×`;
}
function tickBytes(v, hi) {
  if (hi >= 10000) {
    if (v >= 1e6) return `${v / 1e6}M`;
    if (v >= 1000) return `${v / 1000}K`;
  }
  return nf.format(v);
}
function tickTime(v) {
  if (v === 0) return "0";
  return fmtTime(v).replace(/\.0+ /, " ");
}

// ---------------------------------------------------------------------------
// DOM helpers
// ---------------------------------------------------------------------------
function svgEl(tag, attrs = {}, parent) {
  const n = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) n.setAttribute(k, v);
  if (parent) parent.appendChild(n);
  return n;
}
function h(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (v !== undefined && v !== null) n.setAttribute(k, v);
  }
  for (const c of children) if (c !== null && c !== undefined) n.append(c);
  return n;
}
function svgText(parent, x, y, str, cls, anchor = "start") {
  const n = svgEl("text", { x, y, class: cls, "text-anchor": anchor }, parent);
  n.textContent = str;
  return n;
}

// ---------------------------------------------------------------------------
// Tooltip (one for the page; also shown on keyboard focus)
// ---------------------------------------------------------------------------
const tip = $("#tooltip");
function placeTip(x, y) {
  const r = tip.getBoundingClientRect();
  let left = x + 14;
  let top = y + 14;
  if (left + r.width > innerWidth - 8) left = x - r.width - 14;
  if (top + r.height > innerHeight - 8) top = y - r.height - 14;
  tip.style.left = `${Math.max(8, left)}px`;
  tip.style.top = `${Math.max(8, top)}px`;
}
function tipNodes({ value, name, keyClass, lines = [] }) {
  const out = [h("div", { class: "tt-value", text: value })];
  const nameRow = h("div", { class: "tt-name" });
  if (keyClass) nameRow.append(h("i", { class: `tt-key ${keyClass}` }));
  nameRow.append(document.createTextNode(name));
  out.push(nameRow);
  for (const l of lines) if (l) out.push(h("div", { class: "tt-line", text: l }));
  return out;
}
function attachTip(node, build) {
  const show = (x, y) => {
    tip.replaceChildren(...tipNodes(build()));
    tip.hidden = false;
    placeTip(x, y);
  };
  node.addEventListener("pointerenter", (e) => show(e.clientX, e.clientY));
  node.addEventListener("pointermove", (e) => placeTip(e.clientX, e.clientY));
  node.addEventListener("pointerleave", () => (tip.hidden = true));
  node.addEventListener("focus", () => {
    const b = node.getBoundingClientRect();
    show(b.left + Math.min(b.width * 0.6, 420), b.top + b.height / 2);
  });
  node.addEventListener("blur", () => (tip.hidden = true));
}
addEventListener("scroll", () => (tip.hidden = true), { passive: true });

// ---------------------------------------------------------------------------
// Controls
// ---------------------------------------------------------------------------
function seg(name, options, value, onChange) {
  const host = document.querySelector(`[data-control="${name}"]`);
  if (options) {
    host.replaceChildren(
      ...options.map((o) => h("button", { type: "button", role: "radio", "data-value": o.id, text: o.label, title: o.title || o.label })),
    );
  }
  const buttons = [...host.querySelectorAll("button")];
  for (const b of buttons) {
    const on = b.dataset.value === String(value);
    b.setAttribute("aria-checked", String(on));
    b.tabIndex = on ? 0 : -1;
  }
  host.onclick = (e) => {
    const b = e.target.closest("button");
    if (b) onChange(b.dataset.value);
  };
  host.onkeydown = (e) => {
    const dir = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!dir) return;
    e.preventDefault();
    const bs = [...host.querySelectorAll("button")];
    const i = bs.findIndex((b) => b.getAttribute("aria-checked") === "true");
    const next = bs[(i + dir + bs.length) % bs.length].dataset.value;
    onChange(next);
    const nb = [...host.querySelectorAll("button")].find((b) => b.dataset.value === next);
    if (nb) nb.focus();
  };
}
function legend(host, groups) {
  host.replaceChildren(
    ...groups.map((g) => h("span", {}, h("i", { class: `bg-${g}` }), document.createTextNode(GROUP_LABEL[g]))),
  );
}

// ---------------------------------------------------------------------------
// Scales
// ---------------------------------------------------------------------------
function niceTicks(max, count) {
  if (max <= 0) return [0, 1];
  const raw = max / count;
  const p = Math.pow(10, Math.floor(Math.log10(raw)));
  const e = raw / p;
  const step = (e >= 7.5 ? 10 : e >= 3.5 ? 5 : e >= 1.5 ? 2 : 1) * p;
  const ticks = [];
  for (let v = 0; v < max + step * 0.999; v += step) ticks.push(Number(v.toPrecision(12)));
  return ticks;
}
function linScale(max, count) {
  const ticks = niceTicks(max, count);
  const hi = ticks[ticks.length - 1];
  return { map: (v) => v / hi, ticks, lo: 0, hi };
}
function logScale(min, max) {
  const lo = Math.pow(10, Math.floor(Math.log10(min)));
  let hi = Math.pow(10, Math.ceil(Math.log10(max)));
  if (hi <= lo) hi = lo * 10;
  const ticks = [];
  for (let v = lo; v <= hi * 1.0001; v *= 10) ticks.push(v);
  const span = Math.log10(hi) - Math.log10(lo);
  return { map: (v) => (Math.log10(Math.max(v, lo)) - Math.log10(lo)) / span, ticks, lo, hi };
}
function barPath(x0, x1, y, hgt, r = 4) {
  const w = x1 - x0;
  if (w <= 0.5) return `M${x0},${y}h0.5v${hgt}h-0.5Z`;
  r = Math.min(r, w, hgt / 2);
  return `M${x0},${y}H${x1 - r}A${r},${r} 0 0 1 ${x1},${y + r}V${y + hgt - r}A${r},${r} 0 0 1 ${x1 - r},${y + hgt}H${x0}Z`;
}

// ---------------------------------------------------------------------------
// Horizontal bar chart (sizes, speed)
// ---------------------------------------------------------------------------
function barChart(host, cfg) {
  const W = Math.max(300, Math.floor(host.clientWidth));
  const narrow = W < 560;
  const labelW = narrow ? 118 : cfg.labelW || 200;
  const valueW = narrow ? 62 : 132;
  const rowH = narrow ? 30 : 40;
  const barH = narrow ? 14 : 16;
  const top = cfg.refs ? 24 : 6; // room for reference-line labels
  const plotX = labelW;
  const plotW = W - labelW - valueW;

  const pos = [];
  let y = top;
  cfg.rows.forEach((r, i) => {
    if (i > 0 && r.group !== cfg.rows[i - 1].group) y += 10;
    pos.push(y);
    y += rowH;
  });
  const plotBottom = y;
  const H = plotBottom + 26;

  const vals = cfg.rows.map((r) => r.value).filter((v) => v > 0);
  const refs = cfg.refs || [];
  const hiVal = Math.max(...vals, ...refs.map((r) => r.v));
  const scale = cfg.scale === "log" ? logScale(Math.min(...vals), hiVal) : linScale(hiVal, narrow ? cfg.narrowTicks || 3 : 5);
  const X = (v) => plotX + scale.map(v) * plotW;

  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": cfg.ariaLabel });
  const grid = svgEl("g", {}, svg);
  for (const tk of scale.ticks) {
    const x = X(tk);
    if (tk !== scale.lo) svgEl("line", { x1: x, x2: x, y1: top - 2, y2: plotBottom, class: "grid" }, grid);
    svgText(grid, x, plotBottom + 17, cfg.fmtTick(tk, scale.hi), "t2", tk === scale.lo ? "start" : "middle");
  }
  svgEl("line", { x1: plotX, x2: plotX, y1: top - 2, y2: plotBottom, class: "axis" }, grid);
  for (const ref of refs) {
    // labels sit left of their line, so neighbouring labels and the value column stay clear
    const x = X(ref.v);
    svgEl("line", { x1: x, x2: x, y1: 14, y2: plotBottom, class: "refline" }, grid);
    svgText(grid, x - 4, 11, narrow && ref.short ? ref.short : ref.label, "t2", "end");
  }

  const rowsG = svgEl("g", { role: "list" }, svg);
  cfg.rows.forEach((r, i) => {
    const y0 = pos[i];
    const cy = y0 + rowH / 2;
    const g = svgEl("g", { class: "row", tabindex: 0, role: "listitem", "aria-label": `${r.label}: ${r.valueText}` }, rowsG);
    svgEl("rect", { class: "hit", x: 0, y: y0 + 1, width: W, height: rowH - 2, rx: 6 }, g);
    if (r.sub && !narrow) {
      svgText(g, labelW - 12, cy - 2, r.label, "t1 lbl", "end");
      svgText(g, labelW - 12, cy + 13, r.sub, "t2", "end");
    } else {
      svgText(g, labelW - 8, cy + 4, r.short || r.label, "t1 lbl", "end");
    }
    const x1 = X(r.value);
    svgEl("path", { class: `bar f-${r.group}`, d: barPath(plotX, x1, cy - barH / 2, barH) }, g);
    const vt = svgText(g, x1 + 6, cy + 4, r.valueText, "t1 val");
    if (r.valueSub && !narrow) {
      const ts = svgEl("tspan", { class: "t2" }, vt);
      ts.textContent = `  ${r.valueSub}`;
    }
    attachTip(g, r.tip);
  });

  host.replaceChildren(svg);
}

// ---------------------------------------------------------------------------
// Data helpers
// ---------------------------------------------------------------------------
function rowsFor(kind, extra) {
  return state.data[kind]
    .map((r, i) => ({ r, i }))
    .filter(({ r }) => extra || !r.extra)
    .sort((a, b) => GROUP_ORDER[a.r.group] - GROUP_ORDER[b.r.group] || a.i - b.i)
    .map(({ r }) => r);
}
function find(kind, name) {
  return state.data[kind].find((r) => r.name === name);
}
function shortName(r) {
  return r.name.replace("SLH-DSA-SHA2-", "SLH-DSA-").replace("Classic-McEliece-", "McEliece-").replace("X25519 + ML-KEM-768", "X25519+ML-KEM");
}
function subLabel(r) {
  const fam = r.family.replace(/ \(.*\)$/, "");
  return r.nist_level ? `${fam} · level ${r.nist_level}` : fam;
}
function securityLine(r) {
  if (r.group === "classical") return `Broken by Shor's algorithm · ~${r.classical_bits}-bit classical security`;
  return `NIST level ${r.nist_level}: breaking it costs at least ${LEVEL_TEXT[r.nist_level]}`;
}
function groupsPresent(rows) {
  return Object.keys(GROUP_ORDER).filter((g) => rows.some((r) => r.group === g));
}

// ---------------------------------------------------------------------------
// Stat tiles and dynamic text
// ---------------------------------------------------------------------------
function tlsBytes(kem, sig, sct) {
  const s = sig.sizes.signature;
  const parts = [
    { id: "kex", name: "Key shares (client + server)", bytes: kem.sizes.public_key + kem.sizes.ciphertext, cls: "r1" },
    { id: "chain", name: "Certificate chain (2 keys + 2 signatures)", bytes: 2 * sig.sizes.public_key + 2 * s, cls: "r2" },
    { id: "cv", name: "CertificateVerify signature", bytes: s, cls: "r3" },
  ];
  if (sct) parts.push({ id: "sct", name: "Certificate Transparency (2 signatures)", bytes: 2 * s, cls: "r4" });
  const total = parts.reduce((a, p) => a + p.bytes, 0);
  const server = total - kem.sizes.public_key;
  return { parts, total, server, client: kem.sizes.public_key };
}

function renderTiles() {
  const host = $("#tiles");
  const tiles = [];
  const x = find("kem", "X25519");
  const mk = find("kem", "ML-KEM-768");
  const ec = find("sig", "ECDSA P-256");
  const md = find("sig", "ML-DSA-65");
  const hy = find("kem", "X25519 + ML-KEM-768");
  if (x && mk) {
    tiles.push({
      label: "Larger key-exchange public key",
      value: fmtRatio(mk.sizes.public_key / x.sizes.public_key),
      detail: `ML-KEM-768 vs X25519: ${nf.format(mk.sizes.public_key)} vs ${nf.format(x.sizes.public_key)} bytes`,
    });
  }
  if (ec && md) {
    tiles.push({
      label: "Larger signature",
      value: fmtRatio(md.sizes.signature / ec.sizes.signature),
      detail: `ML-DSA-65 vs ECDSA P-256: ${nf.format(md.sizes.signature)} vs ${nf.format(ec.sizes.signature)} bytes`,
    });
  }
  if (x && mk) {
    const a = OPS.kem[3].get(mk);
    const b = OPS.kem[3].get(x);
    const r = b / a;
    const value = r >= 1.15 ? `${fmtRatio(r)} faster` : r <= 1 / 1.15 ? `${fmtRatio(1 / r)} slower` : "As fast";
    tiles.push({
      label: "Key exchange speed",
      value,
      detail: `ML-KEM-768 (liboqs) vs X25519 (OpenSSL): ${fmtTime(a)} vs ${fmtTime(b)}; ${/portable C/i.test(state.data.environment.note || "") ? "a Windows portable-C build, see Method" : "varies by library, see section 4"}`,
    });
  }
  if (x && hy && ec && md) {
    const now = tlsBytes(x, ec, true);
    const pq = tlsBytes(hy, md, true);
    tiles.push({
      label: "More bytes per TLS handshake",
      value: `+${(Math.round((pq.total - now.total) / 100) / 10).toFixed(1)} KB`,
      detail: `Hybrid ML-KEM + ML-DSA-65 vs X25519 + ECDSA (public-key bytes only)`,
    });
  }
  host.replaceChildren(
    ...tiles.map((tl) =>
      h("div", { class: "tile" }, h("div", { class: "tile-label", text: tl.label }), h("div", { class: "tile-value", text: tl.value }), h("div", { class: "tile-detail", text: tl.detail })),
    ),
  );

  const span = document.querySelector('[data-fill="take-speed"]');
  const rsa = find("kem", "RSA-2048");
  if (span && x && mk && rsa) {
    span.textContent = `In this run a full ML-KEM-768 exchange took ${fmtTime(OPS.kem[3].get(mk))} in liboqs, one with X25519 ${fmtTime(OPS.kem[3].get(x))} in OpenSSL, and generating a single RSA-2048 key ${fmtTime(t(rsa, "keygen"))}.`;
  }
}

// ---------------------------------------------------------------------------
// 1. Sizes
// ---------------------------------------------------------------------------
function renderSizes() {
  const s = state.size;
  seg("size-kind", null, s.kind, (v) => {
    if (v === s.kind) return;
    s.metric = { ciphertext: "signature", signature: "ciphertext" }[s.metric] || s.metric;
    s.kind = v;
    renderSizes();
  });
  seg("size-metric", METRICS[s.kind], s.metric, (v) => {
    s.metric = v;
    renderSizes();
  });
  seg("size-scale", null, s.scale, (v) => {
    s.scale = v;
    renderSizes();
  });
  const cb = $('[data-control="size-extra"]');
  cb.checked = s.extra;
  cb.onchange = () => {
    s.extra = cb.checked;
    s.scale = cb.checked ? "log" : "linear";
    renderSizes();
  };

  const metric = METRICS[s.kind].find((m) => m.id === s.metric);
  const rows = rowsFor(s.kind, s.extra);
  const base = find(s.kind, BASELINE[s.kind]);
  const baseVal = metric.get(base);
  $("#size-title").textContent = `${metric.title}, bytes${s.scale === "log" ? " (log scale)" : ""}`;
  legend($("#sizes [data-legend]"), groupsPresent(rows));

  barChart($("#size-chart"), {
    scale: s.scale,
    fmtTick: tickBytes,
    ariaLabel: `${metric.title} in bytes for ${rows.length} algorithms`,
    rows: rows.map((r) => {
      const v = metric.get(r);
      const ratio = v / baseVal;
      const isBase = r.name === base.name;
      return {
        label: r.name,
        short: shortName(r),
        sub: subLabel(r),
        value: v,
        group: r.group,
        valueText: fmtBytes(v),
        valueSub: isBase ? "baseline" : `${fmtRatio(ratio)}`,
        tip: () => ({
          value: fmtBytesLong(v),
          name: `${r.name} · ${metric.label.toLowerCase()}`,
          keyClass: `bg-${r.group}`,
          lines: [
            isBase ? "Baseline for the × figures" : `${fmtRatio(ratio)} the size of ${base.name}`,
            securityLine(r),
            r.standard,
            r.sizes.signature_max && metric.id !== "public_key" && metric.id !== "secret_key"
              ? `Variable length: mean shown, maximum ${nf.format(r.sizes.signature_max)} bytes`
              : null,
          ],
        }),
      };
    }),
  });

  const feat = find(s.kind, FEATURED[s.kind]);
  const fv = metric.get(feat);
  let note = `${feat.name}, ${FEATURED_WHY[s.kind]}, comes to ${fmtBytesLong(fv)}: ${fmtRatio(fv / baseVal)} ${base.name}.`;
  if (s.extra && s.kind === "kem") {
    const mc = find("kem", "Classic-McEliece-348864");
    if (mc) note += ` Classic McEliece shows the extremes: a ${fmtBytes(mc.sizes.public_key)} public key but a ${mc.sizes.ciphertext}-byte ciphertext.`;
  }
  if (s.extra && s.kind === "sig") {
    const sl = find("sig", "SLH-DSA-SHA2-128s");
    if (sl) note += ` SLH-DSA has the smallest public key (${sl.sizes.public_key} bytes) and the largest signatures.`;
  }
  if (s.scale === "log") note += " On the log scale each gridline is 10× the one before.";
  $("#size-note").textContent = note;
}

// ---------------------------------------------------------------------------
// 2. Squares
// ---------------------------------------------------------------------------
const UNIT_PRESETS = [
  { id: "kem-pk", label: "Key-exchange public key", a: ["kem", "X25519", "public_key"], b: ["kem", "ML-KEM-768", "public_key"] },
  { id: "kem-ct", label: "Ciphertext", a: ["kem", "X25519", "ciphertext"], b: ["kem", "ML-KEM-768", "ciphertext"] },
  { id: "sig", label: "Signature", a: ["sig", "ECDSA P-256", "signature"], b: ["sig", "ML-DSA-65", "signature"] },
  { id: "sig-pk", label: "Signing public key", a: ["sig", "Ed25519", "public_key"], b: ["sig", "ML-DSA-65", "public_key"] },
  { id: "slh", label: "Hash-based signature", a: ["sig", "Ed25519", "signature"], b: ["sig", "SLH-DSA-SHA2-128s", "signature"] },
];
const ARTIFACT = { public_key: "public key", ciphertext: "ciphertext", signature: "signature" };

function unitPanel(width, kind, name, artifact) {
  const r = find(kind, name);
  const bytes = r.sizes[artifact];
  const count = bytes / 32;
  const s = 10;
  const pitch = 12;
  const cols = Math.max(4, Math.floor((width + 2) / pitch));
  const MAX = 2400;
  const drawn = Math.min(count, MAX);
  const full = Math.floor(drawn);
  const frac = drawn - full;
  const rowsN = Math.max(1, Math.ceil(drawn / cols));
  const W = cols * pitch;
  const H = rowsN * pitch;
  const svg = svgEl("svg", {
    viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img",
    "aria-label": `${name} ${ARTIFACT[artifact]}: ${nf.format(bytes)} bytes, ${count.toFixed(1)} squares of 32 bytes`,
  });
  const g = svgEl("g", { class: `f-${r.group}` }, svg);
  for (let i = 0; i < full; i++) {
    svgEl("rect", { x: (i % cols) * pitch, y: Math.floor(i / cols) * pitch, width: s, height: s, rx: 2 }, g);
  }
  if (frac > 0.02) {
    svgEl("rect", { x: (full % cols) * pitch, y: Math.floor(full / cols) * pitch, width: s * frac, height: s, rx: 1.5 }, g);
  }
  const panel = h(
    "div",
    { class: "unit-panel" },
    h("h4", { text: `${name}` }),
    h("div", { class: "unit-sub", text: `${ARTIFACT[artifact]} · ${fmtBytesLong(bytes)} · ${nf.format(Math.round(count * 10) / 10)} squares` }),
    svg,
  );
  if (count > MAX) panel.append(h("div", { class: "unit-more", text: `Only the first ${nf.format(MAX)} squares are drawn.` }));
  return { panel, bytes };
}

function renderUnits() {
  const presets = UNIT_PRESETS.filter((p) => find(p.a[0], p.a[1]) && find(p.b[0], p.b[1]));
  if (!presets.some((p) => p.id === state.unit)) state.unit = presets[0].id;
  seg("unit-preset", presets, state.unit, (v) => {
    state.unit = v;
    renderUnits();
  });
  const p = presets.find((x) => x.id === state.unit);
  const host = $("#units");
  const total = host.clientWidth || 800;
  const panelW = total < 700 ? total : (total - 180) / 2;
  const A = unitPanel(panelW, ...p.a);
  const B = unitPanel(panelW, ...p.b);
  const ratio = h(
    "div",
    { class: "unit-ratio" },
    h("div", { class: "big", text: fmtRatio(B.bytes / A.bytes) }),
    h("div", { class: "sub", text: `${p.b[1]} vs ${p.a[1]} ${ARTIFACT[p.a[2]]}` }),
  );
  host.replaceChildren(A.panel, ratio, B.panel);
}

// ---------------------------------------------------------------------------
// 3. Anatomy of ML-KEM / ML-DSA sizes (parameters from FIPS 203 and FIPS 204)
// ---------------------------------------------------------------------------
const MLKEM = { 512: { k: 2, du: 10, dv: 4 }, 768: { k: 3, du: 10, dv: 4 }, 1024: { k: 4, du: 11, dv: 5 } };
const MLDSA = {
  44: { k: 4, l: 4, g1: 18, ct: 32, w: 80 },
  65: { k: 6, l: 5, g1: 20, ct: 48, w: 55 },
  87: { k: 8, l: 7, g1: 20, ct: 64, w: 75 },
};

function kemAnatomy(p) {
  return [
    {
      title: "Public key", measured: "public_key",
      parts: [
        { name: "t̂", desc: `the vector t: k = ${p.k} polynomials × 256 coefficients, 12 bits each`, formula: `${p.k} × 256 × 12 / 8`, bytes: 384 * p.k },
        { name: "ρ", desc: "seed that both sides expand into the matrix A", formula: "32", bytes: 32 },
      ],
    },
    {
      title: "Ciphertext", measured: "ciphertext",
      parts: [
        { name: "u", desc: `${p.k} polynomials compressed to ${p.du} bits per coefficient`, formula: `${p.k} × 256 × ${p.du} / 8`, bytes: 32 * p.du * p.k },
        { name: "v", desc: `1 polynomial compressed to ${p.dv} bits per coefficient`, formula: `256 × ${p.dv} / 8`, bytes: 32 * p.dv },
      ],
    },
    {
      title: "Secret key", measured: "secret_key",
      parts: [
        { name: "ŝ", desc: "the secret vector s, 12 bits per coefficient", formula: `${p.k} × 256 × 12 / 8`, bytes: 384 * p.k },
        { name: "pk", desc: "a copy of the public key, for the re-encryption check", formula: `${384 * p.k} + 32`, bytes: 384 * p.k + 32 },
        { name: "H(pk)", desc: "hash of the public key", formula: "32", bytes: 32 },
        { name: "z", desc: "secret returned instead if the check fails", formula: "32", bytes: 32 },
      ],
    },
  ];
}
function dsaAnatomy(p) {
  return [
    {
      title: "Public key", measured: "public_key",
      parts: [
        { name: "ρ", desc: "seed for the matrix A", formula: "32", bytes: 32 },
        { name: "t₁", desc: `k = ${p.k} polynomials; only the top 10 bits of each coefficient are published`, formula: `${p.k} × 256 × 10 / 8`, bytes: 320 * p.k },
      ],
    },
    {
      title: "Signature", measured: "signature",
      parts: [
        { name: "c̃", desc: "hash that fixes the challenge", formula: `${p.ct}`, bytes: p.ct },
        { name: "z", desc: `response: l = ${p.l} polynomials, ${p.g1} bits per coefficient`, formula: `${p.l} × 256 × ${p.g1} / 8`, bytes: 32 * p.g1 * p.l },
        { name: "h", desc: "hint bits so the verifier can rebuild the high bits", formula: `ω + k = ${p.w} + ${p.k}`, bytes: p.w + p.k },
      ],
    },
  ];
}

const RAMP = ["r1", "r2", "r3", "r4"];
const RAMP_LIGHT = new Set(["r3", "r4"]); // fills that need dark text

function anatomyBlock(item, measuredRow) {
  const total = item.parts.reduce((a, p) => a + p.bytes, 0);
  const wrap = h("div", { class: "anat-item" });
  wrap.append(h("div", { class: "anat-head" }, h("strong", { text: item.title }), h("span", { class: "anat-total", text: fmtBytesLong(total) })));
  const bar = h("div", { class: "segbar", role: "list", "aria-label": `${item.title}: ${fmtBytesLong(total)}` });
  item.parts.forEach((p, i) => {
    const cls = RAMP[i % RAMP.length];
    const seg = h("div", {
      class: `bg-${cls}${RAMP_LIGHT.has(cls) ? " on-light" : ""}`,
      role: "listitem",
      tabindex: 0,
      "aria-label": `${p.name}: ${fmtBytesLong(p.bytes)}, ${p.desc}`,
      style: `flex: ${p.bytes} 1 0`,
    });
    seg.dataset.full = `${p.name}  ${nf.format(p.bytes)}`;
    seg.dataset.short = p.name;
    attachTip(seg, () => ({ value: fmtBytesLong(p.bytes), name: `${p.name}: ${p.desc}`, keyClass: `bg-${cls}`, lines: [p.formula ? `= ${p.formula}` : null, ...(p.lines || []), `${Math.round((100 * p.bytes) / total)}% of the ${item.of || item.title.toLowerCase()}`] }));
    bar.append(seg);
  });
  wrap.append(bar);
  const ul = h("ul", { class: "anat-legend" });
  item.parts.forEach((p, i) => {
    ul.append(
      h("li", {}, h("i", { class: `bg-${RAMP[i % RAMP.length]}` }), h("span", {}, h("strong", { text: `${p.name} ` }), document.createTextNode(p.desc)), h("span", { class: "num", text: fmtBytes(p.bytes) }), p.formula ? h("span", { class: "formula", text: `= ${p.formula}` }) : null),
    );
  });
  wrap.append(ul);
  if (measuredRow) {
    const m = measuredRow.sizes[item.measured];
    const ok = m === total;
    wrap.append(h("div", { class: "anat-check", text: ok ? `✓ Matches the ${nf.format(m)} bytes measured from liboqs.` : `Measured: ${nf.format(m)} bytes.` }));
  }
  return wrap;
}

// Put a label inside each block only when it fits; otherwise the legend and tooltip carry it.
function fitSegLabels(root) {
  for (const seg of root.querySelectorAll(".segbar > div")) {
    seg.textContent = "";
    const avail = seg.clientWidth - 16;
    for (const key of ["full", "short"]) {
      const probe = h("span", { text: seg.dataset[key] });
      seg.append(probe);
      if (probe.offsetWidth <= avail) break;
      probe.remove();
    }
  }
}

function renderAnatomy() {
  seg("anat-kem", null, state.anat.kem, (v) => {
    state.anat.kem = v;
    renderAnatomy();
  });
  seg("anat-sig", null, state.anat.sig, (v) => {
    state.anat.sig = v;
    renderAnatomy();
  });
  const kHost = $("#anat-kem");
  const sHost = $("#anat-sig");
  const kRow = find("kem", `ML-KEM-${state.anat.kem}`);
  const sRow = find("sig", `ML-DSA-${state.anat.sig}`);
  kHost.replaceChildren(...kemAnatomy(MLKEM[state.anat.kem]).map((it) => anatomyBlock(it, kRow)));
  sHost.replaceChildren(...dsaAnatomy(MLDSA[state.anat.sig]).map((it) => anatomyBlock(it, sRow)));
  fitSegLabels(kHost);
  fitSegLabels(sHost);
}

// ---------------------------------------------------------------------------
// 4. Speed
// ---------------------------------------------------------------------------
function renderSpeed() {
  const s = state.speed;
  seg("speed-kind", null, s.kind, (v) => {
    if (v === s.kind) return;
    s.kind = v;
    if (!OPS[v].some((o) => o.id === s.op)) s.op = v === "sig" ? "sign" : "total";
    renderSpeed();
  });
  seg("speed-op", OPS[s.kind], s.op, (v) => {
    s.op = v;
    renderSpeed();
  });
  seg("speed-scale", null, s.scale, (v) => {
    s.scale = v;
    renderSpeed();
  });
  const cb = $('[data-control="speed-extra"]');
  cb.checked = s.extra;
  cb.onchange = () => {
    s.extra = cb.checked;
    renderSpeed();
  };

  const op = OPS[s.kind].find((o) => o.id === s.op);
  const rows = rowsFor(s.kind, s.extra);
  $("#speed-title").textContent = `${op.title}, median time${s.scale === "log" ? " (log scale)" : ""}`;
  legend($("#speed [data-legend]"), groupsPresent(rows));
  const base = find(s.kind, BASELINE[s.kind]);
  const baseVal = op.get(base);

  barChart($("#speed-chart"), {
    scale: s.scale,
    fmtTick: tickTime,
    ariaLabel: `${op.title}: median time for ${rows.length} algorithms`,
    rows: rows.map((r) => {
      const v = op.get(r);
      const isBase = r.name === base.name;
      const ratio = v / baseVal;
      const lines = [];
      if (op.id === "total") {
        lines.push(`Key gen ${fmtTime(t(r, "keygen"))} + encaps ${fmtTime(t(r, "encaps"))} + decaps ${fmtTime(t(r, "decaps"))}`);
      } else {
        const tm = r.timings[op.id];
        lines.push(`Middle half of runs: ${fmtTime(tm.p25_us)} – ${fmtTime(tm.p75_us)} (${nf.format(tm.iterations)} runs)`);
        lines.push(`≈ ${nf.format(Math.round(1e6 / v))} operations per second`);
      }
      lines.push(isBase ? "Baseline" : ratio >= 1 ? `${fmtRatio(ratio)} slower than ${base.name}` : `${fmtRatio(1 / ratio)} faster than ${base.name}`);
      lines.push(r.implementation);
      return {
        label: r.name,
        short: shortName(r),
        sub: subLabel(r),
        value: v,
        group: r.group,
        valueText: fmtTime(v),
        valueSub: isBase ? "baseline" : `${fmtRatio(ratio)}`,
        tip: () => ({ value: fmtTime(v), name: `${r.name} · ${op.label.toLowerCase()}`, keyClass: `bg-${r.group}`, lines }),
      };
    }),
  });

  const env = state.data.environment;
  let note = `× figures compare with ${base.name}. Hover a bar for the spread across runs.`;
  if (s.kind === "kem" && s.op === "keygen") note += " RSA has to search for two large primes, which is why its key generation is so slow and so variable.";
  if (s.kind === "sig" && s.op === "sign" && s.extra) note += " SLH-DSA signs by building many hash trees, so signing is slow; the 's' (small) variant trades even more time for smaller signatures than 'f' (fast).";
  if (/portable C/i.test(env.note || "")) note += " This run used liboqs's portable C code on Windows, so the post-quantum timings are pessimistic.";
  $("#speed-note").textContent = note;
}

// ---------------------------------------------------------------------------
// 4. The same operations in other libraries (data/implementations.json)
// ---------------------------------------------------------------------------
const cpuName = (run) => run.environment.cpu.replace(/\(R\)|\(TM\)|CPU|Processor|\d+-Core|@.*$/g, "").replace(/\s+/g, " ").trim();
const machines = (runs) => `${runs.length} machines with ${new Set(runs.map(cpuName)).size} kinds of AMD and Intel processor`;
// The machine with the chart's processor, so that the two can be compared; if possible one that ran both programs.
function chartRun(runs) {
  const same = runs.filter((r) => r.environment.cpu === state.data.environment.cpu);
  return same.find((r) => r.pairs) || same[0] || runs[0];
}

const EXCHANGE = ["keygen", "encaps", "decaps"];
const IMPL_ROWS = [
  { label: "ML-KEM-768 exchange", algorithm: "ML-KEM-768", ops: EXCHANGE },
  { label: "ML-KEM-1024 exchange", algorithm: "ML-KEM-1024", ops: EXCHANGE },
  { label: "ML-DSA-65 sign", algorithm: "ML-DSA-65", ops: ["sign"] },
  { label: "ML-DSA-65 verify", algorithm: "ML-DSA-65", ops: ["verify"] },
  { label: "ML-DSA-87 sign", algorithm: "ML-DSA-87", ops: ["sign"] },
  { label: "ML-DSA-87 verify", algorithm: "ML-DSA-87", ops: ["verify"] },
];
const implTime = (run, row, library) => row.ops.reduce((sum, op) => sum + run.rows.find((r) => r.algorithm === row.algorithm && r.operation === op)[library].median_us, 0);
const implRatio = (run, row) => implTime(run, row, "liboqs") / implTime(run, row, "fastpq");

function renderImplementations() {
  const runs = state.implData?.runs;
  if (!runs?.length || !state.data) return;
  const run = chartRun(runs);
  const [kem] = IMPL_ROWS;
  $("#impl-table").replaceChildren(
    h("caption", { class: "visually-hidden", text: "Median time of the same operations in liboqs and fastpq" }),
    h("thead", {}, h("tr", {}, ...["Called from C, median", "liboqs", "fastpq", "Faster by"].map((t) => h("th", { scope: "col", text: t })))),
    h("tbody", {}, ...IMPL_ROWS.map((r) => h("tr", {}, h("td", { text: r.label }), h("td", { text: fmtTime(implTime(run, r, "liboqs")) }), h("td", { text: fmtTime(implTime(run, r, "fastpq")) }), h("td", { text: fmtRatio(implRatio(run, r)) })))),
  );
  const all = runs.flatMap((r) => IMPL_ROWS.map((row) => implRatio(r, row)));
  // Without signing: it takes a random number of attempts, and their spread would drown a few microseconds.
  const extra = run.rows.filter((r) => r.operation !== "sign").map((r) => r.python.median_us - r.liboqs.median_us);
  $("#impl-note").textContent =
    `${cpuName(run)}${run.environment.cpu === state.data.environment.cpu ? ", the processor of the chart above, whose times also include the calls from Python" : ""}; liboqs ${run.environment.liboqs}; ${nf.format(run.settings.calls)} calls per operation and library.` +
    (runs.length > 1 ? ` On ${machines(runs)}, fastpq was ${fmtRatio(Math.min(...all))} to ${fmtRatio(Math.max(...all))} as fast in these rows.` : "");
  for (const n of document.querySelectorAll('[data-fill="impl-checks"]')) n.textContent = nf.format(run.settings.checks);
  for (const n of document.querySelectorAll('[data-fill="impl-kem"]')) n.textContent = `${fmtTime(implTime(run, kem, "fastpq"))} instead of ${fmtTime(implTime(run, kem, "liboqs"))}`;
  for (const n of document.querySelectorAll('[data-fill="impl-python"]')) n.textContent = `${Math.max(0, Math.min(...extra)).toFixed(0)} to ${Math.max(...extra).toFixed(0)} µs`;
  $("#impl-body").hidden = false;
}

// Each classical algorithm next to its replacement: inside one library, and with the fastest code for each side
const PAIRS = [
  { id: "x25519", from: "X25519", to: "ML-KEM-768", ops: EXCHANGE, what: "full key exchange" },
  { id: "p384", from: "ECDH P-384", to: "ML-KEM-1024", ops: EXCHANGE, what: "full key exchange" },
  { id: "sign", from: "ECDSA P-384", to: "ML-DSA-87", ops: ["sign"], what: "sign" },
  { id: "verify", from: "ECDSA P-384", to: "ML-DSA-87", ops: ["verify"], what: "verify" },
];
const LIBRARY = { awslc: "AWS-LC", openssl: "OpenSSL", liboqs: "liboqs", fastpq: "fastpq", notes: "crypto-notes 000002" };

// [library, microseconds] for everything that timed the algorithm on this machine, fastest first
function libraryTimes(run, algorithm, ops) {
  const out = [];
  for (const rows of [run.pairs.rows, run.rows]) {
    const found = ops.map((op) => rows.find((r) => r.algorithm === algorithm && r.operation === op));
    if (found.every(Boolean)) for (const lib of Object.keys(LIBRARY)) if (found.every((r) => r[lib])) out.push([lib, found.reduce((sum, r) => sum + r[lib].median_us, 0)]);
  }
  return out.sort((a, b) => a[1] - b[1]);
}
function pairCells(run, pair) {
  const from = libraryTimes(run, pair.from, pair.ops);
  const to = libraryTimes(run, pair.to, pair.ops);
  const inside = (lib) => ({ from: from.find((x) => x[0] === lib), to: to.find((x) => x[0] === lib) });
  return [inside("openssl"), inside("awslc"), { from: from[0], to: to[0] }].map((c) => ({ ...c, ratio: c.from[1] / c.to[1] }));
}
const faster = (ratio) => (ratio >= 1 ? `${fmtRatio(ratio)} faster` : `${fmtRatio(1 / ratio)} slower`);
function fasterRange(ratios) {
  const lo = Math.min(...ratios);
  const hi = Math.max(...ratios);
  if (lo >= 1) return `${fmtRatio(lo)} to ${faster(hi)}`;
  if (hi <= 1) return `${fmtRatio(1 / hi)} to ${faster(lo)}`;
  return `anywhere from ${faster(lo)} to ${faster(hi)}`;
}

function renderPairs() {
  const runs = state.implData?.runs?.filter((r) => r.pairs);
  if (!runs?.length || !state.data) return;
  const run = chartRun(runs);
  const rows = PAIRS.map((p) => ({ ...p, cells: pairCells(run, p) }));
  const version = (lib) => run.pairs.versions[lib].split(" ").slice(0, 2).join(" ");
  const whole = (text) => text.replace(/ /g, "\u00a0"); // no line break between a number and its unit
  $("#pairs-table").replaceChildren(
    h("caption", { class: "visually-hidden", text: "Median time of each classical algorithm and of its post-quantum replacement, by library" }),
    h("thead", {}, h("tr", {}, ...["Called from C, median", version("openssl"), version("awslc"), "Fastest code of each"].map((c) => h("th", { scope: "col", text: c })))),
    h("tbody", {}, ...rows.map((r) => h("tr", {},
      h("td", {}, h("span", { class: "alg", text: r.from }), document.createTextNode(" → "), h("span", { class: "alg", text: r.to }), h("div", { class: "iqr", text: r.what })),
      ...r.cells.map((c) => h("td", {}, document.createTextNode(`${whole(fmtTime(c.from[1]))} →\u200b ${whole(fmtTime(c.to[1]))}`), h("div", { class: "iqr", text: whole(faster(c.ratio)) })))))),
  );
  const [x, p] = rows;
  $("#pairs-note").textContent =
    `${cpuName(run)}${run.environment.cpu === state.data.environment.cpu ? ", the processor of the chart above" : ""}; ${nf.format(run.pairs.calls)} calls per operation and library. The fastest code came from ${LIBRARY[x.cells[2].from[0]]} for X25519, ${LIBRARY[p.cells[2].from[0]]} for P-384 and ${listJoin([...new Set(rows.map((r) => LIBRARY[r.cells[2].to[0]]))])} for ML-KEM and ML-DSA. ` +
    `Before anything was timed, ${listJoin(Object.keys(run.pairs.versions).map((lib) => LIBRARY[lib]))} had to finish each other's key exchanges and accept each other's signatures, ${nf.format(run.pairs.checks)} times per algorithm.`;
  const all = (id) => runs.flatMap((r) => pairCells(r, PAIRS.find((q) => q.id === id)).map((c) => c.ratio));
  const fill = {
    "pairs-p384": `Over ${machines(runs)}, ML-KEM-1024 was ${fasterRange(all("p384"))} than P-384 in every column.`,
    "pairs-x25519": `Between X25519 and ML-KEM-768 the code decides: ML-KEM came out ${fasterRange(all("x25519"))}.`,
    "pairs-sig": `ML-DSA-87 verified ${fasterRange(all("verify"))} than ECDSA with P-384, and signed ${fasterRange(all("sign"))}.`,
  };
  for (const [id, text] of Object.entries(fill)) for (const n of document.querySelectorAll(`[data-fill="${id}"]`)) n.textContent = text;
  $("#pairs-body").hidden = false;
}

// ---------------------------------------------------------------------------
// 5. TLS handshake calculator
// ---------------------------------------------------------------------------
const ICONS = {
  good: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="8" fill="var(--good)"/><path d="M4.5 8.2l2.3 2.3 4.7-4.9" stroke="#fff" stroke-width="1.8" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  warn: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1l7.5 13.5H.5z" fill="var(--warn)"/><path d="M8 6v4" stroke="#0b0b0b" stroke-width="1.8" stroke-linecap="round"/><circle cx="8" cy="12.3" r="1" fill="#0b0b0b"/></svg>',
  crit: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="8" fill="var(--crit)"/><path d="M5.2 5.2l5.6 5.6M10.8 5.2l-5.6 5.6" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/></svg>',
};
const STATUS_WORD = { good: "OK", warn: "Caution", crit: "Problem" };

function statusItem(kind, text) {
  const li = h("li", {});
  const icon = h("span", { "aria-hidden": "true" });
  icon.innerHTML = ICONS[kind]; // static markup defined above, no data in it
  li.append(icon, h("span", {}, h("span", { class: "visually-hidden", text: `${STATUS_WORD[kind]}: ` }), document.createTextNode(text)));
  return li;
}

function renderTls() {
  const kemSel = $('[data-control="tls-kem"]');
  const sigSel = $('[data-control="tls-sig"]');
  const kemOptions = state.data.kem.filter((r) => !r.name.startsWith("RSA") && !r.name.startsWith("Classic"));
  const sigOptions = state.data.sig;
  if (!kemOptions.some((r) => r.name === state.tls.kem)) state.tls.kem = kemOptions[0].name;
  if (!sigOptions.some((r) => r.name === state.tls.sig)) state.tls.sig = sigOptions[0].name;
  kemSel.replaceChildren(...kemOptions.map((r) => h("option", { value: r.name, text: r.name })));
  sigSel.replaceChildren(...sigOptions.map((r) => h("option", { value: r.name, text: r.name })));
  kemSel.value = state.tls.kem;
  sigSel.value = state.tls.sig;
  kemSel.onchange = () => {
    state.tls.kem = kemSel.value;
    renderTls();
  };
  sigSel.onchange = () => {
    state.tls.sig = sigSel.value;
    renderTls();
  };
  const sct = $('[data-control="tls-sct"]');
  sct.checked = state.tls.sct;
  sct.onchange = () => {
    state.tls.sct = sct.checked;
    renderTls();
  };

  const today = tlsBytes(find("kem", "X25519"), find("sig", "ECDSA P-256"), state.tls.sct);
  const kem = find("kem", state.tls.kem);
  const sig = find("sig", state.tls.sig);
  const sel = tlsBytes(kem, sig, state.tls.sct);
  const bars = [
    { label: "Today", sub: ["X25519 +", "ECDSA P-256"], d: today },
    { label: "Your choice", sub: [`${kem.name} +`, sig.name], d: sel },
  ];

  const legendHost = $("#tls-legend");
  legendHost.replaceChildren(...sel.parts.map((p) => h("span", {}, h("i", { class: `bg-${p.cls}` }), document.createTextNode(p.name.replace(/ \(.*\)$/, "")))));

  // Chart
  const host = $("#tls-chart");
  const W = Math.max(300, Math.floor(host.clientWidth));
  const narrow = W < 560;
  const labelW = narrow ? 84 : 200;
  const valueW = narrow ? 62 : 90;
  const top = 30;
  const rowH = 50;
  const barH = 22;
  const plotW = W - labelW - valueW;
  const PACKET = 1460;
  const WINDOW = 14600;
  const max = Math.max(today.total, sel.total, WINDOW * 1.05);
  const scale = linScale(max, narrow ? 3 : 6);
  const X = (v) => labelW + scale.map(v) * plotW;
  const plotBottom = top + bars.length * rowH;
  const H = plotBottom + 26;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": `Handshake bytes: today ${nf.format(today.total)}, selected ${nf.format(sel.total)}` });
  for (const tk of scale.ticks) {
    const x = X(tk);
    if (tk > 0) svgEl("line", { x1: x, x2: x, y1: top - 4, y2: plotBottom, class: "grid" }, svg);
    svgText(svg, x, plotBottom + 17, tickBytes(tk, scale.hi), "t2", tk === 0 ? "start" : "middle");
  }
  svgEl("line", { x1: labelW, x2: labelW, y1: top - 4, y2: plotBottom, class: "axis" }, svg);
  for (const ref of [
    { v: PACKET, label: "1 packet" },
    { v: WINDOW, label: narrow ? "10 packets" : "10-packet initial window" },
  ]) {
    const x = X(ref.v);
    svgEl("line", { x1: x, x2: x, y1: 14, y2: plotBottom, class: "refline" }, svg);
    // "1 packet" sits left of its line, the window label right of its line, so they never overlap
    svgText(svg, ref.v === PACKET ? x - 4 : x + 4, 11, ref.label, "t2", ref.v === PACKET ? "end" : "start");
  }
  bars.forEach((b, i) => {
    const y0 = top + i * rowH;
    const cy = y0 + rowH / 2;
    if (narrow) {
      svgText(svg, labelW - 8, cy + 4, b.label, "t1 lbl", "end");
    } else {
      svgText(svg, labelW - 12, cy - 8, b.label, "t1 lbl", "end");
      svgText(svg, labelW - 12, cy + 6, b.sub[0], "t2", "end");
      svgText(svg, labelW - 12, cy + 19, b.sub[1], "t2", "end");
    }
    let x = labelW;
    b.d.parts.forEach((p, j) => {
      const last = j === b.d.parts.length - 1;
      const w = scale.map(p.bytes) * plotW;
      const x1 = x + w;
      const drawEnd = last ? x1 : Math.max(x + 0.5, x1 - 2); // 2px surface gap between parts
      const g = svgEl("g", { class: "seg-part", tabindex: 0, role: "img", "aria-label": `${b.label}, ${p.name}: ${fmtBytesLong(p.bytes)}` }, svg);
      if (last) svgEl("path", { d: barPath(x, drawEnd, cy - barH / 2, barH), class: `f-${p.cls}` }, g);
      else svgEl("rect", { x, y: cy - barH / 2, width: Math.max(0.5, drawEnd - x), height: barH, class: `f-${p.cls}` }, g);
      svgEl("rect", { x, y: cy - rowH / 2 + 2, width: Math.max(4, w), height: rowH - 4, fill: "transparent" }, g);
      attachTip(g, () => ({ value: fmtBytesLong(p.bytes), name: p.name, keyClass: `bg-${p.cls}`, lines: [`${b.label}: ${b.sub.join(" ")}`, `${Math.round((100 * p.bytes) / b.d.total)}% of ${fmtBytesLong(b.d.total)}`] }));
      x = x1;
    });
    svgText(svg, x + 6, cy + 4, fmtBytes(b.d.total), "t1 val");
  });
  host.replaceChildren(svg);

  // Status lines
  const items = [];
  // A lean ClientHello's other fields, from the measured OpenSSL handshakes in section 6.
  const measuredHello = state.tlsData && state.tlsData.configs.find((c) => c.kex !== "X25519");
  const helloOther = measuredHello ? measuredHello.tls_framing.client_hello_other + 5 : 201;
  const lean = sel.client + helloOther;
  const dch = state.tlsData && state.tlsData.default_client_hello;
  if (sel.client > 1000 && lean <= 1448) {
    const dflt = dch && dch.segments > 1 ? ` OpenSSL's default ClientHello, which adds an X25519 share as a fallback, is ${nf.format(dch.bytes)} bytes and needs ${dch.segments} packets, as do browsers'.` : " Browsers send more extensions and need two packets.";
    items.push(statusItem("warn", `The client's key share alone is ${fmtBytesLong(sel.client)}. Offered on its own it still just fits in one packet (a ${nf.format(lean)}-byte ClientHello from OpenSSL, measured in section 6).${dflt} The hybrid rollout found servers and middleboxes that assumed one.`));
  } else if (sel.client > 1000) {
    items.push(statusItem("warn", `The client's key share alone is ${fmtBytesLong(sel.client)}, so the ClientHello no longer fits in one packet. The standard allows this, but the hybrid rollout found servers and middleboxes that assumed it would.`));
  } else {
    items.push(statusItem("good", `The client's key share is ${fmtBytesLong(sel.client)}; the ClientHello still fits in one packet.`));
  }
  const pk = Math.ceil(sel.server / PACKET);
  if (sel.server > WINDOW) {
    items.push(statusItem("crit", `The server's public-key bytes (${fmtBytesLong(sel.server)}, about ${pk} packets) exceed a 10-packet initial window on their own: expect an extra round trip.`));
  } else if (sel.server > 10000) {
    items.push(statusItem("warn", `The server sends ${fmtBytesLong(sel.server)} of public-key data (about ${pk} packets); with the rest of the certificates it may spill past a 10-packet initial window.`));
  } else {
    items.push(statusItem("good", `The server sends ${fmtBytesLong(sel.server)} of public-key data (about ${pk} packet${pk === 1 ? "" : "s"}), comfortably inside a 10-packet initial window.`));
  }
  const diff = sel.total - today.total;
  if (Math.abs(diff) > 0) {
    items.push(statusItem(diff > 8000 ? "warn" : "good", `${diff >= 0 ? "+" : "−"}${fmtBytesLong(Math.abs(diff))} compared with X25519 + ECDSA P-256 (${fmtRatio(sel.total / today.total)} the bytes).`));
  }
  $("#tls-status").replaceChildren(...items);
}

// ---------------------------------------------------------------------------
// 6. Real handshakes (data/tls.json, written by tls-demo/handshake.py)
// ---------------------------------------------------------------------------
const HS_PARTS = [
  { id: "key_exchange", name: "Key shares", cls: "r1", counted: true, desc: "the client's and server's key shares" },
  { id: "keys_signatures", name: "Keys and signatures", cls: "r2", counted: true, desc: "2 public keys and 2 signatures in the certificates, plus the CertificateVerify signature" },
  { id: "certificate_fields", name: "Other certificate fields", cls: "r3", counted: false, desc: "names, validity, extensions, algorithm identifiers, ASN.1 encoding" },
  { id: "tls_framing", name: "TLS framing", cls: "r4", counted: false, desc: "the rest of the hellos, Finished messages, record headers, encryption tags" },
];
const HS_SHORT = {
  "x25519-ecdsa": "X25519+ECDSA",
  "x25519-rsa": "X25519+RSA",
  "hybrid-ecdsa": "Hybrid+ECDSA",
  "mlkem-ecdsa": "ML-KEM+ECDSA",
  "hybrid-mldsa44": "Hybrid+ML-DSA-44",
  "hybrid-mldsa65": "Hybrid+ML-DSA-65",
  "hybrid-mldsa87": "Hybrid+ML-DSA-87",
  "mlkem1024-mldsa87": "KEM-1024+DSA-87",
};
const HS_GROUP_LABEL = { classical: "Classical", hybrid: "Post-quantum key exchange", pq: "Post-quantum key exchange and certificates" };
const EXT_LABEL = {
  subjectAltName: "host names",
  authorityInfoAccess: "issuer URL",
  cRLDistributionPoints: "revocation list URL",
  authorityKeyIdentifier: "issuer key ID",
  subjectKeyIdentifier: "key ID",
  certificatePolicies: "policy",
  extKeyUsage: "extended key usage",
  keyUsage: "key usage",
  basicConstraints: "basic constraints",
};
const PACKETS_IW = 10; // initial congestion window, RFC 6928 and the Linux default

function hsGroup(c) {
  if (/ML-DSA/.test(c.cert)) return "pq";
  return c.kex === "X25519" ? "classical" : "hybrid";
}
const hsShort = (c) => HS_SHORT[c.id] || c.label;
const hsCounted = (c) => c.parts.key_exchange + c.parts.keys_signatures;
const pct = (a, b) => `${Math.round((100 * a) / b)}%`;
const plural = (n, word) => `${nf.format(n)} ${word}${n === 1 ? "" : "s"}`;

// The section 5 calculator's figure for the same algorithms, without Certificate Transparency
// signatures (the demo certificates have none).
function hsEstimate(c) {
  const kem = find("kem", c.kem_ref);
  const sig = find("sig", c.sig_ref);
  return kem && sig ? tlsBytes(kem, sig, false).total : null;
}
function hsLegend(host, groups) {
  host.replaceChildren(...groups.map((g) => h("span", {}, h("i", { class: `bg-${g}` }), document.createTextNode(HS_GROUP_LABEL[g]))));
}

// Stacked horizontal bars, one per configuration.
function hsStackChart(host, rows, share) {
  const W = Math.max(300, Math.floor(host.clientWidth));
  const narrow = W < 560;
  const labelW = narrow ? 118 : 232;
  const valueW = narrow ? 52 : 136;
  const rowH = narrow ? 30 : 42;
  const barH = narrow ? 14 : 18;
  const top = 6;
  const plotW = W - labelW - valueW;
  const pos = [];
  let y = top;
  rows.forEach((r, i) => {
    if (i > 0 && r.group !== rows[i - 1].group) y += 10;
    pos.push(y);
    y += rowH;
  });
  const plotBottom = y;
  const H = plotBottom + 26;
  const scale = share
    ? { map: (v) => v, ticks: [0, 0.25, 0.5, 0.75, 1], lo: 0, hi: 1 }
    : linScale(Math.max(...rows.map((r) => r.total)), narrow ? 3 : 5);
  const X = (v) => labelW + scale.map(v) * plotW;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": share ? "Share of each handshake that the estimate counts" : "Measured handshake bytes by part" });
  for (const tk of scale.ticks) {
    const x = X(tk);
    if (tk > 0) svgEl("line", { x1: x, x2: x, y1: top - 2, y2: plotBottom, class: "grid" }, svg);
    svgText(svg, x, plotBottom + 17, share ? `${tk * 100}%` : tickBytes(tk, scale.hi), "t2", tk === 0 ? "start" : "middle");
  }
  svgEl("line", { x1: labelW, x2: labelW, y1: top - 2, y2: plotBottom, class: "axis" }, svg);
  rows.forEach((r, i) => {
    const cy = pos[i] + rowH / 2;
    if (narrow) {
      svgText(svg, labelW - 8, cy + 4, r.short, "t1 lbl", "end");
    } else {
      svgText(svg, labelW - 12, cy - 3, r.label, "t1 lbl", "end");
      svgText(svg, labelW - 12, cy + 12, r.sub, "t2", "end");
    }
    let x = labelW;
    r.parts.forEach((p, j) => {
      const last = j === r.parts.length - 1;
      const v = share ? p.bytes / r.total : p.bytes;
      const w = scale.map(v) * plotW;
      const x1 = x + w;
      const drawEnd = last ? x1 : Math.max(x + 0.5, x1 - 2);
      const g = svgEl("g", { class: "seg-part", tabindex: 0, role: "img", "aria-label": `${r.label}, ${p.name}: ${fmtBytesLong(p.bytes)}, ${pct(p.bytes, r.total)}` }, svg);
      if (last) svgEl("path", { d: barPath(x, drawEnd, cy - barH / 2, barH), class: `f-${p.cls}` }, g);
      else svgEl("rect", { x, y: cy - barH / 2, width: Math.max(0.5, drawEnd - x), height: barH, class: `f-${p.cls}` }, g);
      svgEl("rect", { x, y: cy - rowH / 2 + 2, width: Math.max(4, w), height: rowH - 4, fill: "transparent" }, g);
      attachTip(g, () => ({
        value: fmtBytesLong(p.bytes),
        name: `${p.name}: ${p.desc}`,
        keyClass: `bg-${p.cls}`,
        lines: [r.label, `${pct(p.bytes, r.total)} of ${fmtBytesLong(r.total)}`, p.counted ? "Counted by the section 5 calculator" : "Not in the calculator's estimate"],
      }));
      x = x1;
    });
    const vt = svgText(svg, x + 6, cy + 4, share ? pct(r.counted, r.total) : fmtBytes(r.total), "t1 val");
    if (!narrow) {
      const ts = svgEl("tspan", { class: "t2" }, vt);
      ts.textContent = share ? "  in estimate" : `  est. ${fmtBytes(r.estimate ?? r.counted)}`;
    }
  });
  host.replaceChildren(svg);
}

function hsBreakdown(c) {
  const f = c.certificate_fields;
  const t = c.tls_framing;
  const leafExt = [...c.certificates[0].extensions_list].sort((a, b) => b.bytes - a.bytes).slice(0, 3);
  const chExt = c.client_hello_extensions.filter((e) => e.name !== "key_share").sort((a, b) => b.bytes - a.bytes).slice(0, 3);
  const certs = {
    title: "Certificate fields, both certificates",
    of: "certificate fields",
    parts: [
      { name: "Names", desc: "issuer and subject of each certificate", bytes: f.names },
      { name: "Extensions", desc: "host names, key usage, issuer and revocation URLs, policy, key identifiers", bytes: f.extensions, lines: [`Largest in the leaf: ${leafExt.map((e) => `${EXT_LABEL[e.name] || e.name} ${e.bytes} B`).join(", ")}`] },
      { name: "IDs and dates", desc: "algorithm identifiers (3 per certificate), version, serial number, validity period", bytes: f.algorithm_ids + f.serial_version + f.validity },
      { name: "ASN.1", desc: c.cert.startsWith("ECDSA") ? "tag and length of every field, and ECDSA's r and s as DER integers" : "tag and length of every field", bytes: f.encoding },
    ],
  };
  const framing = {
    title: "TLS framing",
    of: "TLS framing",
    parts: [
      { name: "Hellos", desc: "random values, session ID, cipher suites, and every extension except the key itself", bytes: t.client_hello_other + t.server_hello_other, lines: [`Largest ClientHello extensions: ${chExt.map((e) => `${e.name} ${e.bytes} B`).join(", ")}`] },
      { name: "Headers", desc: "EncryptedExtensions, certificate list lengths, the CertificateVerify algorithm and length", bytes: t.encrypted_extensions + t.certificate_list + t.certificate_verify_header },
      { name: "Finished", desc: "a MAC over the whole handshake from each side", bytes: t.finished },
      { name: "Records", desc: "5-byte record headers, ChangeCipherSpec, 16-byte encryption tags", bytes: t.record_layer },
    ],
  };
  return { certs, framing };
}

function renderHsSizes() {
  const d = state.tlsData;
  const s = state.hs;
  seg("hs-scale", null, s.scale, (v) => {
    s.scale = v;
    renderHsSizes();
  });
  const share = s.scale === "share";
  $("#hs-title").textContent = share ? "Share of each handshake that the estimate counts" : "Bytes in the whole handshake, both directions";
  $("#hs-legend").replaceChildren(...HS_PARTS.map((p) => h("span", {}, h("i", { class: `bg-${p.cls}` }), document.createTextNode(p.name))));
  const rows = d.configs.map((c) => ({
    label: c.label,
    short: hsShort(c),
    sub: c.role,
    group: hsGroup(c),
    total: c.bytes.total,
    counted: hsCounted(c),
    estimate: hsEstimate(c),
    parts: HS_PARTS.map((p) => ({ ...p, bytes: c.parts[p.id] })),
  }));
  hsStackChart($("#hs-chart"), rows, share);

  const first = d.configs[0];
  const pq = d.configs.find((c) => c.id === "hybrid-mldsa65") || d.configs[d.configs.length - 1];
  const mismatch = rows.filter((r) => r.estimate !== null && r.estimate !== r.counted);
  let note = `The two darker parts are exactly what the section 5 calculator counts (without Certificate Transparency signatures, which the demo certificates do not have). For ${first.label} that is ${nf.format(hsCounted(first))} of ${fmtBytesLong(first.bytes.total)} (${pct(hsCounted(first), first.bytes.total)}); for ${pq.label}, ${nf.format(hsCounted(pq))} of ${fmtBytesLong(pq.bytes.total)} (${pct(hsCounted(pq), pq.bytes.total)}).`;
  if (mismatch.length) note += ` For ${mismatch.map((r) => r.label).join(", ")} the calculator's figure differs from the measured key and signature bytes.`;
  note += " Totals are TLS record bytes from the ClientHello to the client's Finished; TCP/IP headers add about 50 bytes per packet (see the table).";
  $("#hs-note").textContent = note;
}

function renderHsBreakdown() {
  const d = state.tlsData;
  const sel = $('[data-control="hs-pick"]');
  if (!d.configs.some((c) => c.id === state.hs.pick)) state.hs.pick = d.configs[0].id;
  sel.replaceChildren(...d.configs.map((c) => h("option", { value: c.id, text: c.label })));
  sel.value = state.hs.pick;
  sel.onchange = () => {
    state.hs.pick = sel.value;
    renderHsBreakdown();
  };
  const c = d.configs.find((x) => x.id === state.hs.pick);
  const b = hsBreakdown(c);
  $("#hs-certs").replaceChildren(anatomyBlock(b.certs, null));
  $("#hs-framing").replaceChildren(anatomyBlock(b.framing, null));
  fitSegLabels($("#hs-certs"));
  fitSegLabels($("#hs-framing"));

  const over = d.configs.map((x) => x.parts.certificate_fields + x.parts.tls_framing);
  const lo = Math.min(...over);
  const hi = Math.max(...over);
  const leaf = c.certificates[0];
  $("#hs-fixed").textContent = `For ${c.label}, certificate fields and framing add ${fmtBytesLong(c.parts.certificate_fields + c.parts.tls_framing)} to the ${fmtBytesLong(hsCounted(c))} the calculator counts; the leaf certificate alone is ${fmtBytesLong(leaf.der)}, of which ${nf.format(leaf.public_key + leaf.signature)} are its key and signature. Across all ${d.configs.length} combinations this overhead stays between ${fmtBytes(lo)} and ${fmtBytes(hi)}.`;
}

function renderHsTime() {
  const d = state.tlsData;
  const s = state.hs;
  const rtt = d.settings.rtt_ms;
  const hasRtt = rtt && d.configs.every((c) => c.latency.rtt);
  const modes = [];
  if (hasRtt) modes.push({ id: "rtt", label: `${rtt} ms round trip` });
  modes.push({ id: "loopback", label: "No network delay" });
  if (!modes.some((m) => m.id === s.time)) s.time = modes[0].id;
  seg("hs-time", modes, s.time, (v) => {
    s.time = v;
    renderHsTime();
  });
  const mode = s.time;
  const rows = d.configs.map((c) => {
    const L = c.latency[mode];
    const us = L.median_ms * 1000;
    const rts = mode === "rtt" ? Math.round(L.round_trips) : null;
    const lines = [
      `Middle half of ${nf.format(L.runs)} runs: ${fmtTime(L.p25_ms * 1000)} – ${fmtTime(L.p75_ms * 1000)}`,
      `Server's first flight: ${fmtBytesLong(c.bytes.server_flight)} in ${plural(c.segments.server_flight, "packet")}`,
    ];
    if (mode === "rtt") lines.push(`It left the server in ${plural(L.server_flight_bursts, "burst")}`);
    lines.push(`Including the TCP connection: ${fmtTime(L.with_tcp_median_ms * 1000)}`);
    return {
      label: c.label,
      short: hsShort(c),
      sub: c.role,
      value: us,
      group: hsGroup(c),
      valueText: fmtTime(us),
      valueSub: rts ? `${rts} round trip${rts === 1 ? "" : "s"}` : null,
      tip: () => ({ value: fmtTime(us), name: c.label, keyClass: `bg-${hsGroup(c)}`, lines }),
    };
  });
  $("#hs-time-title").textContent = mode === "rtt" ? `Handshake time with a ${rtt} ms round trip, median` : "Handshake time on loopback (no network delay), median";
  hsLegend($("#hs-time-legend"), Object.keys(GROUP_ORDER).filter((g) => rows.some((r) => r.group === g)));
  barChart($("#hs-time-chart"), {
    scale: "linear",
    fmtTick: tickTime,
    ariaLabel: `Median handshake time for ${rows.length} combinations`,
    labelW: 232,
    narrowTicks: 2,
    rows,
    refs: mode === "rtt" ? [{ v: rtt * 1000, label: "1 round trip", short: "1 RTT" }, { v: 2 * rtt * 1000, label: "2 round trips", short: "2 RTT" }] : null,
  });

  // Status lines: ClientHello size, and which server flights overflow the initial window.
  const items = [];
  const seen = new Set();
  for (const c of d.configs) {
    if (seen.has(c.kex)) continue;
    seen.add(c.kex);
    const n = c.segments.client_hello;
    if (n > 1) items.push(statusItem("warn", `With ${c.kex} the ClientHello is ${fmtBytesLong(c.bytes.client_hello)}, so it takes ${n} packets instead of one.`));
  }
  const dch = d.default_client_hello;
  const pinned = d.configs.find((c) => c.kex === "X25519MLKEM768");
  if (dch && pinned) {
    const shares = dch.key_shares.map((k) => k.group).join(" and ");
    items.push(statusItem(dch.segments > 1 ? "warn" : "good", `OpenSSL 3.5's default ClientHello sends two key shares, ${shares}, so a server that only knows X25519 needs no extra round trip. That makes it ${fmtBytesLong(dch.bytes)} and ${plural(dch.segments, "packet")}; offering only X25519MLKEM768, as in these measurements, keeps it to ${fmtBytesLong(pinned.bytes.client_hello)} and ${plural(pinned.segments.client_hello, "packet")}.`));
  }
  const fits = d.configs.filter((c) => c.segments.server_flight <= PACKETS_IW);
  const over = d.configs.filter((c) => c.segments.server_flight > PACKETS_IW);
  if (fits.length) {
    const maxFit = Math.max(...fits.map((c) => c.segments.server_flight));
    const oneRt = hasRtt && fits.every((c) => Math.round(c.latency.rtt.round_trips) === 1);
    items.push(statusItem("good", `${fits.length} of ${d.configs.length} combinations send the server's first flight in ${maxFit} packets or fewer, inside the ${PACKETS_IW}-packet initial window${oneRt ? ", and finish in one round trip" : ""}.`));
  }
  for (const c of over) {
    const L = hasRtt ? c.latency.rtt : null;
    let text = `${c.label}: the server's first flight is ${plural(c.segments.server_flight, "packet")}, past the ${PACKETS_IW}-packet initial window.`;
    if (L) text += ` It went out in ${plural(L.server_flight_bursts, "burst")} and the handshake took ${fmtTime(L.median_ms * 1000)}, ${plural(Math.round(L.round_trips), "round trip")}.`;
    items.push(statusItem(L && Math.round(L.round_trips) > 1 ? "crit" : "warn", text));
  }
  $("#hs-status").replaceChildren(...items);

  $("#hs-time-note").textContent =
    mode === "rtt"
      ? `Median of ${nf.format(d.settings.rtt_runs)} handshakes per combination, from the ClientHello leaving the client to the client's Finished. Every packet was delayed by ${rtt / 2} ms in each direction (Linux tc netem). Opening the TCP connection costs one more round trip, not shown.`
      : `Median of ${nf.format(d.settings.runs)} handshakes per combination over loopback on ${d.environment.cpu}, from the ClientHello leaving the client to the client's Finished: key generation and encapsulation, one signature on the server, three verifications on the client (two certificates and the CertificateVerify), and OpenSSL's own work. The extra bytes cost almost no time here; on a real network they cost round trips.`;
}

function renderHsTable() {
  const d = state.tlsData;
  const rtt = d.settings.rtt_ms;
  const cols = ["Combination", "ClientHello (B)", "Server's first flight (B)", "Server packets", "Whole handshake (B)", "With TCP/IP (B)", "Calculator estimate (B)", "Loopback, median"];
  if (rtt) cols.push(`${rtt} ms round trip, median`);
  const num = (v) => h("td", { text: v === null || v === undefined ? "–" : nf.format(v) });
  const body = d.configs.map((c) => {
    const cells = [
      h("td", {}, h("span", { class: `dot bg-${hsGroup(c)}` }), document.createTextNode(c.label)),
      num(c.bytes.client_hello),
      num(c.bytes.server_flight),
      num(c.segments.server_flight),
      num(c.bytes.total),
      num(c.bytes.ip_total),
      num(hsEstimate(c)),
      h("td", { text: fmtTime(c.latency.loopback.median_ms * 1000) }),
    ];
    if (rtt) cells.push(h("td", { text: c.latency.rtt ? fmtTime(c.latency.rtt.median_ms * 1000) : "–" }));
    return h("tr", {}, ...cells);
  });
  $("#table-hs").replaceChildren(
    h("caption", { class: "visually-hidden", text: "Measured TLS handshakes" }),
    h("thead", {}, h("tr", {}, ...cols.map((t) => h("th", { scope: "col", text: t })))),
    h("tbody", {}, ...body),
  );
}

function renderHandshake() {
  if (!state.tlsData || !state.data) return;
  const d = state.tlsData;
  for (const n of document.querySelectorAll('[data-fill="hs-rtt"]')) n.textContent = String(d.settings.rtt_ms || 50);
  for (const n of document.querySelectorAll('[data-fill="hs-runs"]')) n.textContent = nf.format(d.settings.runs);
  const take = document.querySelector('[data-fill="take-hs"]');
  const pq = d.configs.find((c) => c.id === "hybrid-mldsa65");
  const base = d.configs.find((c) => c.id === "x25519-ecdsa");
  if (take && pq && base) {
    let s = `Measured, a full ${pq.label} handshake is ${fmtBytesLong(pq.bytes.total)}, ${fmtRatio(pq.bytes.total / base.bytes.total)} today's`;
    if (pq.latency.rtt && base.latency.rtt) {
      s += `, and with a ${d.settings.rtt_ms} ms round trip it took ${fmtTime(pq.latency.rtt.median_ms * 1000)} instead of ${fmtTime(base.latency.rtt.median_ms * 1000)}, because the server's first flight no longer fits in ${PACKETS_IW} packets`;
    }
    take.textContent = `${s}.`;
  }
  renderHsSizes();
  renderHsBreakdown();
  renderHsTime();
  renderHsTable();
}

// ---------------------------------------------------------------------------
// 7. Who is using it in Australia (data/au-scan.json, from scan/scan_au.mjs)
// ---------------------------------------------------------------------------
const AU_FILE = "data/au-scan.json";
const CDNS = new Set(["Cloudflare", "Amazon CloudFront", "Akamai", "Imperva", "Fastly", "Azure Front Door", "Google", "Vercel", "Netlify"]);
const auProvider = (s) => (s.provider.startsWith("Own servers") ? "Own servers" : s.provider === "Unknown" ? "Not identified" : s.provider);
const auReason = (s) => (s.pq ? "Yes" : s.tls_version === "TLSv1.2" ? "No: TLS 1.2 only" : "No: classical groups only");

function auGroups(sites, keyFn) {
  const map = new Map();
  for (const s of sites) {
    const k = keyFn(s);
    if (!map.has(k)) map.set(k, []);
    map.get(k).push(s);
  }
  return [...map.entries()].map(([label, list]) => ({ label, list, yes: list.filter((s) => s.pq).length, no: list.filter((s) => !s.pq).length }));
}

// Horizontal bars of site counts, split into "negotiates hybrid ML-KEM" and "does not".
function auStackChart(host, rows) {
  const W = Math.max(300, Math.floor(host.clientWidth));
  const narrow = W < 460;
  const labelW = narrow ? 112 : 150;
  const valueW = 64;
  const rowH = 30;
  const barH = 14;
  const top = 4;
  const plotW = W - labelW - valueW;
  const max = Math.max(...rows.map((r) => r.yes + r.no));
  const scale = linScale(max, narrow ? 3 : 4);
  const X = (v) => labelW + scale.map(v) * plotW;
  const bottom = top + rows.length * rowH;
  const H = bottom + 26;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": rows.map((r) => `${r.label}: ${r.yes} of ${r.yes + r.no}`).join("; ") });
  for (const tk of scale.ticks) {
    if (tk && !Number.isInteger(tk)) continue;
    const x = X(tk);
    if (tk) svgEl("line", { x1: x, x2: x, y1: top - 2, y2: bottom, class: "grid" }, svg);
    svgText(svg, x, bottom + 17, String(tk), "t2", tk === 0 ? "start" : "middle");
  }
  svgEl("line", { x1: labelW, x2: labelW, y1: top - 2, y2: bottom, class: "axis" }, svg);
  const list = svgEl("g", { role: "list" }, svg);
  rows.forEach((r, i) => {
    const cy = top + i * rowH + rowH / 2;
    const g = svgEl("g", { class: "row", tabindex: 0, role: "listitem", "aria-label": `${r.label}: ${r.yes} of ${r.yes + r.no} negotiate hybrid ML-KEM` }, list);
    svgEl("rect", { class: "hit", x: 0, y: cy - rowH / 2 + 1, width: W, height: rowH - 2, rx: 6 }, g);
    svgText(g, labelW - 10, cy + 4, narrow ? r.label.replace("Amazon ", "") : r.label, "t1 lbl", "end");
    const xYes = X(r.yes);
    const xAll = X(r.yes + r.no);
    if (r.no) {
      if (r.yes) svgEl("rect", { class: "bar f-pq", x: labelW, y: cy - barH / 2, width: Math.max(0.5, xYes - labelW - 2), height: barH }, g);
      svgEl("path", { class: "bar f-classical", d: barPath(r.yes ? xYes : labelW, xAll, cy - barH / 2, barH) }, g);
    } else {
      svgEl("path", { class: "bar f-pq", d: barPath(labelW, xYes, cy - barH / 2, barH) }, g);
    }
    svgText(g, xAll + 6, cy + 4, `${r.yes} / ${r.yes + r.no}`, "t1 val");
    attachTip(g, () => ({
      value: `${r.yes} of ${r.yes + r.no} sites`,
      name: `${r.label}: negotiate hybrid ML-KEM`,
      keyClass: "bg-pq",
      lines: [
        r.list.filter((s) => s.pq).map((s) => s.name).join(", "),
        r.no ? `Not yet: ${r.list.filter((s) => !s.pq).map((s) => `${s.name} (${auReason(s).replace("No: ", "")})`).join(", ")}` : null,
      ],
    }));
  });
  host.replaceChildren(svg);
}

const listJoin = (a) => (a.length < 2 ? a.join("") : `${a.slice(0, -1).join(", ")} and ${a[a.length - 1]}`);

function renderAustralia() {
  const d = state.auData;
  if (!d) return;
  const sites = d.sites.filter((s) => s.reachable);
  const date = new Date(d.generated_at).toLocaleDateString("en-AU", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
  for (const n of document.querySelectorAll('[data-fill="au-n"]')) n.textContent = String(sites.length);
  for (const n of document.querySelectorAll('[data-fill="au-date"]')) n.textContent = date;

  const yes = sites.filter((s) => s.pq);
  const cdn = sites.filter((s) => CDNS.has(s.provider));
  const own = sites.filter((s) => s.provider.startsWith("Own servers"));
  const ready = sites.filter((s) => s.pq1024); // ML-KEM-1024, alone or paired with P-384
  const names = (list) => listJoin(list.map((s) => s.name));
  const ownYes = names(own.filter((s) => s.pq));
  const ownNo = names(own.filter((s) => !s.pq));
  const noTls13 = sites.filter((s) => s.tls_version === "TLSv1.2");
  const tiles = [
    { label: "Negotiate hybrid ML-KEM", value: `${yes.length} of ${sites.length}`, detail: `well-known Australian websites, tested ${date}` },
    { label: "Accept ML-KEM-1024", value: `${ready.length} of ${sites.length}`, detail: "the only ML-KEM that the ISM approves beyond 2030" },
    { label: "Behind a CDN", value: `${cdn.filter((s) => s.pq).length} of ${cdn.length}`, detail: auGroups(cdn, auProvider).sort((a, b) => b.yes + b.no - (a.yes + a.no)).map((g) => `${g.label} ${g.yes}/${g.yes + g.no}`).join(", ") },
    { label: "On their own servers", value: `${own.filter((s) => s.pq).length} of ${own.length}`, detail: [ownYes, ownNo && `not yet ${ownNo}`].filter(Boolean).join("; ") },
  ];
  $("#au-tiles").replaceChildren(
    ...tiles.map((tl) => h("div", { class: "tile" }, h("div", { class: "tile-label", text: tl.label }), h("div", { class: "tile-value", text: tl.value }), h("div", { class: "tile-detail", text: tl.detail }))),
  );
  $("#au-legend").replaceChildren(
    h("span", {}, h("i", { class: "bg-pq" }), document.createTextNode("Hybrid ML-KEM")),
    h("span", {}, h("i", { class: "bg-classical" }), document.createTextNode("Classical only")),
  );

  const sectorOrder = [...new Set(d.sites.map((s) => s.sector))];
  auStackChart($("#au-sector"), auGroups(sites, (s) => s.sector).sort((a, b) => sectorOrder.indexOf(a.label) - sectorOrder.indexOf(b.label)));
  const prov = auGroups(sites, auProvider).sort((a, b) => b.yes + b.no - (a.yes + a.no) || a.label.localeCompare(b.label));
  auStackChart($("#au-provider"), prov);
  $("#au-provider-note").textContent =
    `Support follows the hosting provider far more than the organisation or sector. ${noTls13.length ? `${listJoin(noTls13.map((s) => s.name))} ${noTls13.length === 1 ? "is" : "are"} still on TLS 1.2, which cannot carry the hybrid key share at all. ` : ""}` +
    "The UNSW study saw the same pattern across 250,000 Australian domains.";

  for (const n of document.querySelectorAll('[data-fill="au-1024"]')) {
    n.textContent = ready.length ? `${ready.length} of the ${sites.length} sites completed a handshake: ${names(ready)}` : `none of the ${sites.length} sites completed a handshake`;
  }
  const take = document.querySelector('[data-fill="take-au"]');
  const yesCdn = yes.filter((s) => CDNS.has(s.provider)).length;
  if (take) take.textContent = `Of ${sites.length} well-known Australian websites tested, ${yes.length} already negotiate hybrid ML-KEM, ${yesCdn === yes.length ? "all of them" : `${yesCdn} of those`} behind a CDN. ${ready.length ? `${ready.length} accept${ready.length === 1 ? "s" : ""}` : "None accepts"} ML-KEM-1024, the size ASD wants by 2030.`;

  const icon = (ok) => {
    const span = h("span", { class: "au-icon", "aria-hidden": "true" });
    span.innerHTML = ok ? ICONS.good : ICONS.warn; // static markup, no data in it
    return span;
  };
  const head = ["Organisation", "Sector", "Host", "Hosted by", "TLS", "Hybrid ML-KEM"];
  const rows = [...sites]
    .sort((a, b) => sectorOrder.indexOf(a.sector) - sectorOrder.indexOf(b.sector) || a.name.localeCompare(b.name))
    .map((s) =>
      h(
        "tr",
        {},
        h("td", { text: s.name }),
        h("td", { text: s.sector }),
        h("td", {}, h("code", { text: s.final_host })),
        h("td", { text: auProvider(s) }),
        h("td", { text: (s.tls_version || "").replace("TLSv", "") }),
        h("td", { class: "au-status" }, icon(s.pq), document.createTextNode(auReason(s))),
      ),
    );
  $("#au-table").replaceChildren(
    h("caption", { class: "visually-hidden", text: "Australian websites tested for hybrid ML-KEM" }),
    h("thead", {}, h("tr", {}, ...head.map((c) => h("th", { scope: "col", text: c })))),
    h("tbody", {}, ...rows),
  );
}

// ---------------------------------------------------------------------------
// 8. When to migrate: threat estimates (data/threat.json), Mosca's inequality, trade-offs
// ---------------------------------------------------------------------------
const THREAT_FILE = "data/threat.json";
const fmtQubits = (n) => (n >= 1e6 ? `${Number((n / 1e6).toFixed(1))}M` : n >= 1000 ? `${Math.round(n / 1000)}K` : String(n));
const boundSign = (e) => (e.bound === "under" ? "<" : e.bound === "about" ? "≈" : "");
const shortRuntime = (r) =>
  ({ "about 8 hours": "8 h", "under a week": "<1 week", minutes: "minutes", "about 3.7 days (expected)": "3.7 days" })[r] || "";
const monthYear = (ym) => new Date(`${ym}-01T00:00:00Z`).toLocaleDateString("en-AU", { month: "short", year: "numeric", timeZone: "UTC" });

function markerIcon(shape, hollow) {
  const svg = svgEl("svg", { width: 14, height: 14, viewBox: "0 0 14 14", "aria-hidden": "true" });
  const cls = hollow ? "mk-hollow" : "f-classical";
  if (shape === "diamond") svgEl("path", { d: "M7 1.5 L12.5 7 L7 12.5 L1.5 7 Z", class: cls }, svg);
  else svgEl("circle", { cx: 7, cy: 7, r: 5, class: cls }, svg);
  return svg;
}

function renderThreat() {
  const d = state.threat;
  if (!d) return;
  const est = d.estimates;
  $("#threat-legend").replaceChildren(
    h("span", {}, markerIcon("circle", false), document.createTextNode("RSA-2048")),
    h("span", {}, markerIcon("diamond", false), document.createTextNode("256-bit elliptic curve")),
    h("span", {}, markerIcon("circle", true), document.createTextNode("Reported, not yet published")),
    h("span", {}, h("i", { class: "band-key" }), document.createTextNode("Error-correction experiments today")),
  );

  const host = $("#threat-chart");
  const W = Math.max(300, Math.floor(host.clientWidth));
  const narrow = W < 600;
  const left = narrow ? 40 : 52;
  const right = narrow ? 10 : 20;
  const top = 10;
  const bottom = 28;
  const H = narrow ? 300 : 360;
  const plotW = W - left - right;
  const plotH = H - top - bottom;
  const yr0 = 2018.5;
  const yr1 = 2027.5;
  const X = (y) => left + ((y - yr0) / (yr1 - yr0)) * plotW;
  const lo = 1;
  const hi = 8;
  const Y = (q) => top + (1 - (Math.log10(q) - lo) / (hi - lo)) * plotH;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": "Estimated physical qubits needed to break RSA-2048 and 256-bit elliptic curves, by year of estimate" });

  for (let p = lo; p <= hi; p++) {
    const y = Y(10 ** p);
    svgEl("line", { x1: left, x2: W - right, y1: y, y2: y, class: p === lo ? "axis" : "grid" }, svg);
    svgText(svg, left - 8, y + 4, fmtQubits(10 ** p), "t2", "end");
  }
  for (let yr = 2019; yr <= 2027; yr++) {
    if (narrow && yr % 2 === 0) continue;
    svgText(svg, X(yr), H - 8, String(yr), "t2", "middle");
  }
  // Today's machines: a band, not a point, because the experiments differ in kind.
  const t = d.today;
  svgEl("rect", { x: left, y: Y(t.max), width: plotW, height: Math.max(2, Y(t.min) - Y(t.max)), class: "threat-band" }, svg);
  svgText(svg, left + 8, Y(t.max) - 6, narrow ? `Today: ${t.min}–${t.max} qubits` : `${t.label}: ${t.min}–${t.max} qubits`, "t2", "start");

  // Trend through the published RSA estimates.
  const rsa = est.filter((e) => e.target === "RSA-2048" && !e.reported).sort((a, b) => a.year - b.year);
  svgEl("polyline", { points: rsa.map((e) => `${X(e.year)},${Y(e.qubits)}`).join(" "), class: "trend" }, svg);

  for (const e of est) {
    const cx = X(e.year);
    const cy = Y(e.qubits);
    const g = svgEl("g", { class: "row", tabindex: 0, role: "img", "aria-label": `${e.date}, ${e.target}: ${boundSign(e)}${fmtQubits(e.qubits)} physical qubits, ${e.runtime}, ${e.who}` }, svg);
    svgEl("circle", { cx, cy, r: 16, class: "hit" }, g);
    const cls = `bar ${e.reported ? "mk-hollow" : "f-classical"}`;
    if (e.target === "RSA-2048") svgEl("circle", { cx, cy, r: 6, class: cls }, g);
    else svgEl("path", { d: `M${cx} ${cy - 7.5} L${cx + 7.5} ${cy} L${cx} ${cy + 7.5} L${cx - 7.5} ${cy} Z`, class: cls }, g);
    const rt = shortRuntime(e.runtime);
    const label = narrow ? `${boundSign(e)}${fmtQubits(e.qubits)}` : `${boundSign(e)}${fmtQubits(e.qubits)}${rt ? ` · ${rt}` : ""}`;
    const sideRight = e.label_side !== "left";
    svgText(g, sideRight ? cx + 12 : cx - 12, cy + 4, label, "t1 val", sideRight ? "start" : "end");
    attachTip(g, () => ({
      value: `${boundSign(e)}${fmtQubits(e.qubits)} physical qubits`,
      name: `${e.target} · ${e.who}`,
      keyClass: "bg-classical",
      lines: [monthYear(e.date), `Runtime: ${e.runtime}`, e.how, e.reported ? "Reported by the company; not yet published in full" : null],
    }));
  }
  host.replaceChildren(svg);

  const published = est.filter((e) => !e.reported && e.target === "RSA-2048");
  const smallest = Math.min(...published.map((e) => e.qubits));
  $("#threat-note").textContent =
    `The smallest published RSA-2048 estimate (${fmtQubits(smallest)}) is still about ${Math.round(smallest / t.max)} times today's largest error-correction experiment (${t.max} qubits). ` +
    "All estimates assume a 0.1% error rate and a 1-microsecond error-correction cycle, which suits fast-clock hardware such as superconducting or photonic qubits; slower trapped-ion and neutral-atom machines would take longer. Hover a point for its assumptions.";

  const linkCell = (url) => {
    let host2 = url;
    try {
      host2 = new URL(url).hostname.replace(/^www\./, "");
    } catch (err) {
      /* keep raw */
    }
    return h("td", {}, h("a", { href: url, text: host2 }));
  };
  const head = ["Date", "Breaks", "Physical qubits", "Runtime", "Who", "How", "Source"];
  $("#threat-table").replaceChildren(
    h("caption", { class: "visually-hidden", text: "Resource estimates for breaking RSA-2048 and 256-bit elliptic curves" }),
    h("thead", {}, h("tr", {}, ...head.map((c) => h("th", { scope: "col", text: c })))),
    h(
      "tbody",
      {},
      ...est.map((e) =>
        h("tr", {}, h("td", { text: monthYear(e.date) }), h("td", { text: e.target }), h("td", { text: `${boundSign(e)}${nf.format(e.qubits)}` }), h("td", { text: e.runtime }), h("td", { text: e.who + (e.reported ? " (reported)" : "") }), h("td", { class: "wrap", text: e.how }), linkCell(e.source)),
      ),
      ...t.examples.map((x) =>
        h("tr", { class: "today-row" }, h("td", { text: monthYear(x.date) }), h("td", { text: "Today's hardware" }), h("td", { text: nf.format(x.qubits) }), h("td", { text: "—" }), h("td", { text: x.name }), h("td", { class: "wrap", text: x.detail }), linkCell(x.source)),
      ),
    ),
  );

  const sv = d.survey;
  const fill = document.querySelector('[data-fill="survey"]');
  if (fill) {
    fill.replaceChildren(
      document.createTextNode(`${sv.experts} experts surveyed for the `),
      h("a", { href: sv.source, text: sv.name }),
      document.createTextNode(` (published ${monthYear(sv.published)}) put a quantum computer able to break today's public-key cryptography at ${sv.within_10_years.replace("-", "–")} likely within 10 years, and ${sv.within_15_years.replace("-", "–")} within 15.`),
    );
  }
}

const MOSCA_PRESETS = [
  { id: "1", label: "Session data · 1 yr", x: 1 },
  { id: "7", label: "Financial records · 7 yrs", x: 7 },
  { id: "25", label: "Health or identity data · 25 yrs", x: 25 },
  { id: "50", label: "State secrets · 50 yrs", x: 50 },
];
state.mosca = { x: 7, y: 4, z: 10 };
const yrs = (n) => `${n} year${n === 1 ? "" : "s"}`;

function renderMosca() {
  const m = state.mosca;
  for (const k of ["x", "y", "z"]) {
    const input = $(`[data-control="mosca-${k}"]`);
    if (Number(input.value) !== m[k]) input.value = m[k];
    input.oninput = () => {
      m[k] = Number(input.value);
      renderMosca();
    };
    $(`[data-out="mosca-${k}"]`).textContent = yrs(m[k]);
  }
  const preset = MOSCA_PRESETS.find((p) => p.x === m.x);
  seg("mosca-preset", MOSCA_PRESETS, preset ? preset.id : "", (v) => {
    m.x = MOSCA_PRESETS.find((p) => p.id === v).x;
    renderMosca();
  });
  $("#mosca-legend").replaceChildren(
    h("span", {}, h("i", { class: "bg-r2" }), document.createTextNode("Migration (Y)")),
    h("span", {}, h("i", { class: "bg-r4" }), document.createTextNode("Data must stay secret (X)")),
    h("span", {}, h("i", { class: "bg-classical" }), document.createTextNode("Exposed after a quantum computer arrives")),
  );

  const now = new Date().getFullYear();
  const host = $("#mosca-chart");
  const W = Math.max(300, Math.floor(host.clientWidth));
  const narrow = W < 560;
  const labelW = narrow ? 70 : 140;
  const right = 18;
  const top = 26;
  const rowH = 42;
  const barH = 20;
  const plotW = W - labelW - right;
  const end = m.y + m.x;
  const scale = linScale(Math.max(end, m.z) + 1, narrow ? 3 : 6);
  const X = (v) => labelW + scale.map(v) * plotW;
  const H = top + rowH * 2 + 28;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": `Migration ends ${now + m.y}, data must stay secret until ${now + end}, quantum computer assumed in ${now + m.z}` });
  for (const tk of scale.ticks) {
    const x = X(tk);
    if (tk) svgEl("line", { x1: x, x2: x, y1: top - 4, y2: top + rowH * 2, class: "grid" }, svg);
    svgText(svg, x, top + rowH * 2 + 18, String(now + tk), "t2", tk === 0 ? "start" : "middle");
  }
  svgEl("line", { x1: labelW, x2: labelW, y1: top - 4, y2: top + rowH * 2, class: "axis" }, svg);

  const row = (i, label) => {
    const cy = top + i * rowH + rowH / 2;
    svgText(svg, labelW - 10, cy + 4, label, "t1 lbl", "end");
    return cy;
  };
  const seg2 = (cy, a, b, cls, text, light) => {
    if (b <= a) return;
    const x0 = X(a);
    const x1 = X(b);
    svgEl("rect", { x: x0, y: cy - barH / 2, width: Math.max(1, x1 - x0 - 2), height: barH, rx: 3, class: cls }, svg);
    if (text && x1 - x0 > text.length * 6.6 + 12) svgText(svg, x0 + 7, cy + 4, text, light ? "ink-dark" : "ink-light", "start");
  };
  const c0 = row(0, narrow ? "Data" : "Your data");
  seg2(c0, 0, m.y, "f-r2", `Migrate · ${yrs(m.y)}`, false);
  seg2(c0, m.y, end, "f-r4", `Keep secret · ${yrs(m.x)}`, true);
  const c1 = row(1, narrow ? "Risk" : "Exposure");
  if (end > m.z) seg2(c1, m.z, end, "f-classical", `${yrs(end - m.z)} exposed`, true);
  const zx = X(m.z);
  svgEl("line", { x1: zx, x2: zx, y1: top - 12, y2: top + rowH * 2, class: "zline" }, svg);
  svgText(svg, zx, top - 15, `Quantum computer? ${now + m.z}`, "t1 val", zx > W - 120 ? "end" : "middle");
  host.replaceChildren(svg);

  const items = [];
  if (end > m.z) {
    items.push(statusItem("crit", `At risk: data encrypted when your migration ends (${now + m.y}) must stay secret until ${now + end}, ${yrs(end - m.z)} after a quantum computer could arrive (${now + m.z}). Anything encrypted with classical keys before then is exposed for longer.`));
  } else if (m.z - end <= 2) {
    items.push(statusItem("warn", `Tight: secrecy ends in ${now + end}, only ${yrs(m.z - end)} before a quantum computer could arrive (${now + m.z}).`));
  } else {
    items.push(statusItem("good", `Safe margin: secrecy ends in ${now + end}, ${yrs(m.z - end)} before a quantum computer could arrive (${now + m.z}).`));
  }
  $("#mosca-status").replaceChildren(...items);
}

function renderTradeoffs() {
  const x = find("kem", "X25519");
  const mk = find("kem", "ML-KEM-768");
  const sp = document.querySelector('[data-fill="tr-speed"]');
  if (sp && x && mk) {
    sp.textContent = `a full ML-KEM-768 exchange took ${fmtTime(OPS.kem[3].get(mk))}, against ${fmtTime(OPS.kem[3].get(x))} for X25519`;
  }
  const ce = document.querySelector('[data-fill="tr-cert"]');
  if (ce && state.tlsData) {
    const pq = state.tlsData.configs.find((c) => c.id === "hybrid-mldsa65");
    const ec = state.tlsData.configs.find((c) => c.id === "hybrid-ecdsa");
    if (pq && ec) ce.textContent = `ML-DSA-65 certificates add ${((pq.bytes.total - ec.bytes.total) / 1000).toFixed(1)} KB to a measured handshake`;
  }
}

// ---------------------------------------------------------------------------
// Method: environment and full tables
// ---------------------------------------------------------------------------
function renderMethod() {
  const d = state.data;
  const e = d.environment;
  const dl = $("#env");
  const pairs = [
    ["CPU", `${e.cpu} (${e.cpu_count} logical cores)`],
    ["System", e.os],
    ["Setup", e.note],
    ["liboqs", `${e.liboqs} (liboqs-python ${e.liboqs_python})`],
    ["OpenSSL", `${e.openssl} (cryptography ${e.cryptography})`],
    ["Python", e.python],
    ["Run", `${d.generated_at.replace("T", " ").replace("+00:00", " UTC")}, ${d.duration_s} s`],
  ];
  const build = $("#build-note");
  if (build) {
    build.textContent = /portable C/i.test(e.note || "")
      ? "This run used a Windows build of liboqs made with the Zig C compiler: portable C code, without the AVX2-optimised implementations, so post-quantum timings are pessimistic."
      : "liboqs is built with OQS_DIST_BUILD: optimised AVX2 code where the CPU supports it, chosen at run time.";
  }
  dl.replaceChildren(...pairs.filter((p) => p[1]).flatMap(([k, v]) => [h("dt", { text: k }), h("dd", { text: v })]));

  const timeCell = (tm) => h("td", {}, document.createTextNode(fmtTime(tm.median_us)), h("div", { class: "iqr", text: `${fmtTime(tm.p25_us)} – ${fmtTime(tm.p75_us)}` }));
  const nameCell = (r) => h("td", {}, h("span", { class: `dot bg-${r.group}` }), document.createTextNode(r.name));
  const lvl = (r) => (r.nist_level ? String(r.nist_level) : "none");
  const byteCell = (b) => h("td", { text: nf.format(b) });

  const kemHead = ["Algorithm", "Family", "NIST level", "Public key (B)", "Ciphertext (B)", "Secret key (B)", "Key gen", "Encaps", "Decaps"];
  const sigHead = ["Algorithm", "Family", "NIST level", "Public key (B)", "Signature (B)", "Secret key (B)", "Key gen", "Sign", "Verify"];
  const head = (cols) => h("thead", {}, h("tr", {}, ...cols.map((c) => h("th", { scope: "col", text: c }))));

  const kemRows = rowsFor("kem", true).map((r) =>
    h("tr", {}, nameCell(r), h("td", { text: r.family }), h("td", { text: lvl(r) }), byteCell(r.sizes.public_key), byteCell(r.sizes.ciphertext), byteCell(r.sizes.secret_key), timeCell(r.timings.keygen), timeCell(r.timings.encaps), timeCell(r.timings.decaps)),
  );
  const sigRows = rowsFor("sig", true).map((r) =>
    h("tr", {}, nameCell(r), h("td", { text: r.family }), h("td", { text: lvl(r) }), byteCell(r.sizes.public_key), h("td", { text: nf.format(r.sizes.signature) + (r.sizes.signature_max ? ` (max ${nf.format(r.sizes.signature_max)})` : "") }), byteCell(r.sizes.secret_key), timeCell(r.timings.keygen), timeCell(r.timings.sign), timeCell(r.timings.verify)),
  );
  $("#table-kem").replaceChildren(h("caption", { class: "visually-hidden", text: "Key-exchange results" }), head(kemHead), h("tbody", {}, ...kemRows));
  $("#table-sig").replaceChildren(h("caption", { class: "visually-hidden", text: "Signature results" }), head(sigHead), h("tbody", {}, ...sigRows));

  $("#generated").textContent = `Results generated ${d.generated_at.slice(0, 10)} on ${e.cpu}.`;
}

// ---------------------------------------------------------------------------
// Article furniture: Figure 1 squares, contents highlighting, copy BibTeX
// ---------------------------------------------------------------------------
function renderHero() {
  const host = $("#hero-squares");
  const x = state.data && find("kem", "X25519");
  const mk = state.data && find("kem", "ML-KEM-768");
  if (!host || !x || !mk) return;
  const W = Math.max(280, Math.floor(host.clientWidth));
  const s = W < 560 ? 12 : 16;
  const pitch = s + 4;
  const cols = Math.max(8, Math.floor((W + 4) / pitch));
  const blocks = [
    { label: `X25519 public key · ${nf.format(x.sizes.public_key)} bytes`, n: x.sizes.public_key / 32, cls: "f-classical" },
    { label: `ML-KEM-768 public key · ${nf.format(mk.sizes.public_key)} bytes · ${fmtRatio(mk.sizes.public_key / x.sizes.public_key)} larger`, n: mk.sizes.public_key / 32, cls: "f-pq" },
  ].map((b) => ({ ...b, lines: Math.ceil(b.n / cols) }));
  const H = blocks.reduce((a, b) => a + 24 + b.lines * pitch + 16, 0);
  const svg = svgEl("svg", {
    viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img",
    "aria-label": `An X25519 public key is ${x.sizes.public_key} bytes, one square; an ML-KEM-768 public key is ${mk.sizes.public_key} bytes, ${mk.sizes.public_key / 32} squares`,
  });
  if (state.heroDrawn) svg.classList.add("no-anim"); // animate once, not on every resize
  let y = 0;
  let k = 0;
  for (const b of blocks) {
    svgText(svg, 0, y + 15, b.label, "t1 lbl", "start");
    y += 24;
    const g = svgEl("g", { class: b.cls }, svg);
    const full = Math.floor(b.n);
    for (let i = 0; i < Math.ceil(b.n); i++) {
      const w = i < full ? s : s * (b.n - full);
      const r = svgEl("rect", { x: (i % cols) * pitch, y: y + Math.floor(i / cols) * pitch, width: w, height: s, rx: 2.5, class: "sq" }, g);
      r.style.animationDelay = `${k++ * 22}ms`;
    }
    y += b.lines * pitch + 16;
  }
  host.replaceChildren(svg);
  state.heroDrawn = true;
}

function setupToc() {
  const links = [...document.querySelectorAll(".side-toc a[href^='#']")];
  const secs = links.map((a) => document.getElementById(a.getAttribute("href").slice(1)));
  let ticking = false;
  const update = () => {
    ticking = false;
    let idx = 0;
    secs.forEach((sec, i) => {
      if (sec && sec.getBoundingClientRect().top <= 140) idx = i;
    });
    links.forEach((a, i) => a.classList.toggle("active", i === idx));
  };
  addEventListener(
    "scroll",
    () => {
      if (!ticking) {
        ticking = true;
        requestAnimationFrame(update);
      }
    },
    { passive: true },
  );
  update();
}

// Margin notes sit inside their paragraph so they float beside it on wide screens.
// On narrow screens that would split a sentence, so move each note to just after its
// paragraph (in order), and put it back when the screen is wide again.
function placeSidenotes() {
  const narrow = innerWidth < 1000;
  const lastAfter = new Map();
  for (const note of document.querySelectorAll(".sidenote")) {
    if (!note._home) {
      note._home = document.createComment("sidenote");
      note.before(note._home);
      note._para = note.closest("p");
    }
    if (!note._para) continue;
    if (narrow) {
      const anchor = lastAfter.get(note._para) || note._para;
      anchor.after(note);
      lastAfter.set(note._para, note);
    } else if (!note._para.contains(note)) {
      note._home.after(note);
    }
  }
}

function setupCopy() {
  for (const btn of document.querySelectorAll(".copy-btn")) {
    const label = btn.textContent;
    btn.addEventListener("click", async () => {
      const text = document.getElementById(btn.dataset.copy).textContent;
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied";
      } catch (err) {
        btn.textContent = "Select the text to copy";
      }
      setTimeout(() => (btn.textContent = label), 2000);
    });
  }
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
function renderAll() {
  renderTiles();
  renderHero();
  renderSizes();
  renderUnits();
  renderAnatomy();
  renderSpeed();
  renderTls();
  renderMethod();
}

function setupTheme() {
  const btn = $(".theme-toggle");
  btn.addEventListener("click", () => {
    const current = document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("theme", next);
    } catch (e) {
      /* private mode: theme just won't persist */
    }
  });
}

async function loadJson(file) {
  const res = await fetch(file, { cache: "no-cache" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function main() {
  setupTheme();
  setupToc();
  setupCopy();
  placeSidenotes();
  addEventListener("resize", placeSidenotes);
  const runId = new URLSearchParams(location.search).get("run");
  const run = Object.prototype.hasOwnProperty.call(RUNS, runId) ? RUNS[runId] : RUNS.main;
  const threatLoad = loadJson(THREAT_FILE).then(
    (d) => ({ d }),
    (err) => ({ err }),
  );
  const auLoad = loadJson(AU_FILE).then(
    (d) => ({ d }),
    (err) => ({ err }),
  );
  const tlsLoad = loadJson(TLS_FILE).then(
    (d) => ({ d }),
    (err) => ({ err }),
  );
  const implLoad = loadJson(IMPL_FILE).catch(() => null); // without it the block stays hidden
  try {
    state.data = await loadJson(run.file);
  } catch (err) {
    $("#loading").textContent = `Could not load ${run.file} (${err.message}). If you opened this file directly, serve the docs folder over HTTP instead, e.g. "python -m http.server" inside docs/.`;
    $("#hs-loading").textContent = "";
    return;
  }
  $("#loading").remove();
  if (run.label) {
    const banner = h("p", { class: "run-banner" }, document.createTextNode(`You are viewing a second run: ${run.label}. `), h("a", { href: "./", text: "Back to the main results" }));
    $(".hero").insertBefore(banner, $("#tiles"));
  }
  renderAll();

  if (!run.label) {
    state.implData = await implLoad;
    renderImplementations();
    renderPairs();
  }

  const tls = await tlsLoad;
  if (tls.err) {
    $("#hs-loading").textContent = `Could not load ${TLS_FILE} (${tls.err.message}).`;
  } else {
    state.tlsData = tls.d;
    $("#hs-loading").remove();
    $("#hs-body").hidden = false;
    renderHandshake();
    renderTls(); // its ClientHello note uses the measured hello size
  }

  const au = await auLoad;
  if (au.err) {
    $("#au-loading").textContent = `Could not load ${AU_FILE} (${au.err.message}).`;
  } else {
    state.auData = au.d;
    $("#au-loading").remove();
    $("#au-body").hidden = false;
    renderAustralia();
  }

  const threat = await threatLoad;
  if (threat.err) {
    $("#threat-loading").textContent = `Could not load ${THREAT_FILE} (${threat.err.message}).`;
  } else {
    state.threat = threat.d;
    $("#threat-loading").remove();
    $("#threat-body").hidden = false;
    renderThreat();
    renderMosca();
  }
  renderTradeoffs();

  let frame = 0;
  let lastW = $("main").clientWidth;
  new ResizeObserver(() => {
    const w = $("main").clientWidth;
    if (w === lastW) return;
    lastW = w;
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      renderHero();
      renderSizes();
      renderUnits();
      renderAnatomy();
      renderSpeed();
      renderTls();
      renderHandshake();
      renderAustralia();
      renderThreat();
      if (state.threat) renderMosca();
    });
  }).observe($("main"));
}

main();
