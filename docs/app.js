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

const GROUP_ORDER = { classical: 0, hybrid: 1, pq: 2 };
const GROUP_LABEL = {
  classical: "Classical (broken by Shor)",
  hybrid: "Hybrid",
  pq: "Post-quantum",
};
const LEVEL_TEXT = { 1: "≈ AES-128", 2: "≈ SHA-256 collisions", 3: "≈ AES-192", 4: "≈ SHA-384 collisions", 5: "≈ AES-256" };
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
  const labelW = narrow ? 118 : 200;
  const valueW = narrow ? 62 : 132;
  const rowH = narrow ? 30 : 40;
  const barH = narrow ? 14 : 16;
  const top = 6;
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
  const scale = cfg.scale === "log" ? logScale(Math.min(...vals), Math.max(...vals)) : linScale(Math.max(...vals), narrow ? 3 : 5);
  const X = (v) => plotX + scale.map(v) * plotW;

  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": cfg.ariaLabel });
  const grid = svgEl("g", {}, svg);
  for (const tk of scale.ticks) {
    const x = X(tk);
    if (tk !== scale.lo) svgEl("line", { x1: x, x2: x, y1: top - 2, y2: plotBottom, class: "grid" }, grid);
    svgText(grid, x, plotBottom + 17, cfg.fmtTick(tk, scale.hi), "t2", tk === scale.lo ? "start" : "middle");
  }
  svgEl("line", { x1: plotX, x2: plotX, y1: top - 2, y2: plotBottom, class: "axis" }, grid);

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
  return `NIST level ${r.nist_level} (${LEVEL_TEXT[r.nist_level]})`;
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
      detail: `ML-KEM-768 vs X25519, full exchange: ${fmtTime(a)} vs ${fmtTime(b)}${/portable C/i.test(state.data.environment.note || "") ? " (Windows portable-C build, see Method)" : ""}`,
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
    const a = OPS.kem[3].get(mk);
    const b = OPS.kem[3].get(x);
    const verdict = a < b * 0.87 ? `${fmtRatio(b / a)} faster than` : a > b * 1.15 ? `${fmtRatio(a / b)} slower than` : "about as fast as";
    span.textContent = `In this run a full ML-KEM-768 exchange took ${fmtTime(a)}, ${verdict} X25519 (${fmtTime(b)}), while generating one RSA-2048 key took ${fmtTime(t(rsa, "keygen"))}.`;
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
    attachTip(seg, () => ({ value: fmtBytesLong(p.bytes), name: `${p.name}: ${p.desc}`, keyClass: `bg-${cls}`, lines: [`= ${p.formula}`, `${Math.round((100 * p.bytes) / total)}% of the ${item.title.toLowerCase()}`] }));
    bar.append(seg);
  });
  wrap.append(bar);
  const ul = h("ul", { class: "anat-legend" });
  item.parts.forEach((p, i) => {
    ul.append(
      h("li", {}, h("i", { class: `bg-${RAMP[i % RAMP.length]}` }), h("span", {}, h("strong", { text: `${p.name} ` }), document.createTextNode(p.desc)), h("span", { class: "num", text: fmtBytes(p.bytes) }), h("span", { class: "formula", text: `= ${p.formula}` })),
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
  if (sel.client > 1000) {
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
// Boot
// ---------------------------------------------------------------------------
function renderAll() {
  renderTiles();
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

async function main() {
  setupTheme();
  const runId = new URLSearchParams(location.search).get("run");
  const run = Object.prototype.hasOwnProperty.call(RUNS, runId) ? RUNS[runId] : RUNS.main;
  try {
    const res = await fetch(run.file, { cache: "no-cache" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.data = await res.json();
  } catch (err) {
    $("#loading").textContent = `Could not load ${run.file} (${err.message}). If you opened this file directly, serve the docs folder over HTTP instead, e.g. "python -m http.server" inside docs/.`;
    return;
  }
  $("#loading").remove();
  if (run.label) {
    const banner = h("p", { class: "run-banner" }, document.createTextNode(`You are viewing a second run: ${run.label}. `), h("a", { href: "./", text: "Back to the main results" }));
    $(".hero").insertBefore(banner, $("#tiles"));
  }
  renderAll();

  let frame = 0;
  let lastW = $("main").clientWidth;
  new ResizeObserver(() => {
    const w = $("main").clientWidth;
    if (w === lastW) return;
    lastW = w;
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      renderSizes();
      renderUnits();
      renderAnatomy();
      renderSpeed();
      renderTls();
    });
  }).observe($("main"));
}

main();
