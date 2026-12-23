/* The readiness report page. Rules live in rules.js; this file only loads files and draws.
   Everything taken from a CBOM is inserted as text, never as HTML. */
import { analyse, countByStatus, ISM, parseCbom, QUESTIONS, rank, STATUS, STATUS_ORDER } from "./rules.js";

const $ = (sel, root = document) => root.querySelector(sel);
const nf = new Intl.NumberFormat("en-US");
const SAMPLES = {
  example: { file: "samples/example-organisation.json", note: "Fictional organisation: every system and file in it is made up." },
  paramiko: {
    file: "samples/paramiko-5.1.0.cbom.json",
    name: "paramiko 5.1.0",
    note: "Real scan of the source code of paramiko 5.1.0, a widely used Python SSH library, made with CBOMkit 3.0.0-beta.3 on 23 December 2026.",
  },
};
const MAX_PLACES = 4;
const MAX_CERTIFICATES = 3;
const NOTHING = "Nothing found outside test files and public root certificates";

const state = { systems: [], note: "", includeTests: false, sizes: null, tls: null };

// ---------------------------------------------------------------------------
// DOM helpers
// ---------------------------------------------------------------------------
function h(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (v !== undefined && v !== null && v !== false) n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) if (c !== null && c !== undefined) n.append(c);
  return n;
}
const ICONS = {
  good: '<circle cx="8" cy="8" r="8" fill="var(--good)"/><path d="M4.5 8.2l2.3 2.3 4.7-4.9" stroke="#fff" stroke-width="1.8" fill="none" stroke-linecap="round" stroke-linejoin="round"/>',
  warn: '<path d="M8 1l7.5 13.5H.5z" fill="var(--warn)"/><path d="M8 6v4" stroke="#0b0b0b" stroke-width="1.8" stroke-linecap="round"/><circle cx="8" cy="12.3" r="1" fill="#0b0b0b"/>',
  crit: '<circle cx="8" cy="8" r="8" fill="var(--crit)"/><path d="M5.2 5.2l5.6 5.6M10.8 5.2l-5.6 5.6" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/>',
  ask: '<circle cx="8" cy="8" r="7.2" fill="none" stroke="var(--text-2)" stroke-width="1.6"/><path d="M5.9 6.2a2.1 2.1 0 1 1 3 1.9c-.6.3-.9.7-.9 1.3" stroke="var(--text-2)" stroke-width="1.6" fill="none" stroke-linecap="round"/><circle cx="8" cy="11.8" r=".95" fill="var(--text-2)"/>',
};
function icon(kind) {
  const s = h("span", { class: "rd-icon", "aria-hidden": "true" });
  s.innerHTML = `<svg width="16" height="16" viewBox="0 0 16 16">${ICONS[kind]}</svg>`; // static markup, no data in it
  return s;
}
const plural = (n, one, many = `${one}s`) => `${nf.format(n)} ${n === 1 ? one : many}`;
const list = (a) => (a.length < 2 ? a.join("") : `${a.slice(0, -1).join(", ")} and ${a[a.length - 1]}`);

// ---------------------------------------------------------------------------
// Measured cost of a replacement, from the benchmark's own results
// ---------------------------------------------------------------------------
const row = (kind, name) => state.sizes?.[kind]?.find((r) => r.name === name);
const sent = (r) => r.sizes.public_key + r.sizes.ciphertext;
const MEASURED_CURVES = new Set(["P-256", "P-384"]);

function cost(f) {
  if (!f.target || !state.sizes) return [];
  const a = f.algorithm;
  const out = [];
  if (a.use === "exchange" || a.use === "either") {
    const name = a.family === "hybrid" ? (/^X25519MLKEM768$/i.test(a.label) ? "X25519 + ML-KEM-768" : null) : MEASURED_CURVES.has(a.curve) ? `ECDH ${a.curve}` : a.label;
    const from = row("kem", name);
    const to = row("kem", "ML-KEM-1024");
    if (from && to) out.push(["Key exchange", sent(from), sent(to)]);
  }
  if (a.use === "signature" || a.use === "either") {
    const from = row("sig", MEASURED_CURVES.has(a.curve) ? `ECDSA ${a.curve}` : a.label);
    const to = row("sig", "ML-DSA-87");
    if (from && to) out.push(["Signature", from.sizes.signature, to.sizes.signature]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------
function analysed() {
  return state.systems.map((s) => ({ ...s, ...analyse(s.bom, { includeTests: state.includeTests }) }));
}

function renderSummary(systems) {
  const all = systems.flatMap((s) => s.findings);
  const counts = countByStatus(all);
  const broken = systems.filter((s) => s.broken.length);
  const work = systems.filter((s) => s.work.length);
  const one = systems.length === 1;
  let text;
  if (!all.length) text = NOTHING;
  else if (broken.length) {
    text = one
      ? `${systems[0].name} uses ${plural(broken[0].broken.length, "algorithm")} that a quantum computer would break`
      : `${broken.length} of ${systems.length} systems ${broken.length === 1 ? "uses" : "use"} algorithms that a quantum computer would break`;
  } else if (work.length) text = one ? `${systems[0].name} has algorithms to replace by the end of 2030` : `${work.length} of ${systems.length} systems ${work.length === 1 ? "has" : "have"} algorithms to replace by the end of 2030`;
  else text = counts.check ? "Nothing to replace was confirmed, but some items need checking" : "Everything found meets the 2030 target";
  $("#verdict").textContent = text;
  $("#source").textContent = state.note;
  $("#tiles").replaceChildren(
    ...STATUS_ORDER.map((s) => h("div", { class: `tile${counts[s] ? "" : " is-zero"}` }, h("div", { class: "tile-value", text: nf.format(counts[s]) }), h("div", { class: "tile-label" }, icon(STATUS[s].icon), h("span", { text: STATUS[s].label })))),
  );
  $("#tiles-note").textContent = one ? "Number of different algorithms, not the number of places they are used." : "Number of different algorithms, added up over the systems.";

  const tests = systems.reduce((n, s) => n + s.testPlaces, 0);
  $("#tests-wrap").hidden = !tests;
  $("#tests-label").textContent = `Include test and example files (${plural(tests, "place")})`;
}

function places(ps) {
  const label = (p) => `${p.path || "no file given"}${p.line ? `:${p.line}` : ""}`;
  const uniq = [...new Set(ps.map(label))];
  if (!uniq.length) return h("span", { class: "small", text: "Not given" });
  const item = (t) => h("li", {}, h("code", { text: t }));
  const first = h("ul", { class: "places" }, uniq.slice(0, MAX_PLACES).map(item));
  if (uniq.length <= MAX_PLACES) return first;
  return h("div", {}, first, h("details", { class: "more" }, h("summary", { text: `${uniq.length - MAX_PLACES} more` }), h("ul", { class: "places" }, uniq.slice(MAX_PLACES).map(item))));
}

function findingRow(f) {
  const st = STATUS[f.status];
  const costs = cost(f);
  return h(
    "tr",
    {},
    h("th", { scope: "row", text: f.algorithm.label }),
    h("td", { "data-label": "Status" }, h("span", { class: "rd-status" }, icon(st.icon), h("span", { text: st.label }))),
    h(
      "td",
      { class: "wrap", "data-label": "Why" },
      `${f.why} `,
      f.unsure ? null : h("span", { class: "ids" }, f.controls.map((id) => h("a", { href: `#${id}`, text: id }))),
    ),
    h(
      "td",
      { class: "wrap", "data-label": "Replace with" },
      f.unsure || !f.target ? "–" : f.target,
      f.unsure ? null : costs.map(([what, a, b]) => h("span", { class: "cost", text: `${what}: ${nf.format(a)} → ${nf.format(b)} bytes` })),
    ),
    h("td", { class: "wrap", "data-label": "Where" }, places(f.places)),
  );
}

function reasons(s, only) {
  if (!s.findings.length) return `${NOTHING}.`;
  if (!s.work.length) return s.findings.some((f) => f.status === "check") ? "Nothing to replace was confirmed. Work through the items to check by hand." : "Nothing to replace.";
  const yes = s.yes.map((q) => q.reason);
  const parts = [];
  if (s.harvest) {
    // An RSA or EC key may be for signing only; the scan does not always say.
    const sure = s.exchange.filter((f) => f.algorithm.use === "exchange");
    const names = list((sure.length ? sure : s.exchange).map((f) => f.algorithm.label));
    parts.push(`Data recorded today could be decrypted later: it must stay secret beyond 2030 and ${sure.length ? "is" : "may be"} exchanged with ${names}.`);
  }
  const rest = s.harvest ? yes.filter((r) => !/secret/.test(r)) : yes;
  if (rest.length) parts.push(`${s.harvest ? "Also, " : ""}${list(rest)}.`.replace(/^./, (c) => c.toUpperCase()));
  if (s.today.length) parts.push(`${list(s.today.map((f) => f.algorithm.label))} ${s.today.length === 1 ? "is" : "are"} not approved today, so fix ${s.today.length === 1 ? "it" : "them"} without waiting for 2030.`);
  if (!parts.length && only) return `${list(s.work.map((f) => f.algorithm.label))} ${s.work.length === 1 ? "loses" : "lose"} approval after 2030.`;
  return parts.join(" ") || "No question answered yes, so it can follow the others.";
}

function systemItem(s, i, open, only) {
  const boxes = QUESTIONS.map((q) =>
    h("label", { class: "check" }, h("input", { type: "checkbox", "data-system": s.id, "data-question": q.id, checked: Boolean(s.answers[q.id]) }), h("span", { text: q.label })),
  );
  const table = h(
    "table",
    { class: "data findings-table" },
    h("caption", { class: "visually-hidden", text: `Algorithms in ${s.name}` }),
    h("thead", {}, h("tr", {}, ["Algorithm", "Status", "Why", "Replace with", "Where"].map((t) => h("th", { scope: "col", text: t })))),
    h("tbody", {}, s.findings.map(findingRow)),
  );
  const notes = [];
  if (s.guessedPlaces.length) {
    const g = s.guessedPlaces[0];
    const more = s.guessedPlaces.length - 1;
    notes.push(h("p", { class: "small" }, "The scanner was guessing at ", h("code", { text: `${g.path}:${g.line}` }), `, which it reports as ${list(g.names)}${more ? `, and at ${plural(more, "other line")}` : ""}. Those lines are not counted as confirmed uses.`));
  }
  const late = s.certificates.late.map((c) => h("p", { class: "rd-cert" }, icon("warn"), h("span", { text: `Certificate ${c.name} is valid until ${c.until}, past the end of 2030, and relies on ${list(c.algorithms)}.` })));
  notes.push(...late.slice(0, MAX_CERTIFICATES));
  if (late.length > MAX_CERTIFICATES) {
    notes.push(h("details", { class: "more more-certs" }, h("summary", { text: `${late.length - MAX_CERTIFICATES} more certificates valid past 2030` }), late.slice(MAX_CERTIFICATES)));
  }
  if (s.publicCertificates) {
    notes.push(h("p", { class: "small", text: `${plural(s.publicCertificates, "public root or intermediate certificate")} left out: the certificate authorities that run them will replace them.` }));
  }
  const n = s.work.length;
  return h(
    "li",
    { class: "system", id: `system-${s.id}` },
    h("div", { class: "system-head" }, h("span", { class: "rank", "aria-hidden": "true", text: String(i + 1) }), h("div", {}, h("h3", { text: s.name }), h("p", { class: "why", text: reasons(s, only) }))),
    h("fieldset", { class: "questions" }, h("legend", { class: "visually-hidden", text: `Questions about ${s.name}` }), boxes),
    ...notes,
    s.findings.length
      ? h("details", { class: "system-detail", "data-detail": s.id, open }, h("summary", { text: `${plural(s.findings.length, "algorithm")}, ${n ? `${nf.format(n)} to replace` : "none to replace"}` }), h("div", { class: "table-wrap" }, table))
      : null,
  );
}

function renderSystems(systems) {
  const host = $("#systems");
  const before = new Map([...host.querySelectorAll("[data-detail]")].map((d) => [d.dataset.detail, d.open]));
  host.replaceChildren(...systems.map((s, i) => systemItem(s, i, before.get(String(s.id)) ?? i === 0, systems.length === 1)));
  $("#order-title").textContent = systems.length === 1 ? "What to replace" : "Migration order";
  $("#order-intro").hidden = systems.length === 1;
  host.classList.toggle("single", systems.length === 1);
}

function renderCost(systems) {
  const d = state.tls;
  const usesExchange = systems.some((s) => s.broken.length || s.work.some((f) => f.algorithm.use === "exchange"));
  const pick = (id) => d?.configs.find((c) => c.id === id);
  const today = pick("x25519-ecdsa");
  const end = pick("mlkem1024-mldsa87");
  const rows = [
    [today, "Typical today"],
    [pick("hybrid-ecdsa"), "What browsers negotiate now"],
    [pick("hybrid-mldsa87"), "Hybrid key exchange, ML-DSA-87 certificates"],
    [end, "ML-KEM-1024 and ML-DSA-87, the 2030 target"],
  ].filter(([c]) => c);
  $("#cost").hidden = !(usesExchange && today && rows.length > 1);
  if ($("#cost").hidden) return;
  const last = rows[rows.length - 1][0];
  const rtt = d.settings.rtt_ms;
  const trips = (c) => (c.latency.rtt ? Math.round(c.latency.rtt.round_trips) : null);
  $("#cost-text").textContent =
    `A TLS 1.3 handshake grows from ${nf.format(today.bytes.total)} bytes to ${nf.format(last.bytes.total)} with ${last.label}` +
    (trips(last) > trips(today) ? `, and with a ${rtt} ms round trip it takes ${plural(trips(last), "round trip")} instead of ${trips(today)}.` : ".") +
    (end ? "" : " ML-KEM-1024 key exchange has not been measured in a handshake yet.");
  const cols = ["Handshake", "Combination", "Total bytes", "Server packets", ...(rtt ? [`Time at ${rtt} ms round trip`] : [])];
  $("#cost-table").replaceChildren(
    h("caption", { class: "visually-hidden", text: "Measured TLS handshakes" }),
    h("thead", {}, h("tr", {}, cols.map((t) => h("th", { scope: "col", text: t })))),
    h(
      "tbody",
      {},
      rows.map(([c, role]) =>
        h("tr", {}, h("td", { text: role }), h("td", { text: c.label }), h("td", { text: nf.format(c.bytes.total) }), h("td", { text: nf.format(c.segments.server_flight) }), rtt ? h("td", { text: c.latency.rtt ? `${Math.round(c.latency.rtt.median_ms)} ms` : "–" }) : null),
      ),
    ),
  );
}

function renderControls(systems) {
  const used = new Set(systems.flatMap((s) => s.findings.filter((f) => !f.unsure).flatMap((f) => f.controls)));
  used.add("ISM-2073"); // the transition plan itself
  const ids = Object.keys(ISM.controls).filter((id) => used.has(id));
  $("#controls").replaceChildren(...ids.flatMap((id) => [h("dt", { id, text: id }), h("dd", { text: ISM.controls[id].summary })]));
  const a = $("#ism-release");
  a.textContent = ISM.release;
  a.href = ISM.source;
}

function render() {
  const systems = rank(analysed());
  $("#report").hidden = !systems.length;
  if (!systems.length) return;
  renderSummary(systems);
  renderSystems(systems);
  renderCost(systems);
  renderControls(systems);
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------
function fail(message) {
  const e = $("#error");
  e.textContent = message || "";
  e.hidden = !message;
}
let nextId = 1;
const system = (name, bom, answers = {}) => ({ id: nextId++, name, bom, answers: { ...answers } });

function show(systems, note) {
  state.systems = systems;
  state.note = note;
  state.includeTests = false;
  $("#tests").checked = false;
  $("#systems").replaceChildren();
  render();
}

async function getJson(url) {
  const res = await fetch(url, { cache: "no-cache" });
  if (!res.ok) throw new Error(`Could not load ${url} (HTTP ${res.status}).`);
  return res.json();
}

async function loadSample(id) {
  const s = SAMPLES[id];
  fail("");
  try {
    const d = await getJson(s.file);
    show(d.systems ? d.systems.map((x) => system(x.name, parseCbom(x.cbom), x.answers)) : [system(s.name, parseCbom(d))], s.note);
    for (const b of document.querySelectorAll("[data-sample]")) b.setAttribute("aria-pressed", String(b.dataset.sample === id));
  } catch (err) {
    fail(err.message);
  }
}

async function loadFiles(files) {
  const good = [];
  const bad = [];
  for (const f of files) {
    try {
      const bom = parseCbom(await f.text());
      good.push(system(f.name.replace(/(\.cbom|\.cdx)?\.json$/i, ""), bom));
    } catch (err) {
      bad.push(`${f.name}: ${err.message}`);
    }
  }
  fail(bad.join(" "));
  if (!good.length) return;
  for (const b of document.querySelectorAll("[data-sample]")) b.setAttribute("aria-pressed", "false");
  show(good, `${plural(good.length, "file")} read in this browser: ${list(good.map((s) => s.name))}.`);
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
function setup() {
  $("#files").addEventListener("change", (e) => {
    loadFiles([...e.target.files]);
    e.target.value = ""; // so the same file can be chosen again after a rescan
  });
  const drop = $("#drop");
  let depth = 0;
  for (const type of ["dragenter", "dragover", "dragleave", "drop"]) {
    addEventListener(type, (e) => {
      if (![...(e.dataTransfer?.types || [])].includes("Files")) return;
      e.preventDefault(); // anywhere on the page, or the browser would open the file
      if (type === "dragenter") depth += 1;
      if (type === "dragleave") depth -= 1;
      if (type === "drop") {
        depth = 0;
        loadFiles([...e.dataTransfer.files]);
      }
      drop.classList.toggle("over", depth > 0);
    });
  }
  for (const b of document.querySelectorAll("[data-sample]")) b.addEventListener("click", () => loadSample(b.dataset.sample));
  $("#tests").addEventListener("change", (e) => {
    state.includeTests = e.target.checked;
    render();
  });
  $("#systems").addEventListener("change", (e) => {
    const { system: id, question } = e.target.dataset;
    if (!question) return;
    state.systems.find((s) => String(s.id) === id).answers[question] = e.target.checked;
    render();
    // The list was redrawn in its new order: keep keyboard focus on the same box.
    $(`[data-system="${id}"][data-question="${question}"]`)?.focus({ preventScroll: true });
  });
  // A printed report has nothing to click, so open every section first.
  addEventListener("beforeprint", () => document.querySelectorAll("#systems details").forEach((d) => (d.open = true)));
  $("#print").addEventListener("click", () => print());

  $(".theme-toggle").addEventListener("click", () => {
    const now = document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next = now === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("theme", next);
    } catch {
      /* private mode: the theme just won't persist */
    }
  });
}

setup();
const wanted = new URLSearchParams(location.search).get("sample");
const [sizes, tls] = await Promise.allSettled([getJson("../data/results.json"), getJson("../data/tls.json")]);
state.sizes = sizes.value ?? null; // without them the report still works, only the byte counts are missing
state.tls = tls.value ?? null;
await loadSample(Object.hasOwn(SAMPLES, wanted ?? "") ? wanted : "example");
