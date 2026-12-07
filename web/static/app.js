/* ===================== RACEMAP front-end (vanilla JS) =====================
   Views: start (iframe) · scan (candidates | missing fixes) · compare · driver · settings.
   Endpoints and JSON are unchanged. Nothing is stored in localStorage: theme,
   calls, notes and the activity log live in JS variables for this page only. */
"use strict";

const BOOT = window.RM_BOOT || { version: "", engines: ["heuristic"], versions: ["6.8"], presets: [] };
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const I = (n, c = "") => `<svg class="ic ${c}" aria-hidden="true"><use href="/static/icons.svg#i-${n}"/></svg>`;
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const trunc = (s, n = 18) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n) + "..." : s; };
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const clock = () => new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });

const ENG = { auto: "Auto", heuristic: "Heuristic (offline)", ollama: "Ollama", anthropic: "Anthropic", openai: "OpenAI", gemini: "Gemini" };
const ENG_HINT = { auto: "First ready engine", heuristic: "No key needed", ollama: "Local server", anthropic: "Key in .env", openai: "Key in .env", gemini: "Key in .env" };
const engName = (e) => ENG[e] || e || "--";
const est = (e) => (BOOT.engineStatus || {})[e] || { ready: true, note: ENG_HINT[e] || "" };   // unknown -> leave selectable
const CALLS = { confirmed: ["Confirmed race", "Confirmed"], false_alarm: ["False alarm", "False alarm"], unsure: ["Not sure yet", "Not sure"] };
const SIGNALS = [["Container reach", r => r.container_escape_potential], ["Async hand-off", r => r.workqueue_async], ["Data passed on", r => r.taint_propagated],
  ["Fix missing", r => r.patch_missing], ["Interrupt context", r => !!r.interrupt_context_note], ["Recent change", r => r.recently_modified]];
const PROTECT = [["Lock here", r => r.lock_held], ["Lock in caller", r => r.caller_lock_held], ["Barrier", r => r.barrier_protected],
  ["Private copy", r => r.snapshot_taken], ["Annotation", r => r.annotation_protected]];

const newUi = () => ({ card: null, group: "pattern", sort: "score", search: null, filters: {}, shared: null, open: {}, unfold: {}, sel: -1, evi: {}, noteOpen: false, more: 0 });
/* Which external rule engines the server can actually reach. The shipped Coccinelle
   and Semgrep rules are opt-in, and Coccinelle has no Windows build, so the switch has
   to say what is present rather than offer a run that silently does less. */
const TOOLS = BOOT.tools || {};
const toolsNote = () => {
  const a = [];
  if (TOOLS.spatch) a.push("Coccinelle");
  if (TOOLS.semgrep) a.push("Semgrep");
  return a.length ? `${a.join(" + ")} available` : "neither found on PATH";
};
const anyTool = () => !!(TOOLS.spatch || TOOLS.semgrep);

const S = {
  view: "start", sub: "candidates", theme: "dark",
  cfg: { path: "tests/sample_kernel", llm: BOOT.engines.includes("heuristic") ? "heuristic" : BOOT.engines[0], kver: BOOT.versions.includes("6.8") ? "6.8" : BOOT.versions[0], patchGap: true, ext: false },
  scan: null, live: null, srv: null, busy: null, err: null, editing: false, per: 25,
  missing: [], mf: { page: 1 }, log: [],
  cmp: { old: "tests/sample_kernel_old", new: "tests/sample_kernel_new", data: null, at: "", filter: "all", sort: ["score", -1], q: null, page: 1, err: null },
  drv: { preset: "", file: null, text: null, err: null, drag: false, llm: "heuristic" },
  db: "Known-fix list: ...", cache: { count: null, path: "" },
};
let THEME = "dark";   // resolved theme (JS variable, no localStorage)

/* ---------- helpers ---------- */
const vcls = (v) => v === "likely_race" ? "race" : v === "likely_safe" ? "safe" : v === "triage_error" ? "err" : "review";
const vword = (v) => ({ race: "Likely race", safe: "Likely safe", review: "Needs review", err: "Triage error" }[vcls(v)]);
const vicon = (v) => ({ race: "warning", safe: "check", review: "question", err: "warning" }[vcls(v)]);
const rstep = (s) => s >= 0.95 ? 4 : s >= 0.85 ? 3 : s >= 0.7 ? 2 : 1;
const hasVerdict = (r) => vcls(r.verdict) !== "err";
const fnName = (r) => r.function ? r.function + "()" : (r.pattern_name || "candidate");
const ctx = () => S.view === "driver" ? S.live : S.scan;
const isSrv = () => S.srv === (S.view === "driver" ? "driver" : "scan");
function prep(data) { data.results.forEach((r, i) => { r._i = i; r._k = `${r.file}:${r.line}:${r.pattern_name}:${i}`; }); return data; }
function toast(msg) { const t = document.createElement("div"); t.className = "toast glass"; t.textContent = msg; t.setAttribute("role", "status"); document.body.appendChild(t); setTimeout(() => t.remove(), 1800); }
function addLog(cmd) { S.log.unshift({ ts: new Date().toLocaleTimeString(), cmd, lines: [] }); if (S.log.length > 5) S.log.length = 5; }
function logLine(l) { if (S.log.length) S.log[0].lines.push(l); }
async function jget(url, opt) { const r = await fetch(url, opt); let d = {}; try { d = await r.json(); } catch { /* not json */ } if (!r.ok) throw new Error(d.error || `Request failed (${r.status})`); return d; }

/* ---------- theme ---------- */
function applyTheme() {
  THEME = S.theme === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : S.theme;
  document.documentElement.setAttribute("data-theme", THEME);
  drawGraphNow();
}
matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => { if (S.theme === "system") applyTheme(); });

/* ---------- popovers / tooltips ---------- */
let POP = null;
function closePop() { if (!POP) return; $("#pop").innerHTML = ""; POP.anchor && POP.anchor.classList.remove("open", "sel-open"); POP = null; }
function openPop(anchor, html, o = {}) {
  if (POP && POP.anchor === anchor) { closePop(); return null; }
  closePop();
  const host = $("#pop"); host.innerHTML = html; const el = host.firstElementChild; el.classList.add("glass");
  const a = anchor.getBoundingClientRect(), app = $("#app").getBoundingClientRect();
  const w = el.offsetWidth, h = el.offsetHeight;
  let x = (o.align === "right" ? a.right - w : a.left) - app.left;
  x = Math.max(16 - app.left, Math.min(x, innerWidth - w - 16 - app.left));
  let y = a.bottom + 10 - app.top;
  if (o.up || a.bottom + h + 20 > innerHeight && a.top - h - 10 > 0) y = a.top - h - 10 - app.top;
  el.style.left = x + "px"; el.style.top = y + "px";
  POP = { anchor, el }; anchor.classList.add("open");
  const f = el.querySelector("button, a, input"); if (f && o.focus !== false) f.focus({ preventScroll: true });
  return el;
}
const menu = (items, cur, act, w) => `<div class="menu" role="menu" style="${w ? `width:${w}px` : ""}">` + items.map(([v, label, hint, dis]) =>
  `<button role="menuitemradio" aria-checked="${v === cur}" data-act="${act}" data-v="${esc(v)}" ${dis ? "disabled" : ""}>${v === cur ? I("check", "s14") : ""}<span>${esc(label)}</span>${hint ? `<span class="h">${esc(hint)}</span>` : ""}</button>`).join("") + `</div>`;
document.addEventListener("pointerdown", (e) => { if (POP && !POP.el.contains(e.target) && !POP.anchor.contains(e.target)) closePop(); });
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (POP) { const a = POP.anchor; closePop(); a.focus(); }
  const c = ctx(); if (c && c.ui.noteOpen) { c.ui.noteOpen = false; rCall(); }
});
function showTip(el) { const t = $("#tip"); t.innerHTML = `<b>${esc(el.dataset.tip)}</b><span>${esc(el.dataset.tip2 || "")}</span>`; t.hidden = false;
  const a = el.getBoundingClientRect(), app = $("#app").getBoundingClientRect();
  let x = a.left - app.left; x = Math.min(x, innerWidth - t.offsetWidth - 16 - app.left);
  let y = a.top - t.offsetHeight - 10 - app.top; if (a.top - t.offsetHeight - 10 < 0) y = a.bottom + 10 - app.top;
  t.style.left = Math.max(0, x) + "px"; t.style.top = y + "px"; }
["mouseover", "focusin"].forEach(ev => document.addEventListener(ev, e => { const el = e.target.closest && e.target.closest("[data-tip]"); if (el) showTip(el); }));
["mouseout", "focusout"].forEach(ev => document.addEventListener(ev, e => { if (e.target.closest && e.target.closest("[data-tip]")) $("#tip").hidden = true; }));

/* ===================== view switching ===================== */
function go(v, keepScroll) {
  closePop(); $("#tip").hidden = true;
  if (v === "start" && S.entered) v = "scan";          // the intro plays once per page load
  if (v !== "start") S.entered = true;
  if (v === "settings" && S.view === "settings") v = S.prev || "start";
  if (v !== S.view) S.prev = S.view;
  S.view = v; S.editing = false;
  if (v === "scan" && !S.scan) { S.sub = "candidates"; S.editCfg = { ...S.cfg }; }   // home before the first scan: the form, in place
  const fr = $("#startFrame"); fr.hidden = v !== "start"; $("#app").hidden = v === "start"; document.documentElement.classList.toggle("on-start", v === "start");
  if (v === "start") { try { fr.contentWindow.rmSync && fr.contentWindow.rmSync(S.cfg); fr.contentWindow.focus(); } catch { /* ignore */ } return; }
  render(); if (!keepScroll) scrollTo(0, 0);
  if (v === "settings") { loadCache(); loadDb(); }
}
function render() {
  $$("#nav button").forEach(b => b.dataset.v === S.view ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  $("#setBtn").classList.toggle("on", S.view === "settings");
  rBar();
  const p = $("#page");
  if (S.view === "scan") { if (S.busy && S.busy.kind === "scan") p.innerHTML = scanningHtml("Scanning..."); else if (S.sub === "missing" && S.scan) rMissing(); else rResults(); }
  else if (S.view === "compare") rCompare();
  else if (S.view === "driver") { if (S.busy && S.busy.kind === "live") p.innerHTML = scanningHtml("Checking..."); else if (S.live && !S.drv.input) rResults(); else rDriverInput(); }
  else if (S.view === "settings") rSettings();
  rFoot();
}
const errHtml = (e, btn) => e ? `<div class="err" role="alert">${I("warning")}<b>${esc(e.title)}</b><span>${esc(e.msg)}</span>${btn || ""}</div>` : "";
const stateHtml = (t, p, btn, icon) => `<div class="state">${icon ? `<div class="circ">${I(icon, "s28")}</div>` : ""}<h2>${esc(t)}</h2><p>${esc(p)}</p>${btn || ""}</div>`;
const scanningHtml = (t) => `<div class="head"><h1>${t}</h1></div><div class="prog12" role="progressbar" aria-label="${t}"><i></i></div>
  <div class="stats">${'<div class="skel" style="height:180px"></div>'.repeat(4)}</div>
  <div class="main2"><div class="skel" style="height:260px"></div><div class="skel s2" style="height:260px"></div></div>`;

/* ---------- glass bar ---------- */
const field = (l, v, mono) => `<div class="f"><span class="l">${l}</span><span class="v ${mono ? "mono" : ""}">${v}</span></div>`;
function engineField(b, fixed) {
  if (fixed || !b) return field("Triage engine", esc(fixed || "--"));
  const fb = b.fell_back ? ` <span tabindex="0" style="display:inline-flex;align-items:center;gap:6px" data-tip="${esc(engName(b.requested))} was not available" data-tip2="${esc(b.note)}">${I("warning")}<small>fell back from ${esc(engName(b.requested))}</small></span>` : "";
  return field("Triage engine", esc(engName(b.effective)) + fb);
}
function rBar() {
  const el = $("#bar"); let h = "";
  const busy = S.busy;
  if (S.view === "scan") {
    if (busy && busy.kind === "scan") h = `<div class="bar glass">${field("Scanned tree", esc(busy.cfg.path), 1)}${field("Kernel version", esc(busy.cfg.kver), 1)}${field("Triage engine", esc(engName(busy.cfg.llm)))}${field("Scanned at", "Running")}
      <div class="acts"><span class="elapsed mono" id="elapsed">0:00</span><button class="btn h52" data-act="stop">Stop waiting</button><button class="btn h52 primary" id="runScan" disabled>Scanning...</button></div></div>`;
    else if (S.editing || !S.scan) { if (!S.editCfg) S.editCfg = { ...S.cfg }; h = scanForm(); }
    else if (S.scan) h = `<div class="bar glass">${field("Scanned tree", esc(S.scan.cfg.path), 1)}${field("Kernel version", esc(S.scan.data.kernel_version), 1)}${engineField(S.scan.data.backend)}${field("Scanned at", esc(S.scan.at))}
      <div class="acts"><button class="ibtn s52" data-act="edit" aria-label="Edit scan" title="Edit scan">${I("pencil-simple", "s20")}</button><button class="btn h52 primary" id="runScan" data-act="rerun">Re-run</button></div></div>`;
  } else if (S.view === "compare") {
    const c = S.cmp, b = busy && busy.kind === "diff";
    if (!c.data || S.editing || b) h = `<form class="bar form glass" data-form="diff">
      <div class="f"><label for="diffOld">Older tree</label><input class="inp mono w420" id="diffOld" value="${esc(c.old)}" spellcheck="false" ${b ? "disabled" : ""}></div>
      <div class="f"><label for="diffNew">Newer tree</label><input class="inp mono w420" id="diffNew" value="${esc(c.new)}" spellcheck="false" ${b ? "disabled" : ""}></div>
      <div class="f" title="Comparing two trees runs the offline heuristic over both; there is no engine to choose here."><span class="l">Triage</span><span class="v">Heuristic (offline), both trees</span></div>
      <div class="f"><span class="l">Compared at</span><span class="v t2">${b ? "Running" : c.at ? esc(c.at) : "--"}</span></div>
      <div class="acts">${c.data && !b ? `<button type="button" class="btn h52 text" data-act="cancelEdit">Cancel</button>` : ""}<button class="btn h52 primary" id="runDiff" ${b ? "disabled" : ""}>${b ? "Comparing..." : "Compare"}</button></div></form>`;
    else h = `<div class="bar glass">${field("Older tree", esc(c.old), 1)}${field("Newer tree", esc(c.new), 1)}${field("Triage", "Heuristic (offline), both trees")}${field("Compared at", esc(c.at))}
      <div class="acts"><button class="ibtn s52" data-act="edit" aria-label="Edit comparison" title="Edit comparison">${I("pencil-simple", "s20")}</button><button class="btn h52 primary" id="runDiff" data-act="runDiff">Re-run</button></div></div>`;
  } else if (S.view === "driver" && S.live && !S.drv.input && !(busy && busy.kind === "live")) {
    const L = S.live; h = `<div class="bar glass">${field("Checked file", esc(L.data.filename), 1)}${field("Source", esc(L.label))}${engineField(L.data.backend, L.data.backend ? "" : "Heuristic (offline)")}${field("Checked in", esc(L.data.elapsed_ms + " ms"))}
      <div class="acts"><button class="ibtn s52" data-act="drvEdit" aria-label="Choose another file" title="Choose another file">${I("upload-simple", "s20")}</button><button class="btn h52 primary" id="runLive" data-act="runLive">Re-run</button></div></div>`;
  }
  el.innerHTML = h;
}
function scanForm() {
  const c = S.editCfg;
  return `<form class="bar form glass" data-form="scan">
    <div class="f"><label for="ePath">Kernel source path</label><input class="inp mono w420" id="ePath" value="${esc(c.path)}" spellcheck="false"></div>
    <div class="f"><span class="l" id="eVerL">Kernel version</span><button type="button" class="inp mono w140" data-act="verMenu" aria-labelledby="eVerL">${esc(c.kver)}${I("caret-down", "s16")}</button></div>
    <div class="f"><span class="l" id="eEngL">Triage engine</span><button type="button" class="inp w240" data-act="engMenu" aria-labelledby="eEngL">${esc(engName(c.llm))}${I("caret-down", "s16")}</button></div>
    <div class="f"><span class="l">Known fixes</span><label class="check v"><input type="checkbox" id="ePatch" ${c.patchGap ? "checked" : ""}> Check for missing fixes</label></div>
    <div class="f"><span class="l">Rule engines</span><label class="check v" title="Run the shipped Coccinelle and Semgrep rules instead of the built-in matcher. ${toolsNote()}."><input type="checkbox" id="eExt" ${c.ext ? "checked" : ""}${anyTool() ? "" : " disabled"}> ${anyTool() ? "Use shipped rules" : "Needs spatch or semgrep"}</label></div>
    <div class="acts">${S.scan ? `<button type="button" class="btn h52 text" data-act="cancelEdit">Cancel</button>` : ""}<button class="btn h52 primary" id="runScan">Run scan</button></div></form>
    ${S.scan ? `<p class="barhint">Running again replaces the results below.</p>` : ""}`;
}

/* ===================== results (02 and 05 result) ===================== */
function matches(c, r) {
  const u = c.ui, v = vcls(r.verdict);
  if (u.card === "race" && v !== "race") return false;
  if (u.card === "review" && v !== "review" && v !== "err") return false;
  if (u.card === "safe" && v !== "safe") return false;
  if (u.card === "reviewed" && !c.calls[r._k]) return false;
  if (u.shared && (!r.patch_missing || (r.shared_field !== u.shared && r.cve_id !== u.shared))) return false;
  if (u.search) { const q = u.search.toLowerCase(); if (![fnName(r), r.file, r.pattern_name].some(x => String(x || "").toLowerCase().includes(q))) return false; }
  const f = u.filters, on = (g) => Object.keys(f).filter(k => k.startsWith(g + ":") && f[k]).map(k => k.slice(g.length + 1));
  const fv = on("v"); if (fv.length && !fv.includes(v === "err" ? "review" : v)) return false;
  const fs = on("s"); if (fs.length && !fs.some(n => SIGNALS.find(x => x[0] === n)[1](r))) return false;
  const fp = on("p"); if (fp.length && !fp.some(n => PROTECT.find(x => x[0] === n)[1](r))) return false;
  const fu = on("u"); if (fu.length && !fu.includes(r.subsystem || "other")) return false;
  return true;
}
function visible(c) {
  const rows = c.data.results.filter(r => matches(c, r)), u = c.ui;
  if (u.sort === "confidence") rows.sort((a, b) => (b.confidence ?? -1) - (a.confidence ?? -1) || a._i - b._i);
  else if (u.sort === "location") rows.sort((a, b) => String(a.file).localeCompare(String(b.file)) || a.line - b.line);
  return rows;
}
const gkey = (u, r) => u.group === "file" ? r.file : u.group === "subsystem" ? (r.subsystem || "other") : (r.pattern_name || "--");
function grouped(c) {            // -> [{key, rows}] in display order; null when the list is flat
  const u = c.ui; if (u.group === "none" || u.search || !c.grouped) return null;
  const m = new Map(); for (const r of visible(c)) { const k = gkey(u, r); if (!m.has(k)) m.set(k, []); m.get(k).push(r); }
  const ord = (r) => ({ race: 0, safe: 2 }[vcls(r.verdict)] ?? 1);          // same order as the list draws: races, the rest, then safe
  return [...m].map(([key, rows]) => ({ key, rows: rows.map((r, i) => [r, i]).sort((a, b) => ord(a[0]) - ord(b[0]) || a[1] - b[1]).map(x => x[0]) }));
}
function order(c) { const g = grouped(c); return g ? g.flatMap(x => x.rows) : visible(c); }
function ensureSel(c) {
  const o = order(c); if (!o.length) { c.ui.sel = -1; return; }
  if (!o.some(r => r._i === c.ui.sel)) c.ui.sel = o[0]._i;
  const r = c.data.results[c.ui.sel]; if (c.grouped) c.ui.open[gkey(c.ui, r)] = true;
}
const selRow = (c) => c.ui.sel >= 0 ? c.data.results[c.ui.sel] : null;
const filterCount = (u) => Object.values(u.filters).filter(Boolean).length;

function rResults() {
  const c = ctx(), p = $("#page");
  if (!c) { p.innerHTML = errHtml(S.err) + stateHtml("Nothing scanned yet", "Choose a kernel tree in the bar above and run a scan. Candidates appear here."); return; }
  ensureSel(c);
  p.innerHTML = `${errHtml(S.view === "scan" ? S.err : null, S.view === "scan" ? `<button class="btn" data-act="edit">Edit path</button>` : "")}<div id="rHead"></div><div id="rStats" class="stats"></div><div id="rBody"></div>`;
  rHead(); rStats(); rBody();
}
function rHead() {
  const c = ctx(), d = c.data, scan = S.view === "scan";
  const files = new Set(d.results.map(r => r.file)).size, n = d.summary.candidates;
  const chips = scan ? `<div class="chips"><button class="btn h40 sel">Candidates ${n}</button><button class="btn h40 page" data-act="sub" data-v="missing">Missing fixes ${S.srv === "scan" && S.scan.cfg.patchGap ? S.missing.length : "--"}</button></div>` : "";
  const title = scan ? (n ? `${plural(files, "file")} with findings` : "No candidates") : `${plural(n, "candidate")} in ${esc(d.filename)}`;
  const info = scan ? "" : `<button class="ibtn" aria-label="About single-file checks" data-tip="One file on its own" data-tip2="Checks this file on its own. Callers in other files are not seen, so expect more false alarms than in a full scan.">${I("warning-circle", "s20")}</button>`;
  $("#rHead").innerHTML = `${chips}<div class="head"><h1>${title}${info}</h1><button class="btn h48 page" data-act="export" aria-haspopup="dialog">Export ${I("caret-down", "s16")}</button></div>`;
}
function rStats() {
  const c = ctx(), s = c.data.summary, rows = c.data.results, u = c.ui, n = rows.length;
  const review = rows.filter(r => ["review", "err"].includes(vcls(r.verdict))).length, errs = rows.filter(r => vcls(r.verdict) === "err").length;
  const done = rows.filter(r => c.calls[r._k]).length;
  const card = (k, top, num, sub, extra = "") => `<button class="stat ${u.card === k ? "on" : ""}" data-act="card" data-v="${k}" aria-pressed="${u.card === k}">
    <span class="top">${top}<span class="arr">${I("arrow-up-right")}</span></span><span class="n">${num}</span>${extra}<span class="sub">${u.card === k ? "Shown now" + (sub[1] ? " · " + sub[1] : "") : sub[0]}</span></button>`;
  $("#rStats").innerHTML =
    card("race", `<span class="race" style="display:flex;gap:8px;align-items:center">${I("warning")}Likely race</span>`, s.races, [`${s.races} of ${n} · FP rate ${s.fp_rate}%`, `FP rate ${s.fp_rate}%`]) +
    card("review", `${I("question")}Needs review`, review, [errs ? `${errs} without a verdict` : review ? "Waiting for a second look" : "Nothing waiting", ""]) +
    card("safe", `${I("check")}Likely safe`, s.exonerated, [`In groups · FP filtered ${s.fp_filtered}`, `FP filtered ${s.fp_filtered}`]) +
    card("reviewed", `<span class="lbl2">Reviewed by you</span>`, `${done} of ${n}`, ["This session only", ""], `<span class="prog"><i style="width:${n ? done / n * 100 : 0}%"></i></span>`);
}
function rBody() {
  const c = ctx(), b = $("#rBody"), total = c.data.results.length;
  if (!total) { b.innerHTML = stateHtml(`Nothing matched in ${S.view === "scan" ? c.cfg.path : c.data.filename}`, "Only the patterns racemap knows were checked.", S.view === "scan" ? `<button class="btn h52 primary" data-act="edit">Edit scan</button>` : "", "magnifying-glass"); return; }
  if (!order(c).length && c.ui.card && !c.ui.search && !filterCount(c.ui) && !c.ui.shared) {
    const t = { race: ["No likely races", "No candidate was judged a likely race."], review: ["Nothing needs review", "No candidate is waiting on a second look."], safe: ["Nothing judged safe", "No candidate was judged likely safe."], reviewed: ["Nothing reviewed yet", "Candidates you give a call appear here."] }[c.ui.card];
    b.innerHTML = stateHtml(t[0], t[1], `<button class="btn h56 primary" data-act="showAll">Show all ${total}</button>`); return;
  }
  b.innerHTML = `<div class="main2"><section class="cands" aria-label="Candidates"><div id="cHead"></div><div id="cView" class="viewrow"></div><div id="cList" class="list" role="listbox" aria-label="Candidates" tabindex="-1"></div></section>
    <section class="detail" aria-live="polite"><div id="dTop" class="pair"></div><div id="dSrc" class="card"></div><div id="dEvi" class="evi"></div><div id="dCall"></div></section></div>`;
  rCands(); rDetail();
}
function rCands() { rCHead(); rCView(); rList(); }
function rCHead() {
  const c = ctx(), u = c.ui, n = order(c).length, total = c.data.results.length, el = $("#cHead"); if (!el) return;
  const filtered = n !== total;
  if (u.search !== null) el.innerHTML = `<div class="cands-h"><div class="search">${I("magnifying-glass")}<input id="cSearch" value="${esc(u.search)}" placeholder="Function, file or pattern" aria-label="Search candidates" spellcheck="false"><span class="n" id="cMatches">${plural(n, "match").replace("matchs", "matches")}</span><button class="ibtn bare" data-act="searchClose" aria-label="Close search">${I("x", "s16")}</button></div></div>`;
  else el.innerHTML = `<div class="cands-h"><b>Candidates</b><span class="n">${n} shown</span>${filtered ? `<button class="linkbtn" data-act="showAll">Show all ${total}</button>` : ""}<span class="sp"></span>
    <button class="ibtn" data-act="search" aria-label="Search candidates" title="Search">${I("magnifying-glass")}</button>
    <button class="ibtn ${filterCount(u) ? "sel" : ""}" data-act="filters" aria-label="Filters" title="Filters" aria-haspopup="dialog">${I("sliders-horizontal")}</button></div>`;
}
function rCView() {
  const c = ctx(), u = c.ui, el = $("#cView"); if (!el) return;
  const g = c.grouped ? `<button class="btn h40 page" data-act="groupMenu" aria-haspopup="menu">Group: ${u.group} ${I("caret-down", "s16")}</button>` : "";
  el.innerHTML = `${g}<button class="btn h40 page" data-act="sortMenu" aria-haspopup="menu">Sort: ${u.sort} ${I("caret-down", "s16")}</button>
    ${u.shared ? `<span class="fchip">${esc(u.shared)}<button class="ibtn bare" style="width:28px;height:28px" data-act="sharedClear" aria-label="Remove filter ${esc(u.shared)}">${I("x", "s14")}</button></span>` : ""}
    <span class="cols"><span>Confidence</span><span>Risk</span></span>`;
}
function rowHtml(c, r) {
  const v = vcls(r.verdict), call = c.calls[r._k], note = c.notes[r._k], ok = hasVerdict(r);
  return `<button class="row ${r._i === c.ui.sel ? "sel" : ""}" role="option" aria-selected="${r._i === c.ui.sel}" data-act="pick" data-i="${r._i}">
    <span class="dot ${v}">${v === "safe" ? "" : "<i></i>"}<span class="sr">${vword(r.verdict)}</span></span>
    <span class="nm"><b>${esc(fnName(r))}</b><span>${esc(r.file)}:${r.line}</span></span>
    ${call ? `<span class="call">${call === "confirmed" ? I("check", "s14") : ""}${CALLS[call][1]}</span>` : ""}${note ? `<span class="t2" title="Has a note">${I("note-pencil", "s16")}</span>` : ""}
    ${r.annotation_protected ? `<span class="tagann" title="Protected by a sparse annotation">ANN</span>` : ""}
    <span class="conf">${ok && r.confidence != null ? Math.round(r.confidence * 100) + "%" : "--"}</span>
    <span class="risk r${rstep(r.rank_score ?? 0)}">${ok ? (r.rank_score ?? 0).toFixed(2) : "--"}</span></button>`;
}
function rList() {
  const c = ctx(), u = c.ui, el = $("#cList"); if (!el) return;
  const keep = el.scrollTop, g = grouped(c);
  if (g && !g.length) { el.innerHTML = `<p class="t2" style="padding:16px">No candidate matches. <button class="linkbtn" data-act="showAll">Show all ${c.data.results.length}</button></p>`; return; }
  if (!g) { const rows = visible(c); el.innerHTML = rows.length ? rows.map(r => rowHtml(c, r)).join("") : `<p class="t2" style="padding:16px">No candidate matches. <button class="linkbtn" data-act="showAll">Show all ${c.data.results.length}</button></p>`; el.scrollTop = keep; return; }
  let h = "";
  const sub = u.group === "subsystem", max = Math.max(1, ...g.map(x => x.rows.length));
  if (sub) h += `<div class="legend"><span>Candidates by subsystem</span><span class="sp"></span><span><i style="background:var(--danger)"></i>likely race</span><span><i style="background:var(--warning)"></i>needs review</span><span><i style="background:var(--safe)"></i>likely safe</span></div>`;
  for (const { key, rows } of g) {
    const open = !!u.open[key], races = rows.filter(r => vcls(r.verdict) === "race"), safes = rows.filter(r => vcls(r.verdict) === "safe"), rest = rows.filter(r => !["race", "safe"].includes(vcls(r.verdict)));
    const rev = rows.filter(r => c.calls[r._k]).length;
    const meta = open && !sub ? `${races.length} likely race · ${rev} of ${rows.length} reviewed` : `${plural(rows.length, "candidate")} · ${races.length} likely race`;
    const seg = (n, col) => n ? `<i style="width:${n / max * 100}%;background:var(${col})"></i>` : "";
    h += `<button class="grp" data-act="grp" data-k="${esc(key)}" aria-expanded="${open}">${I(open ? "caret-down" : "caret-right", "s16")}<span class="nm ${sub ? "fix" : ""}" title="${esc(key)}">${esc(key)}</span>${sub ? `<span class="sbar">${seg(races.length, "--danger")}${seg(rest.length, "--warning")}${seg(safes.length, "--safe")}</span>` : ""}<span class="meta">${meta}</span></button>`;
    if (!open) continue;
    const top = [...races, ...rest], fold = top.length && safes.length && !u.unfold[key] && !safes.some(r => r._i === u.sel);
    h += top.map(r => rowHtml(c, r)).join("");
    h += fold ? `<button class="fold" data-act="unfold" data-k="${esc(key)}">${I("caret-right", "s14")}${safes.length} likely safe in this group</button>` : safes.map(r => rowHtml(c, r)).join("");
  }
  el.innerHTML = h; el.scrollTop = keep;
}

/* ---------- detail column ---------- */
function rDetail() {
  const r = selRow(ctx());
  ["#dTop", "#dSrc", "#dEvi"].forEach(s => { const e = $(s); if (e) { e.hidden = !r; if (!r) e.innerHTML = ""; } });
  rTop(); rSrc(); rEvi(); rCall();
}
function rTop() {
  const c = ctx(), r = selRow(c), el = $("#dTop"); if (!el || !r) return;
  const o = order(c), pos = o.findIndex(x => x._i === r._i) + 1, v = vcls(r.verdict), ok = hasVerdict(r);
  const conf = ok && r.confidence != null ? Math.round(r.confidence * 100) : null;
  const desc = ok ? (r.reasoning || r.message || "") : "The engine did not return a verdict for this candidate. Re-run the scan, or switch to the offline engine.";
  const sem = isSrv() ? `<a class="btn" href="/api/semgrep/${r._i}" download>Download Semgrep rule</a>` : `<span tabindex="0" data-tip="Scan again to download" data-tip2="Another run replaced the server's last report, so the rule for this candidate is no longer available."><button class="btn" disabled>Download Semgrep rule</button></span>`;
  el.innerHTML = `<article class="card"><div class="ctop"><span class="vchip ${v}">${I(vicon(r.verdict))}${vword(r.verdict)}</span><span class="t2" style="font-size:14px">Candidate ${pos} of ${o.length}</span><span class="sp"></span>${sem}</div>
      <h2 class="fn">${esc(fnName(r))}</h2><div class="meta">${esc(r.file)} : line ${r.line} &nbsp;·&nbsp; subsystem: ${esc(r.subsystem || "other")} &nbsp;·&nbsp; pattern: ${esc(r.pattern_name || "--")}</div>
      <p class="desc">${esc(desc)}</p>
      <div class="cbot"><div><div class="l">Confidence</div><div class="pc">${conf != null ? conf + "%" : "--"}</div><div class="hbar" role="img" aria-label="Confidence ${conf ?? "unknown"} percent"><div class="hatch" style="width:${conf ?? 0}%"></div></div></div>
        <div class="score"><div class="l t2" style="font-size:14px">Risk score</div><div class="n r${rstep(r.rank_score ?? 0)}">${ok ? (r.rank_score ?? 0).toFixed(2) : "--"}</div><div class="c">${ok ? vword(r.verdict).toLowerCase() : "no verdict"}</div></div></div></article>
    <article class="card"><div class="ctop"><span class="ctitle">Call graph</span><span class="sp"></span><button class="btn" data-act="graphReset">Reset view</button></div>
      <div class="gwrap"><svg id="graph" role="img" aria-label="Call graph for ${esc(fnName(r))}. Scroll to zoom, drag to move."></svg></div></article>`;
  drawGraphNow();
}
function codeHtml(lines, start, r) {
  const race = vcls(r.verdict) === "race"; let h = "";
  lines.forEach((txt, i) => { const n = start + i, hit = n === r.line;
    h += `<div class="ln ${hit ? (race ? "flag" : "keep") : ""}"><span class="no">${n}</span><span>${esc(String(txt).replace(/\t/g, "    "))}</span>${hit ? `<em>${race ? "flagged" + (r.shared_field ? ": " + esc(r.shared_field) + " reaches this line" : " line") : "checked line"}</em>` : ""}</div>`; });
  return `<div class="code" tabindex="0" aria-label="Source around line ${r.line}">${h}</div>`;
}
function rSrc() {
  const c = ctx(), r = selRow(c), el = $("#dSrc"); if (!el || !r) return;
  const copy = `<button class="btn" data-act="copyLoc">Copy path:line</button>`, pad = 2 + c.ui.more;
  const top = (more) => `<div class="ctop"><span class="ctitle">Source</span><span class="sp"></span>${more}${copy}</div>`;
  const moreBtn = (all) => `<button class="btn" data-act="moreLines" ${all ? "disabled" : ""}>Show more lines</button>`;
  if (c.source) {                                   // a file the user uploaded: read in the browser
    const lines = c.source.split(/\r?\n/), a = Math.max(1, r.line - pad), b = Math.min(lines.length, r.line + pad);
    el.innerHTML = top(moreBtn(a === 1 && b === lines.length)) + codeHtml(lines.slice(a - 1, b), a, r); return;
  }
  c.src = c.src || {}; const key = r._i + ":" + pad, hit = c.src[key];
  const none = (why) => `<div class="srcnote"><b>${esc(r.file)}:${r.line}</b>${esc(why)}</div>`;
  if (!isSrv()) { el.innerHTML = top("") + none("Another run replaced the server's last report, so the lines for this candidate can no longer be read. Scan again to see them."); return; }
  if (hit && hit.lines) { el.innerHTML = top(moreBtn(pad >= 80 || (hit.start === 1 && hit.start + hit.lines.length - 1 >= hit.total))) + codeHtml(hit.lines, hit.start, r); return; }
  if (hit && hit.error) { el.innerHTML = top("") + none(hit.error); return; }
  if (!el.querySelector(".code")) el.innerHTML = top("") + `<div class="skel" style="height:208px;border-radius:24px;margin-top:16px" aria-label="Loading source"></div>`;
  jget(`/api/source/${r._i}?context=${pad}`).then(d => { c.src[key] = d; }, e => { c.src[key] = { error: e.message }; })
    .then(() => { const now = selRow(ctx()); if (ctx() === c && now && now._i === r._i && 2 + c.ui.more === pad) rSrc(); });
}
function engineNote(c, r) {
  const b = c.data.backend, m = String(r.model || "");
  if (!b || b.effective === "heuristic" || !m || /heuristic|fallback/.test(m) || !r.reasoning) return null;
  return { who: engName(b.effective), text: r.reasoning };
}
function rEvi() {
  const c = ctx(), r = selRow(c), el = $("#dEvi"); if (!el || !r) return;
  const u = c.ui, sg = SIGNALS.map(([n, f]) => [n, !!f(r)]), pr = PROTECT.map(([n, f]) => [n, !!f(r)]);
  const steps = r.reasoning_steps || [], v = vcls(r.verdict), en = engineNote(c, r), call = c.calls[r._k], note = c.notes[r._k];
  const card = (k, title, st, more) => `<article class="card ${u.evi[k] ? "open" : ""}"><div class="ctop" style="flex-wrap:nowrap"><h3>${title}</h3><span class="sp"></span><button class="ibtn inner s44" data-act="evi" data-v="${k}" aria-expanded="${!!u.evi[k]}" aria-label="${u.evi[k] ? "Collapse" : "Expand"} ${title}">${I(u.evi[k] ? "caret-up" : "caret-down")}</button></div>
    <div class="st">${st.map(([l, val]) => `<div><div class="l">${l}</div><div class="v">${val}</div></div>`).join("")}</div>${u.evi[k] ? `<div class="more">${more}</div>` : ""}</article>`;
  const grid = (a) => `<div class="chk">${a.map(([n, y]) => `<span class="${y ? "y" : ""}">${I(y ? "check-found" : "minus-not-found", "s16")}${n}<span class="sr">${y ? " found" : " not found"}</span></span>`).join("")}</div>`;
  const mine = call ? `<span class="cchip">${CALLS[call][0]}</span>` : note ? "1" : "None";
  el.innerHTML =
    card("checks", "Checks", [["Risk signals", `${sg.filter(x => x[1]).length} of ${sg.length}`], ["Protections", `${pr.filter(x => x[1]).length} of ${pr.length}`]], `<div class="gl">Risk signals</div>${grid(sg)}<div class="gl">Protections</div>${grid(pr)}`) +
    card("reason", "How the engine reasoned", [["Steps", steps.length], ["Verdict", `<span style="${v === "race" ? "color:var(--race)" : ""}">${{ race: "Race", safe: "Safe", review: "Review", err: "None" }[v]}</span>`]],
      steps.length ? steps.map((s, i) => `<div class="step"><i>${i + 1}</i><span>${esc(String(s).replace(/^Step \d+:\s*/i, ""))}</span></div>`).join("") : `<p class="t2" style="margin:0">The engine returned no steps for this candidate.</p>`) +
    card("notes", "Notes", [["From the engine", en ? "1" : "None"], [call && note ? "From you · 1 note" : "From you", mine]],
      (en ? `<div class="note eng"><div class="who">${I("sparkle", "s16")}Engine · ${esc(en.who)}</div>${esc(en.text)}</div>` : "") +
      (call || note ? `<div class="note"><div class="who">${I("note-pencil", "s16")}You<span class="sp"></span><button class="linkbtn" data-act="note">${note ? "Edit" : "Add a note"}</button></div>${call ? `<span class="cchip">${CALLS[call][0]}</span>` : ""}${note ? `<div style="margin-top:${call ? 10 : 0}px;white-space:pre-wrap">${esc(note)}</div>` : ""}</div>`
        : `<div><button class="btn h40" data-act="note">${I("note-pencil", "s16")}Add a note</button></div>`));
}
function rCall() {
  const c = ctx(), r = selRow(c), el = $("#dCall"); if (!el) return; if (!r) { el.innerHTML = ""; el.className = ""; return; }
  const o = order(c), pos = o.findIndex(x => x._i === r._i), call = c.calls[r._k], note = c.notes[r._k] || "";
  el.className = "callbar glass"; el.setAttribute("role", "group"); el.setAttribute("aria-label", "Your call");
  el.innerHTML = `<span class="t">Your call</span><div class="cs">${Object.entries(CALLS).map(([k, l]) => `<button class="btn ${call === k ? "sel" : ""}" data-act="call" data-v="${k}" aria-pressed="${call === k}">${l[0]}</button>`).join("")}</div><span class="sp"></span>
    <button class="ibtn s48 ${c.ui.noteOpen ? "sel" : ""}" data-act="note" aria-label="${note ? "Edit note" : "Add a note"}" title="${note ? esc(note) : "Add a note"}" aria-expanded="${c.ui.noteOpen}">${I("note-pencil", "s20")}${note ? `<i class="has"></i>` : ""}</button>
    <button class="ibtn s48" data-act="step" data-v="-1" aria-label="Previous candidate" ${pos <= 0 ? "disabled" : ""}>${I("caret-left", "s20")}</button>
    <button class="ibtn s48" data-act="step" data-v="1" aria-label="Next candidate" ${pos >= o.length - 1 ? "disabled" : ""}>${I("caret-right", "s20")}</button>
    ${c.ui.noteOpen ? `<div class="notepop glass" role="dialog" aria-label="Note"><textarea id="noteText" placeholder="What did you find?" aria-label="Your note">${esc(c.ui.noteDraft ?? note)}</textarea><div class="a"><button class="btn text" data-act="noteCancel">Cancel</button><button class="btn primary" style="font-weight:500" data-act="noteSave" ${(c.ui.noteDraft ?? note).trim() === note ? "disabled" : ""}>Save note</button></div></div>` : ""}`;
  if (c.ui.noteOpen && c.ui.noteFocus) { c.ui.noteFocus = false; const t = $("#noteText"); t.focus({ preventScroll: true }); t.setSelectionRange(t.value.length, t.value.length); }
  syncCallbar();
}
// The bar is pinned above the footer, but it only shows once the candidate card is fully in view above it,
// so it never sits on top of the card when the screen first opens.
function syncCallbar() {
  const el = $("#dCall"), top = $("#dTop"); if (!el || !top || !el.classList.contains("callbar")) return;
  const c = ctx(), show = (c && c.ui.noteOpen) || top.getBoundingClientRect().bottom <= el.getBoundingClientRect().top + 2;
  el.classList.toggle("away", !show);
}
addEventListener("scroll", syncCallbar, { passive: true });
function pick(i, scroll) {
  const c = ctx(); if (c.ui.sel === i) return; c.ui.sel = i; c.ui.more = 0; c.ui.noteOpen = false;
  const r = c.data.results[i]; if (c.grouped) c.ui.open[gkey(c.ui, r)] = true;
  rList(); rDetail();
  if (scroll) { const el = $(`#cList .row.sel`); if (el) el.scrollIntoView({ block: "nearest" }); }
}
function relist() { relist0(); if (POP && !POP.anchor.isConnected) { const a = $('[data-act="filters"]'); if (a) { POP.anchor = a; a.classList.add("open"); } else closePop(); } }
function relist0() { const c = ctx(); const before = c.ui.sel; ensureSel(c); if (!$("#cList") || !order(c).length) { rStats(); rBody(); return; } rStats(); rCands(); if (before !== c.ui.sel) rDetail(); else { rTop2(); rCall(); } }
function rTop2() { const c = ctx(), r = selRow(c), el = $("#dTop .ctop .t2"); if (el && r) { const o = order(c); el.textContent = `Candidate ${o.findIndex(x => x._i === r._i) + 1} of ${o.length}`; } }

/* ---------- call graph (D3: wheel zoom, pan, drag-and-stay, clamped) ---------- */
function graphData(r) {
  const nodes = [{ id: "candidate", t: "cand", label: r.pattern_name || "candidate", role: "pattern" }], links = [];
  if (r.zero_copy_primitive) { nodes.push({ id: "async", t: "async", label: r.zero_copy_primitive, role: "async primitive" }); links.push(["candidate", "async"]); }
  if (r.shared_field) { nodes.push({ id: "taint", t: "taint", label: r.shared_field, role: "shared data" }); links.push(["candidate", "taint"]); }
  if (r.taint_callee) { nodes.push({ id: "callee", t: "taint", label: r.taint_callee + "()", role: "passed on to" }); links.push([r.shared_field ? "taint" : "candidate", "callee"]); }
  if (r.caller_lock_name) { nodes.push({ id: "lock", t: "lock", label: r.caller_lock_name, role: "lock in caller" }); links.push(["candidate", "lock"]); }
  if (r.function) { nodes.push({ id: "caller", t: "caller", label: r.function + "()", role: "function" }); links.push(["caller", "candidate"]); }
  return { nodes, links };
}
const NODE_FILL = { cand: "--node-cand", async: "--node-async", taint: "--node-taint", lock: "--node-lock", caller: "--node-caller" };
function drawGraphNow() { const c = ctx && S.view !== "start" ? ctx() : null, svg = $("#graph"); if (!c || !svg) return; const r = selRow(c); if (r) (window.d3 ? drawGraphD3 : drawGraphStatic)(svg, graphData(r)); }
function drawGraphD3(svgEl, g) {
  const d3 = window.d3, box = svgEl.getBoundingClientRect(), W = Math.max(box.width, 280), H = Math.max(box.height, 260), M = 34;
  d3.select(svgEl).selectAll("*").remove();
  const svg = d3.select(svgEl).attr("viewBox", `0 0 ${W} ${H}`);
  svg.append("defs").html(`<filter id="gGlow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="5"/></filter><filter id="gSoft" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="1.2"/></filter>`);
  const root = svg.append("g");
  const zoom = d3.zoom().scaleExtent([0.2, 3]).translateExtent([[-W * .5, -H * .5], [W * 1.5, H * 1.5]]).on("zoom", e => root.attr("transform", e.transform));
  svg.call(zoom).on("dblclick.zoom", null);
  const nodes = g.nodes.map(d => ({ ...d })), links = g.links.map(([s, t]) => ({ source: s, target: t }));
  const R = d => d.t === "cand" ? 17 : 11, clampX = x => Math.max(M, Math.min(W - M, x)), clampY = y => Math.max(M, Math.min(H - M - 22, y));
  const sim = d3.forceSimulation(nodes)
    .force("link", d3.forceLink(links).id(d => d.id).distance(Math.min(W, H) * .36))
    .force("charge", d3.forceManyBody().strength(-420)).force("collide", d3.forceCollide().radius(66))
    .force("center", d3.forceCenter(W / 2, H / 2 - 8));
  const lg = root.append("g");
  const glow = lg.selectAll("line.g").data(links).join("line").attr("class", "g").attr("stroke-width", 6).attr("opacity", .6).attr("filter", "url(#gGlow)");
  const link = lg.selectAll("line.l").data(links).join("line").attr("class", "l").attr("stroke", css("--line")).attr("stroke-width", 2).attr("stroke-linecap", "round");
  const node = root.append("g").selectAll("g").data(nodes).join("g").attr("class", "node")
    .call(d3.drag()
      .on("start", (e, d) => { if (!e.active) sim.alphaTarget(.3).restart(); d.fx = d.x; d.fy = d.y; })
      .on("drag", (e, d) => { d.fx = clampX(e.x); d.fy = clampY(e.y); })
      .on("end", (e) => { if (!e.active) sim.alphaTarget(0); }));          // fx / fy kept: the node stays where it was dropped
  node.append("circle").attr("r", R).attr("fill", d => css(NODE_FILL[d.t])).attr("filter", "url(#gSoft)");
  node.filter(d => d.t === "lock").select("circle").attr("fill", "none").attr("stroke", css("--node-lock")).attr("stroke-width", 2);
  node.append("text").text(d => trunc(d.label, 20)).attr("y", d => R(d) + 16).attr("text-anchor", "middle").attr("font-size", 12).attr("font-family", '"Geist Mono",ui-monospace,monospace').attr("fill", css("--node-label"));
  node.append("text").text(d => d.role).attr("y", d => R(d) + 31).attr("text-anchor", "middle").attr("font-size", 11).attr("font-family", '"Geist",sans-serif').attr("fill", css("--node-role"));
  node.append("title").text(d => `${d.label} -- ${d.role}`);
  glow.attr("stroke", d => css(NODE_FILL[(nodes.find(n => n.id === (d.target.id || d.target)) || {}).t || "cand"]));
  function fit(animate) {
    const b = root.node().getBBox(); if (!b.width || !b.height) return;
    const pad = 22, k = Math.min((W - pad * 2) / b.width, (H - pad * 2) / b.height, 1);
    const t = d3.zoomIdentity.translate((W - k * (2 * b.x + b.width)) / 2, (H - k * (2 * b.y + b.height)) / 2).scale(k);
    (animate ? svg.transition().duration(400) : svg).call(zoom.transform, t);
  }
  svgEl.__fit = () => { nodes.forEach(d => { d.fx = null; d.fy = null; }); sim.alpha(.6).restart(); setTimeout(() => fit(true), 500); };
  sim.on("tick", () => {
    nodes.forEach(d => { d.x = clampX(d.x); d.y = clampY(d.y); });
    [glow, link].forEach(s => s.attr("x1", d => d.source.x).attr("y1", d => d.source.y).attr("x2", d => d.target.x).attr("y2", d => d.target.y));
    node.attr("transform", d => `translate(${d.x},${d.y})`);
  });
  for (let i = 0; i < 140; i++) sim.tick();   // settle before the first paint so the graph does not jump
  sim.on("tick")(); requestAnimationFrame(() => fit(false));
}
function drawGraphStatic(svgEl, g) {          // deterministic fallback when d3 is missing
  const W = svgEl.clientWidth || 400, H = svgEl.clientHeight || 330, cx = W / 2, cy = H / 2 - 10, others = g.nodes.filter(n => n.id !== "candidate"), pos = { candidate: [cx, cy] };
  others.forEach((nd, i) => { const a = (i / Math.max(1, others.length)) * 2 * Math.PI - Math.PI / 2; pos[nd.id] = [cx + W * .32 * Math.cos(a), cy + H * .3 * Math.sin(a)]; });
  svgEl.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svgEl.innerHTML = g.links.map(([s, t]) => `<line x1="${pos[s][0]}" y1="${pos[s][1]}" x2="${pos[t][0]}" y2="${pos[t][1]}" stroke="${css("--line")}" stroke-width="2"/>`).join("") +
    g.nodes.map(nd => `<g><title>${esc(nd.label)}</title><circle cx="${pos[nd.id][0]}" cy="${pos[nd.id][1]}" r="${nd.t === "cand" ? 17 : 11}" fill="${css(NODE_FILL[nd.t])}"/><text x="${pos[nd.id][0]}" y="${pos[nd.id][1] + 30}" text-anchor="middle" font-size="12" font-family="monospace" fill="${css("--node-label")}">${esc(trunc(nd.label, 20))}</text></g>`).join("");
}

/* ===================== 03 Missing fixes ===================== */
function pagerHtml(total, page, act) {
  const pages = Math.max(1, Math.ceil(total / S.per)), a = total ? (page - 1) * S.per + 1 : 0, b = Math.min(page * S.per, total);
  return `<div class="pager"><span>${a}-${b} of ${total}</span><span class="sp"></span><span>Rows</span><button class="btn h40 page" data-act="rowsMenu" aria-haspopup="menu">${S.per} ${I("caret-down", "s16")}</button>
    <button class="ibtn" data-act="${act}" data-v="-1" aria-label="Previous page" ${page <= 1 ? "disabled" : ""}>${I("caret-left")}</button><button class="ibtn" data-act="${act}" data-v="1" aria-label="Next page" ${page >= pages ? "disabled" : ""}>${I("caret-right")}</button></div>`;
}
function rMissing() {
  const sc = S.scan, m = [...S.missing].sort((a, b) => (b.count ?? 0) - (a.count ?? 0)), p = $("#page");
  const chips = `<div class="chips"><button class="btn h40 page" data-act="sub" data-v="candidates">Candidates ${sc.data.summary.candidates}</button><button class="btn h40 sel">Missing fixes ${S.srv === "scan" && sc.cfg.patchGap ? m.length : "--"}</button></div>`;
  const info = `<button class="ibtn" aria-label="About missing fixes" data-tip="Matched by fix text" data-tip2="A fix applied in another form can show as missing.">${I("warning-circle", "s20")}</button>`;
  const head = (t) => `${chips}<div class="head"><h1>${t}${info}</h1></div>`;
  if (S.srv !== "scan") { p.innerHTML = head("Missing fixes") + stateHtml("Scan again to see missing fixes", "A single-file check replaced the last tree scan on the server, so its missing-fix list is no longer available.", `<button class="btn h56 primary" data-act="rerun">Re-run scan</button>`); return; }
  if (!sc.cfg.patchGap) { p.innerHTML = head("Missing fixes") + stateHtml("The missing-fix check was off", "This scan did not look for known fixes. Turn the check on and scan again.", `<button class="btn h56 primary" data-act="edit">Edit scan</button>`); return; }
  if (!m.length) { p.innerHTML = head("No known fixes missing") + stateHtml("No missing upstream patches detected.", "Every known fix that applies to these candidates is present in the scanned tree.", "", "check"); return; }
  const subs = [...new Set(m.flatMap(x => x.subsystems || []))], aff = m.reduce((a, x) => a + (x.count ?? 0), 0);
  const pages = Math.max(1, Math.ceil(m.length / S.per)); S.mf.page = Math.min(S.mf.page, pages);
  const rows = m.slice((S.mf.page - 1) * S.per, S.mf.page * S.per);
  const st = (top, n, sub) => `<div class="stat"><span class="top">${top}</span><span class="n">${n}</span><span class="sub">${sub}</span></div>`;
  p.innerHTML = head(`${plural(m.length, "known fix").replace("fixs", "fixes")} missing`) + `<div class="stats c3">
      ${st(`<span class="race" style="display:flex;gap:8px;align-items:center">${I("warning")}Missing fixes</span>`, m.length, "Not in this tree")}${st("Candidates affected", aff, "Share that data")}${st("Subsystems", subs.length, esc(subs.join(", ") || "--"))}</div>
    <div class="lh"><b>Missing fixes</b><span class="n">${m.length} with a known fix</span></div>
    <div class="thead g3"><span>Fix for</span><span style="color:var(--text);font-weight:500;display:flex;gap:6px;align-items:center">Candidates ${I("arrow-down", "s16")}</span><span>Subsystems</span><span></span></div>
    ${rows.map(x => `<div class="trow g3"><span class="m" title="${esc(x.signature_for)}">${esc(x.signature_for || "--")}</span><span>${x.count ?? 0}</span><span>${esc((x.subsystems || []).join(", ") || "--")}</span>
      <button class="ibtn inner" style="overflow:visible" data-act="shared" data-v="${esc(x.signature_for)}" aria-label="Show ${plural(x.count ?? 0, "candidate")}" title="Show ${plural(x.count ?? 0, "candidate")}">${I("arrow-right")}</button></div>`).join("")}
    ${pagerHtml(m.length, S.mf.page, "mfPage")}`;
}

/* ===================== 04 Compare ===================== */
const STATUS = { NEW: ["New", "status-new"], RESOLVED: ["Resolved", "status-resolved"], PERSISTENT: ["Still there", "status-still-there"] };
function cmpRows() {
  const c = S.cmp; let rows = c.data.results.filter(e => c.filter === "all" || e.status === c.filter);
  if (c.q) { const q = c.q.toLowerCase(); rows = rows.filter(e => [e.file + ":" + e.line, e.pattern, e.cve_id].some(x => String(x || "").toLowerCase().includes(q))); }
  const [k, dir] = c.sort, val = { loc: e => `${e.file}:${String(e.line).padStart(7, "0")}`, pattern: e => e.pattern || "", status: e => (STATUS[e.status] || [e.status])[0], score: e => e.score ?? 0, cve: e => e.cve_id || "" }[k];
  return rows.sort((a, b) => { const x = val(a), y = val(b); return (x > y ? 1 : x < y ? -1 : 0) * dir; });
}
function rCompare() {
  const c = S.cmp, p = $("#page"), busy = S.busy && S.busy.kind === "diff";
  if (!c.data) { p.innerHTML = errHtml(c.err) + (busy ? scanningHtml("Comparing...") : stateHtml("Compare two kernel trees", "See what is new, resolved and still there.")); return; }
  const s = c.data.summary, total = c.data.results.length, rows = cmpRows();
  const pages = Math.max(1, Math.ceil(rows.length / S.per)); c.page = Math.min(c.page, pages);
  const card = (k, label, n, sub) => `<button class="stat ${c.filter === k ? "on" : ""}" data-act="cmpCard" data-v="${k}" aria-pressed="${c.filter === k}"><span class="top">${label}<span class="arr">${I("arrow-up-right")}</span></span><span class="n">${n}</span><span class="sub">${c.filter === k ? "Shown now" : sub}</span></button>`;
  const th = (k, label) => `<button data-act="cmpSort" data-v="${k}" class="${c.sort[0] === k ? "on" : ""}" aria-sort="${c.sort[0] === k ? (c.sort[1] < 0 ? "descending" : "ascending") : "none"}">${label}${c.sort[0] === k ? `<span style="display:inline-flex;${c.sort[1] > 0 ? "transform:rotate(180deg)" : ""}">${I("arrow-down", "s16")}</span>` : ""}</button>`;
  p.innerHTML = `${errHtml(c.err)}<div class="head"><h1>${plural(total, "candidate")} across both trees</h1></div>
    <div class="stats">${card("all", "All", total, "Both trees")}${card("NEW", "New", s.new, "Newer tree only")}${card("RESOLVED", "Resolved", s.resolved, "Gone in newer")}${card("PERSISTENT", "Still there", s.persistent, "In both")}</div>
    <div class="lh">${c.q !== null ? `<div class="search">${I("magnifying-glass")}<input id="cmpSearch" value="${esc(c.q)}" placeholder="Location, pattern or CVE" aria-label="Search" spellcheck="false"><span class="n" id="cmpMatches">${rows.length} shown</span><button class="ibtn bare" data-act="cmpSearchClose" aria-label="Close search">${I("x", "s16")}</button></div>`
      : `<b>Candidates</b><span class="n">${rows.length} shown</span><span class="sp"></span><button class="ibtn" data-act="cmpSearch" aria-label="Search" title="Search">${I("magnifying-glass")}</button>`}</div>
    <div class="thead g5" id="cmpHead">${th("loc", "Location")}${th("pattern", "Pattern")}${th("status", "Status")}${th("score", "Risk score")}${th("cve", "CVE")}</div><div id="cmpBody"></div>`;
  rCmpBody();
}
function rCmpBody() {
  const c = S.cmp, rows = cmpRows(), el = $("#cmpBody"); if (!el) return;
  const pages = Math.max(1, Math.ceil(rows.length / S.per)); c.page = Math.min(c.page, pages);
  el.innerHTML = (rows.slice((c.page - 1) * S.per, c.page * S.per).map(e => { const st = STATUS[e.status] || [e.status, "status-still-there"];
    return `<div class="trow g5" style="min-height:65px"><span class="m" title="${esc(e.file)}:${e.line}">${esc(e.file)}:${e.line}</span><span class="m t2">${esc(e.pattern || "--")}</span><span class="status">${I(st[1], "s16")}${st[0]}</span>
      <span class="m ${e.status === "RESOLVED" ? "t2" : "r" + rstep(e.score ?? 0)}" style="font-weight:500">${(e.score ?? 0).toFixed(2)}</span><span class="${e.cve_id ? "" : "t2"}">${esc(e.cve_id || "None")}</span></div>`; }).join("")
    || `<p class="t2" style="padding:16px 36px">Nothing matches.</p>`) + pagerHtml(rows.length, c.page, "cmpPage");
  const m = $("#cmpMatches"); if (m) m.textContent = `${rows.length} shown`;
}
addEventListener("scroll", () => { const h = $(".thead"); if (h) h.classList.toggle("stuck", h.getBoundingClientRect().top <= 17 && scrollY > 0); }, { passive: true });

/* ===================== 05 Bring your own driver ===================== */
const presetInfo = (p) => { const m = /^(.*?)\s*\((.+)\)$/.exec(p); return m ? [m[1], m[2]] : [p, p.toLowerCase().includes("mystery") ? "mystery_driver.c" : ""]; };
const fsize = (n) => n < 1024 ? n + " B" : n < 1048576 ? Math.round(n / 1024) + " KB" : (n / 1048576).toFixed(1) + " MB";
function rDriverInput() {
  const d = S.drv, has = d.file || d.preset, pi = d.preset ? presetInfo(d.preset) : null;
  $("#page").innerHTML = `${errHtml(d.runErr)}<div class="head"><h1>Bring your own driver<button class="ibtn" aria-label="About single-file checks" data-tip="One file on its own" data-tip2="Checks this file on its own. Callers in other files are not seen, so expect more false alarms than in a full scan.">${I("warning-circle", "s20")}</button></h1>
      <div class="head-r"><button class="btn h40 page" id="livePreset" data-act="presetMenu" aria-haspopup="menu">Demo preset${pi ? ": " + esc(pi[0]) : ""} ${I("caret-down", "s16")}</button>
      <button class="btn h40 page" id="liveEng" data-act="drvEngMenu" aria-haspopup="menu" title="Which triage engine judges this file">Triage: ${esc(engName(d.llm || "heuristic"))} ${I("caret-down", "s16")}</button></div></div>
    <div class="state ${has ? "has" : ""} ${d.drag ? "drag" : ""}" id="dropzone" style="min-height:300px"><div class="circ">${I(has ? "file" : "upload-simple", "s28")}</div>
      <h2>${d.file ? esc(d.file.name) : pi ? esc(pi[1] || pi[0]) : "Drop a .c file here"}</h2>
      <p class="${d.err ? "bad" : ""}" ${d.err ? 'role="alert"' : ""}>${d.err ? esc(d.err) : d.file ? fsize(d.file.size) : pi ? "Demo preset · " + esc(pi[0]) : "Up to 16 MB"}</p>
      <button class="btn h48 page" data-act="chooseFile">${has ? "Change" : "Choose a file"}</button></div>
    <div style="margin-top:28px;display:flex;justify-content:flex-end;gap:10px">${S.live ? `<button class="btn h56 page" data-act="drvBack">Back to results</button>` : ""}<button class="btn h56 primary" id="runLive" data-act="runLive" ${has ? "" : "disabled"}>Check file</button></div>`;
}
function takeFile(f) {
  const d = S.drv; d.err = null;
  if (!f) return;
  if (!/\.c$/i.test(f.name) || f.size > 16 * 1024 * 1024) { d.err = `${f.name} was not accepted. Only .c files up to 16 MB.`; d.file = null; d.text = null; }
  else { d.file = f; d.preset = ""; d.text = null; f.text().then(t => { if (d.file === f) d.text = t; }).catch(() => {}); }
  if (S.view === "driver") rDriverInput();
}
async function runLive() {
  if (S.busy) { toast("Another run is still in progress."); return; }
  const d = S.drv; if (!d.file && !d.preset) return;
  if (S.live && Object.keys(S.live.calls).length + Object.keys(S.live.notes).length && !confirm("Checking again clears your calls and notes for this file. Continue?")) return;
  const fd = new FormData(); if (d.file) fd.append("file", d.file); fd.append("preset", d.file ? "" : d.preset);
  // The endpoint has always read this field; the browser never sent it, so every
  // single-file check ran on the heuristic whatever the UI showed.
  fd.append("llm", d.llm || "heuristic");
  const name = d.file ? d.file.name : presetInfo(d.preset)[1] || d.preset;
  addLog(`$ racemap live-scan ${name}`); S.busy = { kind: "live" }; d.runErr = null; d.input = false; render();
  try {
    const data = prep(await jget("/api/live-scan", { method: "POST", body: fd }));
    let text = d.file ? d.text : null; if (d.file && text == null) { try { text = await d.file.text(); } catch { text = null; } }
    S.live = { data, at: clock(), label: d.file ? "Uploaded file" : "Demo preset: " + presetInfo(d.preset)[0], source: text, ui: newUi(), calls: {}, notes: {}, grouped: false };
    S.live.ui.group = "none"; S.srv = "driver";
    logLine(`+ ${data.summary.candidates} candidates · ${data.summary.races} likely races · ${data.summary.exonerated} likely safe · ${data.elapsed_ms} ms`);
  } catch (e) { d.runErr = { title: "Check failed", msg: e.message }; d.input = true; logLine("error: " + e.message); }
  S.busy = null; if (S.view === "driver") { render(); scrollTo(0, 0); } loadCache();
}

/* ===================== 06 Settings ===================== */
function rSettings() {
  const seg = ["system", "light", "dark"].map(t => `<button data-act="theme" data-v="${t}" aria-pressed="${S.theme === t}">${t[0].toUpperCase() + t.slice(1)}</button>`).join("");
  const c = S.cache;
  $("#page").innerHTML = `<div class="head"><h1>Settings</h1></div><div class="set">
    <div><div class="gl">General</div><div class="blk">
      <div class="r"><span class="l">Appearance</span><span class="sp"></span><div class="seg" id="themeToggle" role="group" aria-label="Appearance">${seg}</div></div>
      <div class="r"><div><div class="l">Cache</div><div class="h" id="setCache">${esc(c.msg || (c.count == null ? "..." : `${plural(c.count, "cached engine result")} · ${c.path}`))}</div></div><span class="sp"></span><button class="btn h40" data-act="clearCache" ${c.count === 0 ? "disabled" : ""}>Clear cache</button></div>
      <div class="r"><div><div class="l">Known-fix list</div><div class="h" id="setDb">${esc(S.db.replace(/^Known-fix list:\s*/, "").replace(/^./, m => m.toUpperCase()))}</div></div><span class="sp"></span>
        <button class="ibtn inner" aria-label="About updating" data-tip="Reads a kernel clone" data-tip2="With RACEMAP_KERNEL_GIT set it resolves each fix commit locally and makes no request; without one it queries the GitHub commits API.">${I("warning-circle")}</button><button class="btn h40" data-act="updateDb" ${S.dbBusy ? "disabled" : ""}>${S.dbBusy ? "Updating..." : "Update"}</button></div>
      <div class="r"><span class="l">Version</span><span class="sp"></span><span class="mono" style="font-weight:500;font-size:14px">${esc(BOOT.version)}</span></div></div></div>
    <div><div class="gl">Triage engines</div><div class="blk">${BOOT.engines.filter(e => e !== "auto").sort((a, b) => (a !== "heuristic") - (b !== "heuristic")).map(e =>
      `<div class="r"><div><div class="l">${esc(engName(e))}</div><div class="h">${esc(ENG_HINT[e] || "")}</div></div><span class="sp"></span><span style="font-size:14px;display:inline-flex;align-items:center;gap:6px" class="${est(e).ready ? "" : "t2"}">${est(e).ready ? I("check", "s14") : ""}${esc(est(e).note)}</span></div>`).join("")}
      <div class="r"><div class="h">Keys are read from the environment or a .env file in the project root -- see the README. Engines without a key or a running server are greyed out and cannot be picked. Add the key, restart racemap, and they become available.</div></div></div></div></div>`;
}

/* ---------- footer: known-fix list + cache ---------- */
function rFoot() { $("#dbStatus").textContent = S.db; const c = S.cache;
  $("#cacheStatus").textContent = c.count == null ? "Cache: ..." : c.count ? `Cache: ${plural(c.count, "engine result")}` : "Cache: empty"; $("#clearCache").hidden = !c.count;
  $("#updateDb").classList.toggle("spin", !!S.dbBusy); $("#updateDb").disabled = !!S.dbBusy; }
async function loadDb() { try { const d = await jget("/api/db-status");
    S.db = "Known-fix list: " + (d.last_updated ? `updated ${d.last_updated}` + (d.age_days != null ? ` (${Math.round(d.age_days)}d ago)` : "") : "built-in, not refreshed yet"); } catch { S.db = "Known-fix list: status unknown"; }
  rFoot(); if (S.view === "settings") rSettings(); }
async function loadCache() { try { const d = await jget("/api/cache-status"); S.cache = { count: d.count, path: d.path }; } catch { S.cache = { count: null, path: "" }; } rFoot(); if (S.view === "settings") rSettings(); }
async function updateDb() { if (S.dbBusy) return; S.dbBusy = true; rFoot(); if (S.view === "settings") rSettings();
  try { const d = await jget("/api/update-db", { method: "POST" }); S.db = `Known-fix list: ${d.unchanged ? "already current" : "updated"} ${d.timestamp} · ${d.updated} signature(s), ${d.new} new · ${d.source || "?"} · ${d.requests} request(s)`
      + ((d.weak_signatures || []).length ? ` · ${d.weak_signatures.length} shipped signature(s) do not discriminate` : "")
      + ((d.errors || []).length ? ` · ${d.errors.length} error(s)` : ""); }
  catch (e) { S.db = "Known-fix list: update failed -- " + e.message; }
  S.dbBusy = false; rFoot(); if (S.view === "settings") rSettings(); }
async function clearCache() { try { const d = await jget("/api/clear-cache", { method: "POST" }); S.cache = { count: 0, path: S.cache.path, msg: `Cleared ${d.cleared} · now empty` }; toast(`Cleared ${plural(d.cleared, "cached result")}`); } catch (e) { toast("Could not clear the cache: " + e.message); }
  rFoot(); if (S.view === "settings") rSettings(); }

/* ===================== scan / compare runs ===================== */
async function runScan(cfg, force) {
  if (S.busy) { if (S.busy.kind === "scan") go("scan"); else toast("Another run is still in progress."); return; }
  if (!force && hasReview(S.scan) && !confirm("Your calls and notes are kept only on this page. Scanning again clears them. Continue?")) return;
  if (!cfg.kver) { toast("Kernel version is required."); return; }
  S.cfg = { ...cfg }; S.err = null; S.editing = false; S.sub = "candidates";
  const ctrl = new AbortController(), t0 = Date.now();
  const busy = S.busy = { kind: "scan", cfg, ctrl, timer: setInterval(() => { const e = $("#elapsed"), s = Math.floor((Date.now() - t0) / 1000); if (e) e.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; }, 500) };
  addLog(`$ racemap scan ${cfg.path} --llm ${cfg.llm} --kernel-version ${cfg.kver}${cfg.patchGap ? "" : " --no-patch-gap"}${cfg.ext ? " --external-tools" : ""}`);
  go("scan");
  try {
    const data = prep(await jget("/api/scan", { method: "POST", signal: ctrl.signal, headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: cfg.path, llm: cfg.llm, kernel_version: cfg.kver, patch_gap: cfg.patchGap, external_tools: cfg.ext }) }));
    S.scan = { data, cfg: { ...cfg }, at: clock(), source: null, ui: newUi(), calls: {}, notes: {}, grouped: true }; S.srv = "scan";
    const s = data.summary, b = data.backend;
    logLine(`+ ${s.candidates} candidates · ${s.races} likely races · ${s.exonerated} likely safe`);
    if (b) logLine(`engine: ${engName(b.effective)}${b.fell_back ? `  (requested ${engName(b.requested)}, fell back)` : ""}`);
    try { S.missing = cfg.patchGap ? ((await jget("/api/patch-gap")).missing || []) : []; } catch { S.missing = []; }
  } catch (e) {
    if (e.name === "AbortError") { S.srv = null; logLine("stopped waiting -- the scan may still finish on the server"); }   // the server report no longer matches what is shown
    else { S.err = { title: /not found/i.test(e.message) ? "Path not found" : "Scan failed", msg: e.message }; logLine("error: " + e.message); }
  }
  clearInterval(busy.timer); if (S.busy === busy) S.busy = null; loadCache();
  if (S.view === "scan") { render(); scrollTo(0, 0); }
}
async function runDiff() {
  if (S.busy) { toast("Another run is still in progress."); return; } const c = S.cmp;
  const o = $("#diffOld"), n = $("#diffNew"); if (o) c.old = o.value.trim(); if (n) c.new = n.value.trim();
  S.busy = { kind: "diff" }; c.err = null; S.editing = false; addLog(`$ racemap diff ${c.old} ${c.new}`); render();
  try { c.data = await jget("/api/diff", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ old: c.old, new: c.new }) });
    c.at = clock(); c.ok = [c.old, c.new]; c.filter = "all"; c.page = 1; c.q = null; const s = c.data.summary; logLine(`+ ${s.new} new · ${s.resolved} resolved · ${s.persistent} still there`); }
  catch (e) { c.err = { title: "Compare failed", msg: e.message }; logLine("error: " + e.message); S.busy = null; S.editing = !!c.data; if (S.view === "compare") render(); return; }
  S.busy = null; if (S.view === "compare") render();
}
const hasReview = (c) => c && Object.keys(c.calls).length + Object.keys(c.notes).length;
function reviewCsv(c) {
  const q = (s) => `"${String(s ?? "").replace(/"/g, '""')}"`, rows = order(c);
  const csv = [["function", "file", "line", "pattern", "verdict", "confidence", "risk_score", "your_call", "your_note"].join(",")]
    .concat(rows.map(r => [fnName(r), r.file, r.line, r.pattern_name, r.verdict, r.confidence, r.rank_score, c.calls[r._k] ? CALLS[c.calls[r._k]][0] : "", c.notes[r._k] || ""].map(q).join(","))).join("\r\n");
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" })); a.download = "racemap_review.csv"; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

/* ===================== actions (event delegation) ===================== */
const ACT = {
  go: (el, e) => { e.preventDefault(); let v = el.dataset.v;
    // the logo is "home": once a scan exists that is the results, not the intro
    if (v === "home") v = "scan";
    if (v === "scan" && S.view === "scan") { closePop(); S.sub = "candidates"; S.editing = false; render(); scrollTo(0, 0); return; }
    if (v === "driver" && S.view === "driver") return;
    if (v === "scan") S.sub = "candidates";
    go(v);
    if (S.view === "start" && v === "scan") { try { $("#startFrame").contentWindow.rmToForm(); } catch { /* frame not ready */ } } },
  sub: (el) => { S.sub = el.dataset.v; render(); },
  log: (el) => openPop(el, `<div class="pop logp" role="dialog" aria-label="Activity log"><div class="hd"><b>Activity log</b><span class="t2" style="font-size:13px">Last 5 runs</span></div>${S.log.length ? S.log.map(x => `<div class="loge"><span class="ts">${esc(x.ts)}</span><span class="cmd">${esc(x.cmd)}</span>${x.lines.map(l => `<span class="res">${esc(l)}</span>`).join("")}</div>`).join("") : `<p>Nothing has run yet on this page.</p>`}</div>`, { align: "right", focus: false }),
  edit: () => { if (S.view === "scan") S.editCfg = { ...(S.scan && !S.err ? S.scan.cfg : S.cfg) }; S.editing = true; rBar(); const f = $("#ePath") || $("#diffOld"); if (f) f.focus(); },
  cancelEdit: () => { S.editing = false; const c = S.cmp; if (S.view === "compare" && c.ok) { [c.old, c.new] = c.ok; c.err = null; rCompare(); } rBar(); },
  verMenu: (el) => openPop(el, menu(BOOT.versions.map(v => [v, v]), S.editCfg.kver, "setVer", 200)),
  engMenu: (el) => openPop(el, menu(BOOT.engines.map(v => [v, engName(v), est(v).note, !est(v).ready]), S.editCfg.llm, "setEng", 360)),
  setVer: (el) => { keepForm(); S.editCfg.kver = el.dataset.v; closePop(); rBar(); },
  setEng: (el) => { keepForm(); S.editCfg.llm = el.dataset.v; closePop(); rBar(); },
  drvEngMenu: (el) => openPop(el, menu(BOOT.engines.map(v => [v, engName(v), est(v).note, !est(v).ready]), S.drv.llm || "heuristic", "setDrvEng", 360)),
  setDrvEng: (el) => { S.drv.llm = el.dataset.v; closePop(); rDriverInput(); },
  stop: () => { if (S.busy && S.busy.ctrl) S.busy.ctrl.abort(); },
  rerun: (el) => { const c = S.scan; if (!c) return; closePop();
    if (hasReview(c) && el.id === "runScan") { const n = new Set([...Object.keys(c.calls), ...Object.keys(c.notes)]).size;
      openPop(el, `<div class="pop" style="width:440px" role="dialog" aria-label="Re-run"><h4>You reviewed ${plural(n, "candidate")}</h4><p>Your calls and notes are kept only on this page. Re-running clears them.</p><div class="stack"><button class="btn primary" data-act="reviewCsv">Download review CSV</button><button class="btn" data-act="rerunNow">Re-run anyway</button><button class="btn text" data-act="closePop">Cancel</button></div></div>`, { align: "right" }); return; }
    runScan({ ...c.cfg }); },
  rerunNow: () => { closePop(); runScan({ ...S.scan.cfg }, true); },
  closePop: () => closePop(),
  reviewCsv: () => reviewCsv(ctx()),
  card: (el) => { const u = ctx().ui; u.card = u.card === el.dataset.v ? null : el.dataset.v; relist(); },
  showAll: () => { const u = ctx().ui; u.card = null; u.filters = {}; u.shared = null; u.search = null; relist(); },
  search: () => { ctx().ui.search = ""; rCHead(); rList(); $("#cSearch").focus(); },
  searchClose: () => { ctx().ui.search = null; relist(); },
  sharedClear: () => { ctx().ui.shared = null; relist(); },
  groupMenu: (el) => openPop(el, menu([["pattern", "Pattern"], ["subsystem", "Subsystem"], ["file", "File"], ["none", "None"]], ctx().ui.group, "setGroup")),
  sortMenu: (el) => openPop(el, menu([["score", "Risk score"], ["confidence", "Confidence"], ["location", "Location"]], ctx().ui.sort, "setSort")),
  setGroup: (el) => { const u = ctx().ui; u.group = el.dataset.v; u.open = {}; if (u.group !== "none") u.sort = "score"; closePop(); relist(); },
  setSort: (el) => { const u = ctx().ui; u.sort = el.dataset.v; if (u.sort !== "score") u.group = "none"; else if (ctx().grouped && u.group === "none") u.group = "pattern"; closePop(); relist(); },
  grp: (el) => { const u = ctx().ui, k = el.dataset.k; u.open[k] = !u.open[k]; rList(); },
  unfold: (el) => { ctx().ui.unfold[el.dataset.k] = true; rList(); },
  pick: (el) => pick(+el.dataset.i),
  step: (el) => { const c = ctx(), o = order(c), i = o.findIndex(r => r._i === c.ui.sel) + (+el.dataset.v); if (o[i]) { pick(o[i]._i, true); const b = $(`#dCall [data-act="step"][data-v="${el.dataset.v}"]`); if (b && !b.disabled) b.focus(); } },
  filters: (el) => { const c = ctx(), u = c.ui, subs = [...new Set(c.data.results.map(r => r.subsystem || "other"))];
    const box = (g, n) => `<label class="check"><input type="checkbox" data-f="${g}:${esc(n)}" ${u.filters[g + ":" + n] ? "checked" : ""}> ${esc(n)}</label>`;
    const grp = (t, g, a) => `<div class="gl">${t}</div><div class="fgrid">${a.map(n => box(g, n)).join("")}</div>`;
    openPop(el, `<div class="pop" role="dialog" aria-label="Filters" style="padding:18px 20px">${grp("Verdict", "v", ["Likely race", "Needs review", "Likely safe"]).replace(/data-f="v:Likely race"/, 'data-f="v:race"').replace(/data-f="v:Needs review"/, 'data-f="v:review"').replace(/data-f="v:Likely safe"/, 'data-f="v:safe"')}${grp("Has risk signal", "s", SIGNALS.map(x => x[0]))}${grp("Protected by", "p", PROTECT.map(x => x[0]))}${grp("Subsystem", "u", subs)}
      <div class="pfoot"><span id="fCount">${order(c).length} of ${c.data.results.length} match</span><button class="btn h40" data-act="filtersClear">Clear all</button></div></div>`, { align: "right" });
    $$("#pop input[data-f^='v:']").forEach(i => { i.checked = !!u.filters[i.dataset.f]; }); },
  filtersClear: () => { ctx().ui.filters = {}; $$("#pop input[data-f]").forEach(i => { i.checked = false; }); relist(); syncFilterCount(); },
  export: (el) => { const c = ctx(), s = c.data.summary, ok = isSrv(), n = c.data.results.length;
    const item = (href, name, hint) => ok ? `<a class="mi" href="${href}" download>${name}<span class="h">${hint}</span></a>` : `<span class="mi" aria-disabled="true" style="opacity:.5">${name}<span class="h">Scan again to export</span></span>`;
    openPop(el, `<div class="pop" role="dialog" aria-label="Export"><p>${s.races} likely race${s.races === 1 ? "" : "s"} across ${plural(s.candidates, "candidate")} · FP rate ${s.fp_rate}% · ground-truth validation retained</p>
      <div class="gl">All ${n} candidates</div>${item("/api/export/sarif", "SARIF", "Code-scanning tools")}${item("/api/export/json", "JSON", "Everything returned")}${item("/api/export/csv", "CSV", "One row each")}
      <div class="gl">Your review</div><button class="mi fill" data-act="reviewCsv">Review CSV<span class="h">${order(c).length} shown, calls, notes</span></button></div>`, { align: "right" }); },
  graphReset: () => { const s = $("#graph"); if (s && s.__fit) s.__fit(); },
  copyLoc: async () => { const r = selRow(ctx()); if (!r) return; const t = `${r.file}:${r.line}`; try { await navigator.clipboard.writeText(t); } catch { const a = document.createElement("textarea"); a.value = t; document.body.appendChild(a); a.select(); document.execCommand("copy"); a.remove(); } toast(`Copied ${t}`); },
  moreLines: () => { ctx().ui.more += 5; rSrc(); },
  evi: (el) => { const u = ctx().ui; u.evi[el.dataset.v] = !u.evi[el.dataset.v]; rEvi(); const b = $(`#dEvi [data-act="evi"][data-v="${el.dataset.v}"]`); if (b) b.focus(); },
  call: (el) => { const c = ctx(), r = selRow(c), k = el.dataset.v; if (!r) return; if (c.calls[r._k] === k) delete c.calls[r._k]; else c.calls[r._k] = k;
    if (c.ui.card === "reviewed") { relist(); return; } rStats(); rList(); rEvi(); const t = $("#noteText"), draft = t ? t.value : null; rCall(); if (draft != null && $("#noteText")) { $("#noteText").value = draft; $('[data-act="noteSave"]').disabled = draft.trim() === (c.notes[r._k] || ""); } },
  note: () => { const c = ctx(); c.ui.noteOpen = !c.ui.noteOpen; c.ui.noteDraft = null; c.ui.noteFocus = c.ui.noteOpen; rCall(); },
  noteCancel: () => { ctx().ui.noteOpen = false; rCall(); },
  noteSave: () => { const c = ctx(), r = selRow(c), v = $("#noteText").value.trim(); if (v) c.notes[r._k] = v; else delete c.notes[r._k]; c.ui.noteOpen = false; if (v) c.ui.evi.notes = true; rList(); rEvi(); rCall(); toast(v ? "Note saved" : "Note removed"); },
  shared: (el) => { const u = S.scan.ui; u.shared = el.dataset.v; u.card = null; u.search = null; S.sub = "candidates"; render(); scrollTo(0, 0); },
  rowsMenu: (el) => openPop(el, menu([[10, "10"], [25, "25"], [50, "50"]].map(([v, l]) => [String(v), l]), String(S.per), "setRows", 120), { align: "right" }),
  setRows: (el) => { S.per = +el.dataset.v; S.mf.page = 1; S.cmp.page = 1; closePop(); render(); },
  mfPage: (el) => { S.mf.page += +el.dataset.v; rMissing(); },
  cmpPage: (el) => { S.cmp.page += +el.dataset.v; rCmpBody(); },
  cmpCard: (el) => { S.cmp.filter = el.dataset.v; S.cmp.page = 1; rCompare(); },
  cmpSort: (el) => { const c = S.cmp, k = el.dataset.v; c.sort = c.sort[0] === k ? [k, -c.sort[1]] : [k, k === "score" ? -1 : 1]; rCompare(); },
  cmpSearch: () => { S.cmp.q = ""; rCompare(); $("#cmpSearch").focus(); },
  cmpSearchClose: () => { S.cmp.q = null; rCompare(); },
  runDiff: () => runDiff(),
  presetMenu: (el) => openPop(el, menu([["", "None"], ...BOOT.presets.map(p => [p, presetInfo(p)[0], presetInfo(p)[1]])], S.drv.preset, "setPreset", 360), { align: "right" }),
  setPreset: (el) => { const d = S.drv; d.preset = el.dataset.v; if (d.preset) { d.file = null; d.text = null; } d.err = null; closePop(); rDriverInput(); },
  chooseFile: () => { const f = $("#fileInput"); f.value = ""; f.click(); },
  runLive: () => runLive(),
  drvEdit: () => { S.drv.input = true; render(); },
  drvBack: () => { S.drv.input = false; S.drv.runErr = null; S.drv.err = null; render(); },
  theme: (el) => { S.theme = el.dataset.v; applyTheme(); rSettings(); const b = $(`#themeToggle [data-v="${S.theme}"]`); if (b) b.focus(); },
  updateDb: () => updateDb(),
  clearCache: () => clearCache(),
};
function keepForm() { const p = $("#ePath"), c = $("#ePatch"), x = $("#eExt"); if (p) S.editCfg.path = p.value; if (c) S.editCfg.patchGap = c.checked; if (x) S.editCfg.ext = x.checked; }
function syncFilterCount() { const c = ctx(), e = $("#fCount"); if (e) e.textContent = `${order(c).length} of ${c.data.results.length} match`; }
const MENU_BACK = { setGroup: "groupMenu", setSort: "sortMenu", setRows: "rowsMenu", setPreset: "presetMenu", setVer: "verMenu", setEng: "engMenu", setDrvEng: "drvEngMenu" };
document.addEventListener("click", (e) => { const el = e.target.closest("[data-act]"); if (!el || el.disabled) return; const f = ACT[el.dataset.act]; if (!f) return;
  const d = el.dataset, sel = `[data-act="${d.act}"]` + ["v", "i", "k"].map(x => d[x] != null ? `[data-${x}="${CSS.escape(d[x])}"]` : "").join(""), back = MENU_BACK[d.act];
  f(el, e);
  if (!el.isConnected && (!document.activeElement || document.activeElement === document.body)) {      // re-rendered: put focus back
    const n = document.querySelector(sel) || (back && document.querySelector(`[data-act="${back}"]`)); if (n && !n.disabled) n.focus({ preventScroll: true }); } });
document.addEventListener("submit", (e) => { const f = e.target.dataset.form; if (!f) return; e.preventDefault();
  if (f === "scan") { keepForm(); const c = S.editCfg; runScan({ path: c.path.trim() || "tests/sample_kernel", llm: c.llm, kver: c.kver, patchGap: c.patchGap, ext: c.ext }); } else if (f === "diff") runDiff(); });
document.addEventListener("input", (e) => { const t = e.target;
  if (t.id === "ePath" || t.id === "ePatch" || t.id === "eExt") keepForm();
  else if (t.id === "diffOld") S.cmp.old = t.value;
  else if (t.id === "diffNew") S.cmp.new = t.value;
  else if (t.id === "cSearch") { const c = ctx(); c.ui.search = t.value; ensureSel(c); rList(); const n = order(c).length; $("#cMatches").textContent = n === 1 ? "1 match" : `${n} matches`; rDetail(); }
  else if (t.id === "noteText") { const c = ctx(), r = selRow(c); c.ui.noteDraft = t.value; const b = $('[data-act="noteSave"]'); if (b) b.disabled = t.value.trim() === (c.notes[r._k] || ""); }
  else if (t.id === "cmpSearch") { S.cmp.q = t.value; S.cmp.page = 1; rCmpBody(); }
  else if (t.dataset && t.dataset.f) { ctx().ui.filters[t.dataset.f] = t.checked; relist(); syncFilterCount(); } });
document.addEventListener("keydown", (e) => {            // arrow keys move through the candidate list
  if (!["ArrowDown", "ArrowUp"].includes(e.key) || !e.target.closest || !e.target.closest("#cList")) return;
  e.preventDefault(); const c = ctx(), o = order(c), i = o.findIndex(r => r._i === c.ui.sel) + (e.key === "ArrowDown" ? 1 : -1);
  if (o[i]) { pick(o[i]._i, true); const el = $("#cList .row.sel"); if (el) el.focus(); } });
$("#fileInput").addEventListener("change", (e) => takeFile(e.target.files[0]));
["dragenter", "dragover"].forEach(ev => document.addEventListener(ev, (e) => { const z = e.target.closest && e.target.closest("#dropzone"); if (!z) return; e.preventDefault(); if (!S.drv.drag) { S.drv.drag = true; z.classList.add("drag"); } }));
["dragleave", "drop"].forEach(ev => document.addEventListener(ev, (e) => { const z = e.target.closest && e.target.closest("#dropzone"); if (!z) return; e.preventDefault(); if (ev === "dragleave" && z.contains(e.relatedTarget)) return; S.drv.drag = false; z.classList.remove("drag"); if (ev === "drop") takeFile(e.dataTransfer.files[0]); }));
let RZ; addEventListener("resize", () => { syncCallbar(); clearTimeout(RZ); RZ = setTimeout(drawGraphNow, 200); closePop(); });

/* ---------- bridge for the Start page (iframe) ---------- */
window.RM = {
  /* tools: which rule engines the server can reach, so the landing form can
     disable its own switch instead of offering a run the host cannot perform. */
  startConfig: () => ({ engines: BOOT.engines, versions: BOOT.versions, status: BOOT.engineStatus || {}, tools: TOOLS, ...S.cfg }),
  scanFromStart: (c) => runScan(c),
  go: (v) => go(v),
  hasScan: () => !!S.scan,
};

/* ===================== INIT ===================== */
applyTheme(); loadDb(); loadCache();
