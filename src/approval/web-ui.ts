/**
 * Local operator console served at GET / by the approval server.
 *
 * Self-contained: one HTML response, no external scripts, styles, fonts or
 * images. The inline <script> and <style> are allowed by their SHA-256 hashes
 * in the Content-Security-Policy (no 'unsafe-inline').
 *
 * Security:
 * - The page contains NO secret. The operator pastes the Bearer token, which
 *   lives only in this tab's sessionStorage and is sent in the Authorization
 *   header (never in a URL or cookie, so there is no CSRF surface).
 * - All dynamic data is rendered with DOM APIs / textContent. The script never
 *   uses innerHTML, outerHTML, insertAdjacentHTML, document.write or eval, so
 *   an injected "<script>" in tool arguments is displayed as text.
 */
import { createHash } from "node:crypto";

const STYLE = `
:root { color-scheme: light dark; --bg:#0f1115; --panel:#171a21; --line:#2a2f3a; --text:#e6e8ee; --muted:#9aa3b2;
  --ok:#2ea043; --bad:#da3633; --warn:#d29922; --accent:#4c8dff; }
@media (prefers-color-scheme: light) { :root { --bg:#f6f7f9; --panel:#fff; --line:#dde1e7; --text:#1b1f24; --muted:#5b6472; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
header { display:flex; gap:12px; align-items:center; padding:12px 20px; border-bottom:1px solid var(--line); background:var(--panel); position:sticky; top:0; }
header h1 { font-size:16px; margin:0; flex:1; }
main { max-width:1100px; margin:0 auto; padding:20px; display:grid; gap:20px; }
section.panel { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px 18px; }
h2 { font-size:15px; margin:0 0 12px; }
label { color:var(--muted); font-size:12px; display:block; margin-bottom:4px; }
input[type=text], input[type=password] { width:100%; padding:8px 10px; border-radius:6px; border:1px solid var(--line); background:var(--bg); color:var(--text); font:inherit; }
button { font:inherit; padding:7px 14px; border-radius:6px; border:1px solid var(--line); background:var(--bg); color:var(--text); cursor:pointer; }
button:disabled { opacity:.5; cursor:default; }
button.approve { background:var(--ok); border-color:var(--ok); color:#fff; }
button.deny, button.trip { background:var(--bad); border-color:var(--bad); color:#fff; }
.row { display:flex; gap:10px; align-items:flex-end; flex-wrap:wrap; }
.row > .grow { flex:1; min-width:200px; }
.muted { color:var(--muted); }
.error { color:var(--bad); min-height:1.4em; }
.state { display:inline-block; padding:4px 10px; border-radius:999px; font-weight:600; font-size:13px; }
.state.active { background:color-mix(in srgb, var(--ok) 20%, transparent); color:var(--ok); }
.state.tripped { background:color-mix(in srgb, var(--bad) 20%, transparent); color:var(--bad); }
.killswitch.tripped { border-color:var(--bad); box-shadow:0 0 0 1px var(--bad) inset; }
dl { display:grid; grid-template-columns:max-content 1fr; gap:4px 14px; margin:10px 0; }
dt { color:var(--muted); } dd { margin:0; overflow-wrap:anywhere; }
.card { border:1px solid var(--line); border-radius:8px; padding:14px; margin-top:12px; }
.card h3 { margin:0 0 6px; font-size:15px; }
.ttl { font-variant-numeric:tabular-nums; font-weight:600; }
.ttl.low { color:var(--warn); } .ttl.expired { color:var(--bad); }
pre { background:var(--bg); border:1px solid var(--line); border-radius:6px; padding:10px; overflow:auto; max-height:320px; margin:8px 0; white-space:pre-wrap; overflow-wrap:anywhere; }
.hidden { display:none !important; }
progress { width:100%; height:14px; margin:8px 0; accent-color:var(--ok); }
progress.low { accent-color:var(--warn); } progress.out { accent-color:var(--bad); }
.spend { font-weight:600; }
.taint { border:1px solid var(--warn); border-radius:6px; padding:8px 10px; margin:8px 0; }
.taint strong { color:var(--warn); } .taint ul { margin:6px 0; padding-left:20px; }
`;

const SCRIPT = `
(() => {
  "use strict";
  const TOKEN_KEY = "gatezero.console.token";
  const NAME_KEY = "gatezero.console.operator";
  const POLL_MS = 1500;
  const byId = (id) => document.getElementById(id);
  const make = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  };

  let token = sessionStorage.getItem(TOKEN_KEY) || "";
  let pollTimer = null;
  let polling = false;
  const cards = new Map();

  const operator = () => byId("operator").value.trim();
  const setStatus = (text, isError) => { const s = byId("status"); s.textContent = text; s.className = isError ? "error" : "muted"; };

  async function api(path, body) {
    const init = { method: body === undefined ? "GET" : "POST", headers: { Authorization: "Bearer " + token }, cache: "no-store", credentials: "omit", redirect: "error" };
    if (body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(body); }
    const res = await fetch(path, init);
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (res.status === 401) { logout("Token rejected (401). Paste a valid approval token."); throw new Error("unauthorized"); }
    return { status: res.status, data };
  }

  function errorText(r) { return (r.data && r.data.error ? r.data.error : "HTTP " + r.status); }

  // ---- auth ---------------------------------------------------------------
  function showLogin(message) {
    byId("login").classList.remove("hidden");
    byId("app").classList.add("hidden");
    byId("logout").classList.add("hidden");
    byId("login-error").textContent = message || "";
    byId("token").value = "";
    byId("token").focus();
  }
  function logout(message) {
    token = "";
    sessionStorage.removeItem(TOKEN_KEY);
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    for (const id of cards.keys()) removeCard(id);
    showLogin(message);
  }
  async function login(candidate) {
    token = candidate;
    try {
      const r = await api("/approvals/pending");
      if (r.status !== 200) { logout(errorText(r)); return; }
    } catch (_) { return; }
    sessionStorage.setItem(TOKEN_KEY, token);
    byId("login").classList.add("hidden");
    byId("app").classList.remove("hidden");
    byId("logout").classList.remove("hidden");
    await poll();
    pollTimer = setInterval(poll, POLL_MS);
  }

  // ---- approvals ----------------------------------------------------------
  function field(dl, label, value) {
    if (value === undefined || value === null || value === "") return;
    dl.append(make("dt", "", label), make("dd", "", value));
  }
  function removeCard(id) { const c = cards.get(id); if (c) { c.root.remove(); cards.delete(id); } }

  function buildCard(a) {
    const root = make("div", "card");
    root.append(make("h3", "", a.server + " / " + a.tool));
    const dl = make("dl");
    field(dl, "Server", a.server);
    field(dl, "Tool", a.tool);
    field(dl, "Rule", a.ruleId);
    field(dl, "Reason", a.reason);
    if (a.spend && Number.isSafeInteger(a.spend.amountMinor)) field(dl, "Spend", money(a.spend.amountMinor, a.spend.currency));
    field(dl, "Agent", a.agentId);
    field(dl, "User", a.userId);
    field(dl, "Approval ID", a.approvalId);
    const ttl = make("span", "ttl", "");
    dl.append(make("dt", "", "Expires in"), (() => { const dd = make("dd"); dd.append(ttl); return dd; })());
    root.append(dl);
    if (a.declassification && Array.isArray(a.declassification.taintSources)) {
      const box = make("div", "taint");
      box.append(make("strong", "", "One-shot declassification: this agent session has ingested untrusted data"));
      const list = make("ul");
      for (const s of a.declassification.taintSources) {
        const labels = Array.isArray(s.labels) && s.labels.length > 0 ? " [" + s.labels.join(", ") + "]" : "";
        list.append(make("li", "", String(s.server) + " / " + String(s.tool) + labels + " at " + String(s.timestamp) + " (request " + String(s.requestId) + ")"));
      }
      box.append(list, make("div", "", "Approving releases ONLY this exact call (bound to its arguments). The session stays untrusted."));
      root.append(box);
    }
    root.append(make("label", "", "Arguments (redacted by GateZero)"));
    let args;
    try { args = JSON.stringify(a.arguments, null, 2); } catch (_) { args = "[unprintable]"; }
    root.append(make("pre", "", args === undefined ? "{}" : args));
    const row = make("div", "row");
    const commentWrap = make("div", "grow");
    const comment = make("input");
    comment.type = "text"; comment.maxLength = 1000; comment.placeholder = "Optional comment";
    commentWrap.append(make("label", "", "Comment"), comment);
    const approve = make("button", "approve", "Approve");
    const deny = make("button", "deny", "Deny");
    const err = make("div", "error");
    approve.addEventListener("click", () => decide(a.approvalId, "approve", comment, [approve, deny], err));
    deny.addEventListener("click", () => decide(a.approvalId, "deny", comment, [approve, deny], err));
    row.append(commentWrap, approve, deny);
    root.append(row, err);
    return { root, ttl, expiresAt: Date.parse(a.expiresAt) };
  }

  async function decide(id, decision, commentInput, buttons, err) {
    const name = operator();
    if (!name) { err.textContent = "Enter your name (top right) before deciding."; byId("operator").focus(); return; }
    buttons.forEach((b) => { b.disabled = true; });
    err.textContent = "";
    const body = { decision, approverId: "console:" + name };
    const comment = commentInput.value.trim();
    if (comment) body.comment = comment;
    try {
      const r = await api("/approvals/" + encodeURIComponent(id) + "/decide", body);
      if (r.status === 200) { removeCard(id); setStatus((decision === "approve" ? "Approved " : "Denied ") + id, false); return; }
      err.textContent = errorText(r);
    } catch (e) { if (token) err.textContent = String(e && e.message ? e.message : e); }
    buttons.forEach((b) => { b.disabled = false; });
  }

  function renderApprovals(list) {
    const container = byId("approvals");
    const seen = new Set();
    for (const a of list) {
      if (!a || typeof a.approvalId !== "string") continue;
      seen.add(a.approvalId);
      if (!cards.has(a.approvalId)) {
        const card = buildCard(a);
        cards.set(a.approvalId, card);
        container.append(card.root);
      }
    }
    for (const id of Array.from(cards.keys())) if (!seen.has(id)) removeCard(id);
    byId("empty").classList.toggle("hidden", cards.size > 0);
    byId("count").textContent = String(cards.size);
    tick();
  }

  function tick() {
    const now = Date.now();
    for (const card of cards.values()) {
      const left = Math.max(0, Math.round((card.expiresAt - now) / 1000));
      card.ttl.textContent = left > 0 ? Math.floor(left / 60) + "m " + String(left % 60).padStart(2, "0") + "s" : "expired";
      card.ttl.className = "ttl" + (left === 0 ? " expired" : left < 60 ? " low" : "");
    }
  }

  // ---- kill-switch --------------------------------------------------------
  // ---- budget -------------------------------------------------------------
  /** Integer minor units -> "USD 12.50" (integer arithmetic only). */
  function money(minor, currency) {
    if (!Number.isSafeInteger(minor)) return "?";
    const whole = Math.trunc(minor / 100);
    const cents = minor - whole * 100;
    return String(currency || "") + " " + whole + "." + String(cents).padStart(2, "0");
  }
  function renderBudget(r) {
    const active = r.status === 200 && r.data && r.data.budget;
    byId("budget").classList.toggle("hidden", !active);
    if (!active) return;
    const b = r.data.budget;
    const bar = byId("budget-bar");
    bar.max = b.windowLimitMinor;
    bar.value = b.spentMinor + b.reservedMinor;
    const ratio = b.windowLimitMinor > 0 ? b.remainingMinor / b.windowLimitMinor : 0;
    bar.className = ratio <= 0 ? "out" : ratio < 0.2 ? "low" : "";
    byId("budget-remaining").textContent = money(b.remainingMinor, b.currency) + " of " + money(b.windowLimitMinor, b.currency) + " left";
    byId("budget-spent").textContent = money(b.spentMinor, b.currency);
    byId("budget-reserved").textContent = money(b.reservedMinor, b.currency);
    byId("budget-window").textContent = String(b.windowSeconds) + "s (sliding)";
    byId("budget-caps").textContent = money(b.maxPerCallMinor, b.currency) + " per call" +
      (b.approvalThresholdMinor === null ? "" : "; approval above " + money(b.approvalThresholdMinor, b.currency));
  }

  function renderKillSwitch(r) {
    const panel = byId("killswitch");
    const unavailable = r.status === 404;
    byId("ks-unavailable").classList.toggle("hidden", !unavailable);
    byId("ks-body").classList.toggle("hidden", unavailable);
    if (unavailable || r.status !== 200 || !r.data || !r.data.killSwitch) return;
    const ks = r.data.killSwitch;
    const state = byId("ks-state");
    state.textContent = ks.tripped ? (ks.manualKillSwitch ? "TRIPPED (kill-switch): all agent calls blocked" : "TRIPPED (circuit breaker): all agent calls blocked") : "ACTIVE: calls evaluated by policy";
    state.className = "state " + (ks.tripped ? "tripped" : "active");
    panel.classList.toggle("tripped", Boolean(ks.tripped));
    byId("ks-reason").textContent = ks.reason || "-";
    byId("ks-actor").textContent = ks.tripped ? (ks.actor || "-") + " at " + (ks.trippedAt || "-") : "-";
    byId("ks-denies").textContent = String(ks.consecutiveDenies);
    byId("ks-autoreset").textContent = ks.tripped ? (ks.autoResetAt || "never (manual reset required)") : "-";
    byId("ks-trip").disabled = Boolean(ks.tripped && ks.manualKillSwitch);
    byId("ks-reset").disabled = !ks.tripped;
  }

  async function killSwitch(action) {
    const err = byId("ks-error");
    err.textContent = "";
    const name = operator();
    if (!name) { err.textContent = "Enter your name (top right) first."; byId("operator").focus(); return; }
    const actor = "console:" + name;
    let body;
    if (action === "trip") {
      const reason = byId("ks-reason-input").value.trim();
      if (!reason) { err.textContent = "A reason is required to trip the kill-switch."; return; }
      if (!window.confirm("Trip the global kill-switch? Every agent tool call will be denied until reset.")) return;
      body = { reason, actor };
    } else {
      body = { actor };
    }
    try {
      const r = await api("/kill-switch/" + action, body);
      if (r.status !== 200) { err.textContent = errorText(r); return; }
      byId("ks-reason-input").value = "";
      renderKillSwitch(r);
    } catch (_) { /* handled in api() */ }
  }

  // ---- polling ------------------------------------------------------------
  async function poll() {
    if (polling || !token) return;
    polling = true;
    try {
      const [pending, ks, budget] = await Promise.all([api("/approvals/pending"), api("/kill-switch"), api("/budget")]);
      renderBudget(budget);
      if (pending.status === 200 && pending.data && Array.isArray(pending.data.approvals)) renderApprovals(pending.data.approvals);
      else setStatus("Could not load approvals: " + errorText(pending), true);
      renderKillSwitch(ks);
      if (pending.status === 200) setStatus("Updated " + new Date().toLocaleTimeString(), false);
    } catch (e) {
      if (token) setStatus("Connection problem: " + String(e && e.message ? e.message : e), true);
    } finally {
      polling = false;
    }
  }

  // ---- wiring -------------------------------------------------------------
  byId("operator").value = sessionStorage.getItem(NAME_KEY) || "";
  byId("operator").addEventListener("input", () => sessionStorage.setItem(NAME_KEY, operator()));
  byId("login").addEventListener("submit", (event) => {
    event.preventDefault();
    const value = byId("token").value.trim();
    if (value) login(value);
  });
  byId("logout").addEventListener("click", () => logout(""));
  byId("ks-trip").addEventListener("click", () => killSwitch("trip"));
  byId("ks-reset").addEventListener("click", () => killSwitch("reset"));
  setInterval(tick, 1000);
  if (token) login(token); else showLogin("");
})();
`;

const BODY = `<header>
  <h1>GateZero · Operator Console</h1>
  <div class="row"><div><label for="operator">Your name</label><input id="operator" type="text" maxlength="64" placeholder="alice" autocomplete="off"></div>
  <button id="logout" class="hidden" type="button">Forget token</button></div>
</header>
<main>
  <form id="login" class="panel hidden" autocomplete="off">
    <h2>Unlock the console</h2>
    <p class="muted">Paste the approval Bearer token (the value of GATEZERO_APPROVAL_TOKEN, or the ephemeral token printed on stderr). It stays in this tab only and is sent as an Authorization header.</p>
    <div class="row"><div class="grow"><label for="token">Approval token</label><input id="token" type="password" autocomplete="off" spellcheck="false"></div><button type="submit" class="approve">Unlock</button></div>
    <div id="login-error" class="error"></div>
  </form>
  <div id="app" class="hidden">
    <section id="killswitch" class="panel killswitch">
      <h2>Global Kill-Switch</h2>
      <div id="ks-unavailable" class="muted hidden">The kill-switch is not enabled on this server.</div>
      <div id="ks-body">
        <span id="ks-state" class="state active">…</span>
        <dl>
          <dt>Reason</dt><dd id="ks-reason">-</dd>
          <dt>Tripped by</dt><dd id="ks-actor">-</dd>
          <dt>Consecutive denies</dt><dd id="ks-denies">0</dd>
          <dt>Auto reset</dt><dd id="ks-autoreset">-</dd>
        </dl>
        <div class="row"><div class="grow"><label for="ks-reason-input">Reason for tripping</label><input id="ks-reason-input" type="text" maxlength="500" placeholder="e.g. agent is exfiltrating data"></div>
        <button id="ks-trip" class="trip" type="button">Trip Kill-Switch</button><button id="ks-reset" type="button">Reset</button></div>
        <div id="ks-error" class="error"></div>
      </div>
    </section>
    <section id="budget" class="panel hidden">
      <h2>Budget envelope</h2>
      <div id="budget-remaining" class="spend">…</div>
      <progress id="budget-bar" max="1" value="0"></progress>
      <dl>
        <dt>Spent in window</dt><dd id="budget-spent">-</dd>
        <dt>Held (pending)</dt><dd id="budget-reserved">-</dd>
        <dt>Window</dt><dd id="budget-window">-</dd>
        <dt>Caps</dt><dd id="budget-caps">-</dd>
      </dl>
    </section>
    <section class="panel">
      <h2>Pending approvals (<span id="count">0</span>)</h2>
      <div id="empty" class="muted">No pending approvals.</div>
      <div id="approvals"></div>
    </section>
    <div id="status" class="muted"></div>
  </div>
</main>`;

const hash = (text: string): string => `'sha256-${createHash("sha256").update(text, "utf8").digest("base64")}'`;

/** Strict CSP: only this page's own inline script/style (by hash) and same-origin fetches. */
export const CONSOLE_CSP = [
  "default-src 'none'",
  `script-src ${hash(SCRIPT)}`,
  `style-src ${hash(STYLE)}`,
  "connect-src 'self'",
  "img-src 'none'",
  "font-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

export const CONSOLE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>GateZero Operator Console</title>
<style>${STYLE}</style>
</head>
<body>
${BODY}
<script>${SCRIPT}</script>
</body>
</html>
`;

/** Headers for GET / (in addition to Content-Type). */
export const CONSOLE_HEADERS: Readonly<Record<string, string>> = {
  "Content-Security-Policy": CONSOLE_CSP,
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
};

/** The console's inline script (exported for static security tests). */
export const CONSOLE_SCRIPT = SCRIPT;
