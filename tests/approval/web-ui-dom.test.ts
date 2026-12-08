/**
 * Executes the real console script against a minimal fake DOM (no browser
 * dependency). The fake elements THROW if anything assigns innerHTML /
 * outerHTML, so any HTML-parsing sink fails the test.
 */
import { runInNewContext } from "node:vm";
import { describe, expect, it, vi } from "vitest";
import { CONSOLE_HTML, CONSOLE_SCRIPT } from "../../src/approval/index.js";

class FakeClassList {
  readonly set = new Set<string>();
  add(...c: string[]) { c.forEach((x) => this.set.add(x)); }
  remove(...c: string[]) { c.forEach((x) => this.set.delete(x)); }
  toggle(c: string, force?: boolean) { const on = force ?? !this.set.has(c); if (on) this.set.add(c); else this.set.delete(c); return on; }
  contains(c: string) { return this.set.has(c); }
}

class FakeElement {
  children: FakeElement[] = [];
  parent: FakeElement | null = null;
  classList = new FakeClassList();
  listeners = new Map<string, ((e: unknown) => void)[]>();
  value = "";
  type = "";
  maxLength = 0;
  placeholder = "";
  disabled = false;
  #text = "";
  constructor(readonly tagName: string, readonly id = "") {}
  get className() { return [...this.classList.set].join(" "); }
  set className(v: string) { this.classList = new FakeClassList(); v.split(/\s+/).filter(Boolean).forEach((c) => this.classList.add(c)); }
  get textContent(): string { return this.#text + this.children.map((c) => c.textContent).join(""); }
  set textContent(v: string) { this.#text = String(v); this.children = []; }
  set innerHTML(_v: string) { throw new Error("innerHTML used"); }
  set outerHTML(_v: string) { throw new Error("outerHTML used"); }
  insertAdjacentHTML() { throw new Error("insertAdjacentHTML used"); }
  append(...nodes: FakeElement[]) { for (const n of nodes) { n.parent = this; this.children.push(n); } }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); this.parent = null; }
  addEventListener(type: string, fn: (e: unknown) => void) { this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]); }
  focus() {}
  setAttribute(name: string) { if (/^on/i.test(name)) throw new Error("event handler attribute"); }
  all(): FakeElement[] { return [this, ...this.children.flatMap((c) => c.all())]; }
}

function boot(responses: { pending: unknown; killSwitch?: unknown; budget?: unknown }) {
  const ids = [...CONSOLE_HTML.matchAll(/id="([^"]+)"/g)].map((m) => m[1] ?? "");
  const elements = new Map(ids.map((id) => [id, new FakeElement("div", id)]));
  const calls: { path: string; init: { headers: Record<string, string>; body?: string; method: string } }[] = [];
  const store = new Map<string, string>();
  const fetch = vi.fn(async (path: string, init: { headers: Record<string, string>; body?: string; method: string }) => {
    calls.push({ path, init });
    if (path === "/budget" && responses.budget === undefined) return { status: 404, json: async () => ({ error: "Not found" }) };
    const body = path === "/approvals/pending" ? responses.pending : path === "/kill-switch" ? (responses.killSwitch ?? { killSwitch: { tripped: false, consecutiveDenies: 0 } }) : path === "/budget" ? responses.budget : { approval: {} };
    return { status: 200, json: async () => body };
  });
  const intervals: (() => void)[] = [];
  const context = {
    document: { getElementById: (id: string) => elements.get(id) ?? null, createElement: (tag: string) => new FakeElement(tag) },
    sessionStorage: { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) },
    fetch,
    setInterval: (fn: () => void) => (intervals.push(fn), intervals.length),
    clearInterval: () => undefined,
    window: { confirm: () => true },
    Date,
    JSON,
    Promise,
    Array,
    Set,
    Map,
    String,
    Math,
    Boolean,
    Number,
    encodeURIComponent,
  };
  runInNewContext(CONSOLE_SCRIPT, context);
  const el = (id: string): FakeElement => {
    const e = elements.get(id);
    if (!e) throw new Error(`no #${id}`);
    return e;
  };
  return { el, calls, store };
}

const flush = () => new Promise((r) => setTimeout(r, 0));

describe("console script in a fake DOM", () => {
  const hostile = {
    approvalId: "a".repeat(32),
    server: "github<script>alert(1)</script>",
    tool: "create_issue",
    ruleId: "approve-writes",
    reason: "<img src=x onerror=alert(1)>",
    agentId: "agent",
    arguments: { title: "</pre><script>steal(localStorage)</script>" },
    expiresAt: new Date(Date.now() + 120_000).toISOString(),
  };

  it("unlocks with the pasted token, sends it only as a Bearer header, and renders hostile data as plain text", async () => {
    const { el, calls, store } = boot({ pending: { approvals: [hostile] } });
    expect(el("login").classList.contains("hidden")).toBe(false);

    el("token").value = "pasted-token-123";
    for (const fn of el("login").listeners.get("submit") ?? []) fn({ preventDefault: () => undefined });
    await flush();
    await flush();

    expect(store.get("gatezero.console.token")).toBe("pasted-token-123");
    expect(calls.length).toBeGreaterThan(0);
    for (const c of calls) {
      expect(c.init.headers["Authorization"]).toBe("Bearer pasted-token-123");
      expect(c.path).not.toContain("pasted-token-123");
    }
    const text = el("approvals").textContent;
    expect(text).toContain("github<script>alert(1)</script>");
    expect(text).toContain("<img src=x onerror=alert(1)>");
    expect(text).toContain("</pre><script>steal(localStorage)</script>");
    // Every node is a plain element created via createElement (no parsed HTML).
    expect(el("approvals").all().some((n) => n.tagName === "script")).toBe(false);
    expect(el("count").textContent).toBe("1");
  });

  it("Approve sends the decision with the operator name and removes the card", async () => {
    const { el, calls } = boot({ pending: { approvals: [hostile] } });
    el("operator").value = "alice";
    el("token").value = "t";
    for (const fn of el("login").listeners.get("submit") ?? []) fn({ preventDefault: () => undefined });
    await flush();
    await flush();
    const approve = el("approvals").all().find((n) => n.tagName === "button" && n.textContent === "Approve");
    for (const fn of approve?.listeners.get("click") ?? []) fn({});
    await flush();
    await flush();
    const decide = calls.find((c) => c.path.endsWith("/decide"));
    expect(decide?.path).toBe(`/approvals/${hostile.approvalId}/decide`);
    expect(JSON.parse(decide?.init.body ?? "{}")).toEqual({ decision: "approve", approverId: "console:alice" });
    expect(el("count").textContent).toBe("1"); // count refreshes on next poll
    expect(el("approvals").children).toHaveLength(0);
  });

  it("shows the kill-switch as tripped with its reason (as text)", async () => {
    const { el } = boot({
      pending: { approvals: [] },
      killSwitch: { killSwitch: { tripped: true, manualKillSwitch: true, reason: "<b>runaway</b>", actor: "console:bob", trippedAt: "2026-12-07T12:00:00.000Z", consecutiveDenies: 4, autoResetAt: null } },
    });
    el("token").value = "t";
    for (const fn of el("login").listeners.get("submit") ?? []) fn({ preventDefault: () => undefined });
    await flush();
    await flush();
    expect(el("ks-state").textContent).toMatch(/TRIPPED \(kill-switch\)/);
    expect(el("ks-reason").textContent).toBe("<b>runaway</b>");
    expect(el("ks-denies").textContent).toBe("4");
    expect(el("killswitch").classList.contains("tripped")).toBe(true);
  });
});

describe("console budget panel", () => {
  it("shows the live budget (integer formatting) and the spend on approval cards; hidden without a budget", async () => {
    const approval = {
      approvalId: "c".repeat(32), server: "stripe", tool: "create_refund", ruleId: "allow-refunds", reason: "Escalated",
      arguments: { amount: 1500 }, spend: { amountMinor: 1500, currency: "USD" }, expiresAt: new Date(Date.now() + 60_000).toISOString(),
    };
    const { el } = boot({ pending: { approvals: [approval] }, budget: { budget: { currency: "USD", windowLimitMinor: 20000, windowSeconds: 86400, spentMinor: 4005, reservedMinor: 1500, remainingMinor: 14495, maxPerCallMinor: 5000, approvalThresholdMinor: 1000 } } });
    el("token").value = "t";
    for (const fn of el("login").listeners.get("submit") ?? []) fn({ preventDefault: () => undefined });
    await flush();
    await flush();
    expect(el("budget").classList.contains("hidden")).toBe(false);
    expect(el("budget-remaining").textContent).toBe("USD 144.95 of USD 200.00 left");
    expect(el("budget-spent").textContent).toBe("USD 40.05");
    expect(el("budget-reserved").textContent).toBe("USD 15.00");
    expect(el("budget-caps").textContent).toBe("USD 50.00 per call; approval above USD 10.00");
    expect((el("budget-bar") as unknown as { value: number }).value).toBe(5505);
    expect(el("approvals").textContent).toContain("USD 15.00");

    const none = boot({ pending: { approvals: [] } });
    none.el("token").value = "t";
    for (const fn of none.el("login").listeners.get("submit") ?? []) fn({ preventDefault: () => undefined });
    await flush();
    await flush();
    expect(none.el("budget").classList.contains("hidden")).toBe(true);
  });
});
