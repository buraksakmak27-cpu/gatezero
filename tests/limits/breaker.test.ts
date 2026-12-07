import { describe, expect, it } from "vitest";
import { CircuitBreaker, type BreakerEvent } from "../../src/limits/index.js";
import { parsePolicy } from "../../src/policy/index.js";

function clock(start = Date.UTC(2026, 11, 7, 12, 0, 0)) {
  let t = start;
  return { now: () => t, advance: (seconds: number) => void (t += seconds * 1000) };
}

describe("sliding-window rate limits", () => {
  it("max_calls_per_minute blocks call N+1, then allows again once the window slides", () => {
    const c = clock();
    const breaker = new CircuitBreaker({ max_calls_per_minute: 3 }, { now: c.now });
    for (let i = 0; i < 3; i++) {
      expect(breaker.check("get_repo")).toEqual({ allowed: true });
      breaker.recordDecision("allow", "get_repo");
      c.advance(10);
    }
    // t = +30s: 3 calls in the last minute (at 0, 10, 20)
    expect(breaker.check("get_repo")).toMatchObject({ allowed: false, code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 30 });
    c.advance(29);
    expect(breaker.check("get_repo").allowed).toBe(false);
    c.advance(1); // t = +60s: the call at 0 leaves the window
    expect(breaker.check("get_repo")).toEqual({ allowed: true });
  });

  it("every admitted call counts, whatever the decision (probing costs budget)", () => {
    const c = clock();
    const breaker = new CircuitBreaker({ max_calls_per_minute: 2 }, { now: c.now });
    breaker.recordDecision("deny", "x");
    breaker.recordDecision("require_approval", "y");
    expect(breaker.check("z").allowed).toBe(false);
  });

  it("tool_limits apply only to matching tools, with their own window", () => {
    const c = clock();
    const breaker = new CircuitBreaker({ tool_limits: [{ tools: ["create_*", "push_files"], max_calls: 2, window_seconds: 3600 }] }, { now: c.now });
    breaker.recordDecision("allow", "create_issue");
    breaker.recordDecision("allow", "push_files");
    expect(breaker.check("create_pull_request")).toMatchObject({ allowed: false, code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 3600 });
    expect(breaker.check("get_repo")).toEqual({ allowed: true });
    c.advance(3600);
    expect(breaker.check("create_pull_request")).toEqual({ allowed: true });
  });

  it("rate limits never trip the breaker by themselves", () => {
    const c = clock();
    const breaker = new CircuitBreaker({ max_calls_per_minute: 1 }, { now: c.now });
    breaker.recordDecision("allow", "x");
    expect(breaker.check("x").allowed).toBe(false);
    expect(breaker.status().tripped).toBe(false);
  });
});

describe("max_consecutive_denies", () => {
  it("trips after N consecutive denies; then even allowed calls are blocked until a manual reset (latched)", () => {
    const c = clock();
    const events: BreakerEvent[] = [];
    const breaker = new CircuitBreaker({ max_consecutive_denies: 3 }, { now: c.now });
    breaker.subscribe((e) => events.push(e));
    breaker.recordDecision("deny", "delete_repo");
    breaker.recordDecision("deny", "delete_repo");
    expect(breaker.check("get_repo")).toEqual({ allowed: true });
    breaker.recordDecision("deny", "delete_repo");
    expect(breaker.check("get_repo")).toMatchObject({ allowed: false, code: "CIRCUIT_OPEN", reason: expect.stringMatching(/3 consecutive denied calls.*manually reset|manually reset.*3 consecutive/) });
    expect(events).toEqual([{ type: "tripped", manual: false, reason: expect.stringMatching(/3 consecutive/), actor: "system" }]);
    c.advance(10 * 24 * 3600);
    expect(breaker.check("get_repo").allowed).toBe(false); // no cooldown: stays latched
    expect(breaker.status()).toMatchObject({ tripped: true, manualKillSwitch: false, actor: "system", autoResetAt: null, consecutiveDenies: 3 });
    breaker.reset("alice");
    expect(breaker.check("get_repo")).toEqual({ allowed: true });
    expect(breaker.status()).toMatchObject({ tripped: false, consecutiveDenies: 0 });
    expect(events.at(-1)).toMatchObject({ type: "reset", actor: "alice" });
  });

  it("allow / require_approval decisions reset the streak", () => {
    const breaker = new CircuitBreaker({ max_consecutive_denies: 2 });
    breaker.recordDecision("deny", "a");
    breaker.recordDecision("allow", "b");
    breaker.recordDecision("deny", "a");
    breaker.recordDecision("require_approval", "c");
    breaker.recordDecision("deny", "a");
    expect(breaker.status()).toMatchObject({ tripped: false, consecutiveDenies: 1 });
  });

  it("cooldown_seconds resets an automatic trip after the cooldown", () => {
    const c = clock();
    const events: BreakerEvent[] = [];
    const breaker = new CircuitBreaker({ max_consecutive_denies: 1, cooldown_seconds: 300 }, { now: c.now });
    breaker.subscribe((e) => events.push(e));
    breaker.recordDecision("deny", "x");
    expect(breaker.check("x")).toMatchObject({ allowed: false, code: "CIRCUIT_OPEN", retryAfterSeconds: 300 });
    expect(breaker.status().autoResetAt).toBe(new Date(c.now() + 300_000).toISOString());
    c.advance(299);
    expect(breaker.check("x")).toMatchObject({ allowed: false, retryAfterSeconds: 1 });
    c.advance(1);
    expect(breaker.check("x")).toEqual({ allowed: true });
    expect(events.map((e) => [e.type, e.manual])).toEqual([["tripped", false], ["reset", false]]);
  });
});

describe("manual kill-switch", () => {
  it("trip blocks everything (even with no limits configured), reset restores", () => {
    const c = clock();
    const breaker = new CircuitBreaker({}, { now: c.now });
    const status = breaker.trip("suspicious exfiltration attempt", "alice");
    expect(status).toEqual({
      tripped: true,
      manualKillSwitch: true,
      reason: "suspicious exfiltration attempt",
      trippedAt: new Date(c.now()).toISOString(),
      actor: "alice",
      consecutiveDenies: 0,
      autoResetAt: null,
    });
    expect(breaker.check("get_repo")).toMatchObject({ allowed: false, code: "KILL_SWITCH_ACTIVE", reason: expect.stringMatching(/by alice/) });
    expect(breaker.checkFrozen()).toMatchObject({ allowed: false, code: "KILL_SWITCH_ACTIVE" });
    breaker.reset("bob");
    expect(breaker.check("get_repo")).toEqual({ allowed: true });
  });

  it("a manual kill-switch is never lifted by the cooldown", () => {
    const c = clock();
    const breaker = new CircuitBreaker({ cooldown_seconds: 1 }, { now: c.now });
    breaker.trip("freeze", "alice");
    c.advance(3600);
    expect(breaker.check("x")).toMatchObject({ allowed: false, code: "KILL_SWITCH_ACTIVE" });
  });

  it("kill-switch takes precedence over an automatic trip, and reset clears both", () => {
    const breaker = new CircuitBreaker({ max_consecutive_denies: 1 });
    breaker.recordDecision("deny", "x");
    breaker.trip("freeze", "alice");
    expect(breaker.check("x")).toMatchObject({ code: "KILL_SWITCH_ACTIVE" });
    breaker.reset("alice");
    expect(breaker.check("x")).toEqual({ allowed: true });
  });

  it("a throwing listener never affects enforcement", () => {
    const breaker = new CircuitBreaker({});
    breaker.subscribe(() => {
      throw new Error("boom");
    });
    expect(() => breaker.trip("x", "y")).not.toThrow();
    expect(breaker.check("t").allowed).toBe(false);
  });
});

describe("limits schema", () => {
  const base = "version: 1\nname: t\ndefault: deny\nservers: { s: { command: node } }\nrules: []\n";
  it("accepts a full limits block and stays backward compatible without one", () => {
    const full = parsePolicy(`${base}limits:\n  max_calls_per_minute: 60\n  max_consecutive_denies: 5\n  cooldown_seconds: 0\n  tool_limits:\n    - { tools: ["create_*"], max_calls: 10, window_seconds: 3600 }\n`);
    expect(full.ok).toBe(true);
    expect(parsePolicy(base).ok).toBe(true);
  });

  it.each([
    "limits: { max_calls_per_minute: 0 }",
    "limits: { max_calls_per_minute: 1.5 }",
    "limits: { max_consecutive_denies: -1 }",
    "limits: { unknown: 1 }",
    "limits: { tool_limits: [{ tools: [], max_calls: 1, window_seconds: 1 }] }",
    "limits: { tool_limits: [{ tools: ['x'], max_calls: 1, window_seconds: 0 }] }",
    "limits: { cooldown_seconds: -5 }",
    "limits: { max_calls_per_minute: 1000000 }",
  ])("rejects %s", (block) => {
    expect(parsePolicy(`${base}${block}\n`).ok).toBe(false);
  });
});
