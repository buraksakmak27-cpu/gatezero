import { describe, expect, it, vi } from "vitest";
import {
  APPROVAL_ID_PATTERN,
  ApprovalError,
  ApprovalStore,
  computeArgsHash,
  hashesEqual,
  type ApprovalEvent,
} from "../../src/approval/index.js";
import { canonicalJson, sha256Hex } from "../../src/utils/canonical.js";
import { ARGS, RAW_SECRET, newStore, requestInput } from "./helpers.js";

const CALL = { server: "github", tool: "create_pull_request", arguments: ARGS };

function approved(): { store: ApprovalStore; clock: ReturnType<typeof newStore>["clock"]; id: string } {
  const { store, clock } = newStore();
  const { approvalId } = store.createRequest(requestInput());
  expect(store.decide(approvalId, { decision: "approve", approverId: "alice" }).ok).toBe(true);
  return { store, clock, id: approvalId };
}

/** Same data, every object's keys in reverse order. */
function reverseKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(reverseKeys);
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(Object.entries(value).reverse().map(([k, v]) => [k, reverseKeys(v)]));
  }
  return value;
}

describe("createRequest", () => {
  it("creates a pending request with a random 128-bit id, argsHash and expiry", () => {
    const { store, clock } = newStore();
    const view = store.createRequest(requestInput());
    expect(view.approvalId).toMatch(APPROVAL_ID_PATTERN);
    expect(view.status).toBe("pending");
    expect(view.createdAt).toBe(clock.current);
    expect(view.expiresAt).toBe(clock.current + 300_000);
    expect(store.createRequest(requestInput()).approvalId).not.toBe(view.approvalId);
  });

  it("binds sha256(canonicalJson(raw arguments)) and never stores raw arguments", () => {
    const { store, clock } = newStore();
    const { approvalId } = store.createRequest(requestInput());
    store.decide(approvalId, { decision: "approve", approverId: "alice" });
    clock.advance(1);
    const result = store.consumeApproval(approvalId, CALL);
    if (!result.ok) throw new Error(result.reason);
    expect(result.approval.argsHash).toBe(sha256Hex(canonicalJson(ARGS)));
    expect(JSON.stringify(result.approval)).not.toContain(RAW_SECRET);
    expect(JSON.stringify(store.get(approvalId))).not.toContain(RAW_SECRET);
    expect(store.get(approvalId)).not.toHaveProperty("argsHash");
  });

  it("stores a frozen deep copy of the redacted arguments", () => {
    const { store } = newStore();
    const redacted = { owner: "my-org", nested: { a: 1 } };
    const view = store.createRequest(requestInput({ redactedArguments: redacted }));
    redacted.nested.a = 999;
    expect(view.redactedArguments).toEqual({ owner: "my-org", nested: { a: 1 } });
    expect(Object.isFrozen((view.redactedArguments as { nested: object }).nested)).toBe(true);
  });

  it.each<[string, Record<string, unknown>]>([
    ["ttl 0", { ttlSeconds: 0 }],
    ["ttl too long", { ttlSeconds: 3601 }],
    ["fractional ttl", { ttlSeconds: 1.5 }],
    ["empty tool", { tool: "" }],
    ["empty server", { server: "" }],
    ["unknown field", { extra: true }],
    ["non-canonicalizable arguments", { arguments: { n: Number.NaN } }],
    ["circular redacted arguments", { redactedArguments: (() => { const o: Record<string, unknown> = {}; o["self"] = o; return o; })() }],
  ])("rejects invalid input: %s", (_label, override) => {
    const { store } = newStore();
    expect(() => store.createRequest({ ...requestInput(), ...override } as never)).toThrow(ApprovalError);
    expect(store.listPending()).toHaveLength(0);
  });

  it("enforces a cap on simultaneously pending requests", () => {
    const store = new ApprovalStore({ maxPending: 2 });
    store.createRequest(requestInput());
    store.createRequest(requestInput());
    expect(() => store.createRequest(requestInput())).toThrow(/Too many pending/);
  });
});

describe("decide", () => {
  it("transitions pending -> approved / denied once", () => {
    const { store } = newStore();
    const a = store.createRequest(requestInput()).approvalId;
    const b = store.createRequest(requestInput()).approvalId;
    expect(store.decide(a, { decision: "approve", approverId: "alice", comment: "ok" })).toMatchObject({
      ok: true,
      approval: { status: "approved", decision: { decision: "approve", approverId: "alice", comment: "ok" } },
    });
    expect(store.decide(b, { decision: "deny", approverId: "bob" })).toMatchObject({ ok: true, approval: { status: "denied" } });
    expect(store.decide(a, { decision: "deny", approverId: "mallory" })).toMatchObject({ ok: false, code: "ALREADY_DECIDED" });
    expect(store.decide(b, { decision: "approve", approverId: "mallory" })).toMatchObject({ ok: false, code: "ALREADY_DECIDED" });
  });

  it("rejects unknown ids, expired requests and invalid input", () => {
    const { store, clock } = newStore();
    const id = store.createRequest(requestInput({ ttlSeconds: 10 })).approvalId;
    expect(store.decide("0".repeat(32), { decision: "approve", approverId: "a" })).toMatchObject({ ok: false, code: "NOT_FOUND" });
    expect(store.decide(id, { decision: "approve", approverId: "" })).toMatchObject({ ok: false, code: "INVALID_INPUT" });
    expect(store.decide(id, { decision: "maybe", approverId: "a" } as never)).toMatchObject({ ok: false, code: "INVALID_INPUT" });
    clock.advance(10_001);
    expect(store.decide(id, { decision: "approve", approverId: "a" })).toMatchObject({ ok: false, code: "EXPIRED" });
  });
});

describe("consumeApproval binding", () => {
  it("succeeds for the exact approved call", () => {
    const { store, id } = approved();
    expect(store.consumeApproval(id, CALL)).toMatchObject({ ok: true, approval: { status: "consumed" } });
  });

  it("matches when argument keys are reordered (canonical JSON)", () => {
    const { store, id } = approved();
    const reordered = reverseKeys(ARGS);
    expect(JSON.stringify(reordered)).not.toBe(JSON.stringify(ARGS));
    expect(store.consumeApproval(id, { ...CALL, arguments: reordered }).ok).toBe(true);
  });

  it.each<[string, unknown]>([
    ["one character changed in a string", { ...ARGS, title: "Fix bud" }],
    ["one character changed in a nested value", { ...ARGS, body: { text: "Detailz", labels: ["bug", "p1"] } }],
    ["array order changed", { ...ARGS, body: { text: "Details", labels: ["p1", "bug"] } }],
    ["extra argument", { ...ARGS, draft: true }],
    ["missing argument", (({ base: _b, ...rest }) => rest)(ARGS)],
    ["type changed (number vs string)", { ...ARGS, repo: 1 }],
    ["redacted args substituted for raw", "redacted"],
    ["no arguments", {}],
  ])("ARGS_MISMATCH when %s", (_label, args) => {
    const { store, id } = approved();
    const callArgs = args === "redacted" ? store.get(id)?.redactedArguments : args;
    expect(store.consumeApproval(id, { ...CALL, arguments: callArgs })).toMatchObject({ ok: false, code: "ARGS_MISMATCH" });
  });

  it("TOOL_MISMATCH for a different tool", () => {
    const { store, id } = approved();
    expect(store.consumeApproval(id, { ...CALL, tool: "merge_pull_request" })).toMatchObject({ ok: false, code: "TOOL_MISMATCH" });
  });

  it("SERVER_MISMATCH for a different server", () => {
    const { store, id } = approved();
    expect(store.consumeApproval(id, { ...CALL, server: "gitlab" })).toMatchObject({ ok: false, code: "SERVER_MISMATCH" });
  });

  it("a mismatched attempt revokes the approval (cannot be retried with the right args)", () => {
    const { store, id } = approved();
    expect(store.consumeApproval(id, { ...CALL, tool: "delete_repository" }).ok).toBe(false);
    expect(store.consumeApproval(id, CALL)).toMatchObject({ ok: false, code: "NOT_APPROVED" });
    expect(store.get(id)?.status).toBe("revoked");
  });

  it("ARGS_MISMATCH (not a crash) for non-canonicalizable arguments", () => {
    const { store, id } = approved();
    expect(store.consumeApproval(id, { ...CALL, arguments: { n: 1n } })).toMatchObject({ ok: false, code: "ARGS_MISMATCH" });
  });

  it("NOT_FOUND for unknown ids", () => {
    const { store } = newStore();
    expect(store.consumeApproval("f".repeat(32), CALL)).toMatchObject({ ok: false, code: "NOT_FOUND" });
    expect(store.consumeApproval("__proto__", CALL)).toMatchObject({ ok: false, code: "NOT_FOUND" });
  });

  it("NOT_APPROVED while pending or after deny", () => {
    const { store } = newStore();
    const pending = store.createRequest(requestInput()).approvalId;
    expect(store.consumeApproval(pending, CALL)).toMatchObject({ ok: false, code: "NOT_APPROVED" });
    store.decide(pending, { decision: "deny", approverId: "bob" });
    expect(store.consumeApproval(pending, CALL)).toMatchObject({ ok: false, code: "NOT_APPROVED" });
  });

  it("EXPIRED after the TTL (fake clock), even if approved", () => {
    const { store, clock, id } = approved();
    clock.advance(300_000); // exactly at expiresAt: still valid
    clock.advance(1);
    expect(store.consumeApproval(id, CALL)).toMatchObject({ ok: false, code: "EXPIRED" });
    expect(store.get(id)?.status).toBe("expired");
  });

  it("valid exactly at expiresAt (now <= expiresAt)", () => {
    const { store, clock, id } = approved();
    clock.advance(300_000);
    expect(store.consumeApproval(id, CALL).ok).toBe(true);
  });

  it("replay: second consume returns ALREADY_CONSUMED", () => {
    const { store, id } = approved();
    expect(store.consumeApproval(id, CALL).ok).toBe(true);
    expect(store.consumeApproval(id, CALL)).toMatchObject({ ok: false, code: "ALREADY_CONSUMED" });
    expect(store.consumeApproval(id, { ...CALL, tool: "x" })).toMatchObject({ ok: false, code: "ALREADY_CONSUMED" });
  });

  it("concurrent consume race: exactly one succeeds", async () => {
    const { store, id } = approved();
    const results = await Promise.all(
      Array.from({ length: 20 }, () => Promise.resolve().then(() => store.consumeApproval(id, CALL))),
    );
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(results.filter((r) => !r.ok).every((r) => !r.ok && r.code === "ALREADY_CONSUMED")).toBe(true);
  });
});

describe("hash helpers", () => {
  it("computeArgsHash is key-order independent", () => {
    expect(computeArgsHash({ a: 1, b: 2 })).toBe(computeArgsHash({ b: 2, a: 1 }));
  });

  it("hashesEqual is strict about format", () => {
    const h = computeArgsHash({});
    expect(hashesEqual(h, h)).toBe(true);
    expect(hashesEqual(h, computeArgsHash({ a: 1 }))).toBe(false);
    expect(hashesEqual(h, h.slice(0, 62))).toBe(false);
    expect(hashesEqual(h, "zz".repeat(32))).toBe(false);
    expect(hashesEqual("", "")).toBe(false);
  });
});

describe("waitForDecision", () => {
  it("resolves as soon as decide() is called (event-driven)", async () => {
    const { store } = newStore();
    const { approvalId } = store.createRequest(requestInput());
    const waiting = store.waitForDecision(approvalId, 60_000);
    expect(store.waiterCount).toBe(1);
    setTimeout(() => store.decide(approvalId, { decision: "approve", approverId: "alice" }), 5);
    const start = performance.now();
    await expect(waiting).resolves.toBe("approved");
    expect(performance.now() - start).toBeLessThan(1000);
    expect(store.waiterCount).toBe(0);
  });

  it("resolves 'denied' on deny, for every concurrent waiter", async () => {
    const { store } = newStore();
    const { approvalId } = store.createRequest(requestInput());
    const waiters = [store.waitForDecision(approvalId, 60_000), store.waitForDecision(approvalId, 60_000)];
    store.decide(approvalId, { decision: "deny", approverId: "bob" });
    await expect(Promise.all(waiters)).resolves.toEqual(["denied", "denied"]);
    expect(store.waiterCount).toBe(0);
  });

  it("resolves 'expired' on timeout and cleans up its timer", async () => {
    vi.useFakeTimers();
    try {
      const { store } = newStore();
      const { approvalId } = store.createRequest(requestInput());
      const waiting = store.waitForDecision(approvalId, 1000);
      expect(vi.getTimerCount()).toBe(1);
      await vi.advanceTimersByTimeAsync(1000);
      await expect(waiting).resolves.toBe("expired");
      expect(vi.getTimerCount()).toBe(0);
      expect(store.waiterCount).toBe(0);
      expect(store.get(approvalId)?.status).toBe("pending"); // waiting timed out, request did not
    } finally {
      vi.useRealTimers();
    }
  });

  it("caps the wait at the request's TTL", async () => {
    vi.useFakeTimers();
    try {
      const store = new ApprovalStore(); // real Date.now under fake timers
      const { approvalId } = store.createRequest(requestInput({ ttlSeconds: 2 }));
      const waiting = store.waitForDecision(approvalId, 60_000);
      await vi.advanceTimersByTimeAsync(2001);
      await expect(waiting).resolves.toBe("expired");
      expect(store.get(approvalId)?.status).toBe("expired");
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("resolves 'expired' when the AbortSignal fires, removing its listener and timer", async () => {
    vi.useFakeTimers();
    try {
      const { store } = newStore();
      const { approvalId } = store.createRequest(requestInput());
      const controller = new AbortController();
      const removeSpy = vi.spyOn(controller.signal, "removeEventListener");
      const waiting = store.waitForDecision(approvalId, 60_000, controller.signal);
      controller.abort();
      await expect(waiting).resolves.toBe("expired");
      expect(removeSpy).toHaveBeenCalledWith("abort", expect.any(Function));
      expect(vi.getTimerCount()).toBe(0);
      expect(store.waiterCount).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("removes the abort listener when the decision arrives first", async () => {
    const { store } = newStore();
    const { approvalId } = store.createRequest(requestInput());
    const controller = new AbortController();
    const removeSpy = vi.spyOn(controller.signal, "removeEventListener");
    const waiting = store.waitForDecision(approvalId, 60_000, controller.signal);
    store.decide(approvalId, { decision: "approve", approverId: "alice" });
    await expect(waiting).resolves.toBe("approved");
    expect(removeSpy).toHaveBeenCalledWith("abort", expect.any(Function));
  });

  it("resolves immediately for already-aborted signals, decided, unknown or finished requests", async () => {
    const { store, id } = approved();
    await expect(store.waitForDecision(id, 60_000)).resolves.toBe("approved");
    await expect(store.waitForDecision("0".repeat(32), 60_000)).resolves.toBe("expired");
    const pending = store.createRequest(requestInput()).approvalId;
    await expect(store.waitForDecision(pending, 60_000, AbortSignal.abort())).resolves.toBe("expired");
    store.consumeApproval(id, CALL);
    await expect(store.waitForDecision(id, 60_000)).resolves.toBe("expired");
    expect(store.waiterCount).toBe(0);
  });
});

describe("events & housekeeping", () => {
  it("emits lifecycle events with redacted views only; broken listeners are isolated", () => {
    const { store } = newStore();
    const events: ApprovalEvent[] = [];
    store.subscribe(() => {
      throw new Error("broken listener");
    });
    const unsubscribe = store.subscribe((e) => events.push(e));
    const { approvalId } = store.createRequest(requestInput());
    store.decide(approvalId, { decision: "approve", approverId: "alice" });
    store.consumeApproval(approvalId, CALL);
    unsubscribe();
    store.createRequest(requestInput());
    expect(events.map((e) => e.type)).toEqual(["created", "decided", "consumed"]);
    expect(JSON.stringify(events)).not.toContain(RAW_SECRET);
    expect(events.some((e) => "argsHash" in e.approval)).toBe(false);
  });

  it("listPending excludes expired and decided requests", () => {
    const { store, clock } = newStore();
    const short = store.createRequest(requestInput({ ttlSeconds: 1 })).approvalId;
    const decided = store.createRequest(requestInput()).approvalId;
    const open = store.createRequest(requestInput()).approvalId;
    store.decide(decided, { decision: "deny", approverId: "bob" });
    clock.advance(1001);
    expect(store.listPending().map((v) => v.approvalId)).toEqual([open]);
    expect(store.get(short)?.status).toBe("expired");
  });

  it("prune drops old finished records; a pruned approval can still never be used", () => {
    const { store, clock, id } = approved();
    store.consumeApproval(id, CALL);
    clock.advance(400_000);
    expect(store.prune(60_000)).toBe(1);
    expect(store.consumeApproval(id, CALL)).toMatchObject({ ok: false, code: "NOT_FOUND" });
  });
});
