import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalStore, generateApprovalToken, startApprovalServer, type ApprovalServer } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES, verifyAuditLog, type AuditEntry } from "../../src/audit/index.js";
import { resolveCredentials } from "../../src/config/index.js";
import { CircuitBreaker } from "../../src/limits/index.js";
import { parsePolicy, unwrapPolicy } from "../../src/policy/index.js";
import { Gateway, type DownstreamTools } from "../../src/proxy/index.js";
import { tempDir } from "../audit/helpers.js";

const POLICY = unwrapPolicy(
  parsePolicy(`version: 1
name: limits
default: deny
servers: { github: { command: node } }
rules:
  - { id: deny-destructive, effect: deny, server: github, tools: ["delete_*"], reason: Destructive }
  - { id: approve-writes, effect: require_approval, server: github, tools: [create_issue], reason: Writes, approval: { ttl_seconds: 60 } }
  - { id: allow-reads, effect: allow, server: github, tools: ["get_*"], reason: Reads }
limits:
  max_calls_per_minute: 1000
  max_consecutive_denies: 3
`),
);

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((c) => c()));
});

async function setup(options: { breaker?: CircuitBreaker; http?: boolean } = {}) {
  const dir = await tempDir();
  const auditPath = join(dir, "audit.jsonl");
  const audit = await AuditLogger.open({ path: auditPath, redaction: { keys: [], detectors: [...DETECTOR_NAMES] }, fsync: false });
  const approvals = new ApprovalStore();
  const calls: string[] = [];
  const downstream: DownstreamTools = {
    listTools: () => Promise.resolve({ tools: [] }),
    callTool: (name) => (calls.push(name), Promise.resolve({ content: [{ type: "text", text: `${name} ok` }] })),
  };
  const breaker = options.breaker ?? new CircuitBreaker(POLICY.policy.limits ?? {});
  const gateway = new Gateway({
    loaded: POLICY,
    serverId: "github",
    audit,
    approvals,
    downstream,
    secrets: await resolveCredentials({}, { env: {} }),
    redaction: { keys: [], detectors: [...DETECTOR_NAMES] },
    log: () => undefined,
    breaker,
  });
  let http: ApprovalServer | undefined;
  const token = generateApprovalToken();
  if (options.http === true) {
    http = await startApprovalServer({ store: approvals, token, killSwitch: breaker });
    cleanups.push(() => http?.close() ?? Promise.resolve());
  }
  const api = async (path: string, body?: unknown) => {
    const res = await fetch(`${http?.url ?? ""}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: { Authorization: `Bearer ${token}`, ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  const call = (name: string) => gateway.handleToolCall({ name, arguments: { owner: "my-org" } });
  const entries = async (): Promise<AuditEntry[]> => {
    await audit.flush();
    await new Promise((r) => setTimeout(r, 0));
    await audit.flush();
    return (await readFile(auditPath, "utf8")).split("\n").filter(Boolean).map((l) => JSON.parse(l) as AuditEntry);
  };
  return { gateway, breaker, approvals, calls, call, api, entries, auditPath };
}

const text = (r: { content: { type: string; text?: string }[] }) => r.content.map((c) => c.text ?? "").join("");

describe("gateway + circuit breaker", () => {
  it("max_consecutive_denies: 3 denies trip the breaker; then an ALLOWED read is denied too, until reset", async () => {
    const gw = await setup();
    for (let i = 0; i < 3; i++) expect((await gw.call("delete_repository")).isError).toBe(true);
    const blocked = await gw.call("get_repo");
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toMatch(/CIRCUIT_OPEN/);
    expect(gw.calls).toEqual([]);

    const entries = await gw.entries();
    const breakerEntries = entries.filter((e) => e.eventType === "circuit_breaker");
    expect(breakerEntries.map((e) => e.reason)).toEqual([
      expect.stringMatching(/^Circuit breaker tripped by system: 3 consecutive denied calls/),
      expect.stringMatching(/^CIRCUIT_OPEN: /),
    ]);
    // The decision that caused the trip is logged before the trip itself.
    const tripIndex = entries.findIndex((e) => e.eventType === "circuit_breaker");
    expect(entries[tripIndex - 1]).toMatchObject({ eventType: "decision", effect: "deny", tool: "delete_repository" });
    expect(breakerEntries[1]).toMatchObject({ tool: "get_repo", effect: "deny", matchedRuleId: null });

    gw.breaker.reset("alice");
    expect(text(await gw.call("get_repo"))).toBe("get_repo ok");
    expect(await verifyAuditLog(gw.auditPath)).toMatchObject({ valid: true });
  });

  it("rate limit: call N+1 is denied before the policy is even evaluated", async () => {
    let t = Date.UTC(2026, 11, 7);
    const gw = await setup({ breaker: new CircuitBreaker({ max_calls_per_minute: 2 }, { now: () => t }) });
    expect(text(await gw.call("get_repo"))).toBe("get_repo ok");
    expect(text(await gw.call("get_repo"))).toBe("get_repo ok");
    const third = await gw.call("get_repo");
    expect(text(third)).toMatch(/RATE_LIMIT_EXCEEDED.*Retry after 60s/);
    expect(gw.calls).toHaveLength(2);
    const decisions = (await gw.entries()).filter((e) => e.eventType === "decision");
    expect(decisions).toHaveLength(2); // the third call never reached policy evaluation
    t += 60_000;
    expect(text(await gw.call("get_repo"))).toBe("get_repo ok");
  });

  it("concurrent calls cannot both slip under a limit", async () => {
    const gw = await setup({ breaker: new CircuitBreaker({ max_calls_per_minute: 5 }) });
    const results = await Promise.all(Array.from({ length: 20 }, () => gw.call("get_repo")));
    expect(results.filter((r) => r.isError !== true)).toHaveLength(5);
    expect(gw.calls).toHaveLength(5);
  });

  it("delegation/policy denies count towards the streak (probing), blocked calls do not", async () => {
    const gw = await setup();
    await gw.call("delete_a");
    await gw.call("get_repo"); // allow: resets the streak
    await gw.call("delete_b");
    await gw.call("delete_c");
    expect(gw.breaker.status()).toMatchObject({ tripped: false, consecutiveDenies: 2 });
  });
});

describe("kill-switch over HTTP", () => {
  it("POST /kill-switch/trip immediately blocks an allowed call; POST /kill-switch/reset restores it", async () => {
    const gw = await setup({ http: true });
    expect(text(await gw.call("get_repo"))).toBe("get_repo ok");

    const trip = await gw.api("/kill-switch/trip", { reason: "agent is exfiltrating data", actor: "alice" });
    expect(trip.status).toBe(200);
    expect(trip.body.killSwitch).toMatchObject({ tripped: true, manualKillSwitch: true, actor: "alice", reason: "agent is exfiltrating data" });

    const blocked = await gw.call("get_repo");
    expect(text(blocked)).toMatch(/KILL_SWITCH_ACTIVE.*by alice.*exfiltrating/);
    expect(gw.calls).toEqual(["get_repo"]);
    expect((await gw.api("/kill-switch")).body.killSwitch).toMatchObject({ tripped: true });

    const reset = await gw.api("/kill-switch/reset", { actor: "bob" });
    expect(reset.body.killSwitch).toMatchObject({ tripped: false, manualKillSwitch: false });
    expect(text(await gw.call("get_repo"))).toBe("get_repo ok");

    const reasons = (await gw.entries()).filter((e) => e.eventType === "circuit_breaker").map((e) => e.reason);
    expect(reasons).toEqual([
      "Kill-switch tripped by alice: agent is exfiltrating data",
      expect.stringMatching(/^KILL_SWITCH_ACTIVE/),
      "Kill-switch reset by bob: Reset by bob",
    ]);
  });

  it("tripping denies calls already waiting for human approval", async () => {
    const gw = await setup({ http: true });
    const pending = gw.call("create_issue");
    await vi.waitFor(() => expect(gw.approvals.listPending()).toHaveLength(1));
    await gw.api("/kill-switch/trip", { reason: "freeze", actor: "alice" });
    const result = await pending;
    expect(text(result)).toMatch(/system:kill-switch/);
    expect(gw.calls).toEqual([]);
  });

  it("an approval granted at the same moment as a trip is still blocked before forwarding", async () => {
    const gw = await setup();
    const pending = gw.call("create_issue");
    await vi.waitFor(() => expect(gw.approvals.listPending()).toHaveLength(1));
    const id = gw.approvals.listPending()[0]?.approvalId ?? "";
    gw.approvals.decide(id, { decision: "approve", approverId: "bob" }); // approved first...
    gw.breaker.trip("freeze", "alice"); // ...then frozen before the gateway resumes
    const result = await pending;
    expect(text(result)).toMatch(/KILL_SWITCH_ACTIVE/);
    expect(gw.calls).toEqual([]);
  });

  it.each<[string, string, unknown, number]>([
    ["trip without actor", "/kill-switch/trip", { reason: "x" }, 400],
    ["trip with extra field", "/kill-switch/trip", { reason: "x", actor: "a", force: true }, 400],
    ["reset without actor", "/kill-switch/reset", {}, 400],
    ["unknown sub-route", "/kill-switch/explode", { actor: "a" }, 404],
  ])("%s -> %i", async (_l, path, body, status) => {
    const gw = await setup({ http: true });
    expect((await gw.api(path, body)).status).toBe(status);
    expect(gw.breaker.status().tripped).toBe(false);
  });

  it("requires the bearer token, and is 404 when the server has no kill-switch", async () => {
    const gw = await setup({ http: true });
    expect((await gw.api("/kill-switch")).status).toBe(200);
    const token = generateApprovalToken();
    const plain = await startApprovalServer({ store: new ApprovalStore(), token });
    cleanups.push(() => plain.close());
    expect((await fetch(`${plain.url}/kill-switch`)).status).toBe(401);
    const res = await fetch(`${plain.url}/kill-switch`, { headers: { Authorization: `Bearer ${token}` } });
    expect(res.status).toBe(404);
    await res.body?.cancel();
  });

});
