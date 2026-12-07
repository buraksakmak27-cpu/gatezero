import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema, type CallToolResult, type Progress } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalStore } from "../../src/approval/index.js";
import type { AuditEvent } from "../../src/audit/index.js";
import { resolveCredentials } from "../../src/config/index.js";
import { parsePolicy, unwrapPolicy } from "../../src/policy/index.js";
import { Gateway, createGatewayServer, type DownstreamTools } from "../../src/proxy/index.js";

const POLICY = unwrapPolicy(
  parsePolicy(`version: 1
name: progress
default: deny
servers:
  s:
    command: node
rules:
  - { id: approve-write, effect: require_approval, server: s, tools: [write], reason: needs approval, approval: { ttl_seconds: 60 } }
  - { id: approve-short, effect: require_approval, server: s, tools: [write_short], reason: short ttl, approval: { ttl_seconds: 1 } }
  - { id: allow-read, effect: allow, server: s, tools: [read], reason: ok }
`),
);

const INTERVAL_MS = 40;
const SECRET_ARG = "super-secret-argument-value";
const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(closers.splice(0).map((c) => c()));
});

async function setup() {
  const approvals = new ApprovalStore();
  const events: AuditEvent[] = [];
  const downstream: DownstreamTools = {
    listTools: () => Promise.resolve({ tools: [] }),
    callTool: (name) => Promise.resolve({ content: [{ type: "text", text: `${name} done` }] }),
  };
  const gateway = new Gateway({
    loaded: POLICY,
    serverId: "s",
    audit: { log: (e) => (events.push(e), Promise.resolve()) },
    approvals,
    downstream,
    secrets: await resolveCredentials({}, { env: {} }),
    redaction: { keys: ["secret"], detectors: [] },
    approvalProgressIntervalMs: INTERVAL_MS,
    log: () => undefined,
  });
  const server = createGatewayServer(gateway);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const client = new Client({ name: "progress-test", version: "1.0.0" }, { capabilities: {} });
  await client.connect(clientTransport);
  closers.push(async () => {
    await client.close();
    await server.close();
  });
  return { client, approvals, events };
}

/** Track every interval created and cleared during the test. */
function trackIntervals() {
  const created = new Set<unknown>();
  const cleared = new Set<unknown>();
  const realSet = globalThis.setInterval;
  const realClear = globalThis.clearInterval;
  vi.spyOn(globalThis, "setInterval").mockImplementation(((...args: Parameters<typeof setInterval>) => {
    const handle = realSet(...args);
    created.add(handle);
    return handle;
  }) as typeof setInterval);
  vi.spyOn(globalThis, "clearInterval").mockImplementation(((handle?: Parameters<typeof clearInterval>[0]) => {
    cleared.add(handle);
    realClear(handle);
  }) as typeof clearInterval);
  return { created, leaked: () => [...created].filter((h) => !cleared.has(h)) };
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const text = (r: CallToolResult): string => r.content.map((c) => (c.type === "text" ? c.text : "")).join("");

async function waitPending(approvals: ApprovalStore): Promise<string> {
  await vi.waitFor(() => expect(approvals.listPending()).toHaveLength(1));
  return approvals.listPending()[0]?.approvalId ?? "";
}

describe("MCP progress keepalive during human approval", () => {
  it("keeps a request alive past the client's timeout and stops on approval", async () => {
    const { client, approvals } = await setup();
    const intervals = trackIntervals();
    const progress: Progress[] = [];

    const call = client.request({ method: "tools/call", params: { name: "write", arguments: { secret: SECRET_ARG } } }, CallToolResultSchema, {
      timeout: 200, // far shorter than the human takes
      resetTimeoutOnProgress: true,
      onprogress: (p) => progress.push(p),
    });
    const id = await waitPending(approvals);
    await sleep(600); // 3x the client timeout
    approvals.decide(id, { decision: "approve", approverId: "op" });

    const result = await call;
    expect(text(result)).toBe("write done");
    expect(progress.length).toBeGreaterThanOrEqual(5);
    expect(progress.map((p) => p.progress)).toEqual(progress.map((_, i) => i + 1)); // strictly increasing
    expect(progress[0]?.message).toMatch(new RegExp(`^Waiting for human approval \\(approvalId: ${id}, expires in \\d+s\\)$`));
    expect(JSON.stringify(progress)).not.toContain(SECRET_ARG);

    const countAtDecision = progress.length;
    await sleep(INTERVAL_MS * 4);
    expect(progress.length).toBe(countAtDecision);
    expect(intervals.created.size).toBe(1);
    expect(intervals.leaked()).toEqual([]);
  });

  it("without keepalive the same short client timeout fails (control)", async () => {
    const { client, approvals } = await setup();
    const call = client.request({ method: "tools/call", params: { name: "write", arguments: {} } }, CallToolResultSchema, { timeout: 200 });
    await expect(call).rejects.toThrow(/timed out/i);
    // Cancellation reached the gateway: the request is no longer waited on.
    await vi.waitFor(() => expect(approvals.waiterCount).toBe(0));
  });

  it("stops on deny", async () => {
    const { client, approvals } = await setup();
    const intervals = trackIntervals();
    const progress: Progress[] = [];
    const call = client.request({ method: "tools/call", params: { name: "write", arguments: {} } }, CallToolResultSchema, {
      onprogress: (p) => progress.push(p),
    });
    const id = await waitPending(approvals);
    await sleep(INTERVAL_MS * 2);
    approvals.decide(id, { decision: "deny", approverId: "op" });
    expect((await call).isError).toBe(true);
    const count = progress.length;
    expect(count).toBeGreaterThanOrEqual(1);
    await sleep(INTERVAL_MS * 4);
    expect(progress.length).toBe(count);
    expect(intervals.leaked()).toEqual([]);
  });

  it("stops when the approval expires", async () => {
    const { client, events } = await setup();
    const intervals = trackIntervals();
    const progress: Progress[] = [];
    const result = await client.request({ method: "tools/call", params: { name: "write_short", arguments: {} } }, CallToolResultSchema, {
      onprogress: (p) => progress.push(p),
      timeout: 10_000,
    });
    expect(result.isError).toBe(true);
    expect(events.at(-1)?.eventType).toBe("approval_expired");
    expect(progress.length).toBeGreaterThanOrEqual(10); // ~1s / 40ms
    const count = progress.length;
    await sleep(INTERVAL_MS * 4);
    expect(progress.length).toBe(count);
    expect(intervals.leaked()).toEqual([]);
  });

  it("stops when the client cancels the request", async () => {
    const { client, approvals, events } = await setup();
    const intervals = trackIntervals();
    const controller = new AbortController();
    const progress: Progress[] = [];
    const call = client.request({ method: "tools/call", params: { name: "write", arguments: {} } }, CallToolResultSchema, {
      signal: controller.signal,
      onprogress: (p) => progress.push(p),
    });
    await waitPending(approvals);
    await sleep(INTERVAL_MS * 2);
    controller.abort();
    await expect(call).rejects.toThrow();
    await vi.waitFor(() => expect(events.at(-1)?.eventType).toBe("approval_expired"));
    expect(intervals.leaked()).toEqual([]);
  });

  it("sends nothing and creates no timer when the client did not ask for progress", async () => {
    const { client, approvals } = await setup();
    const intervals = trackIntervals();
    const call = client.request({ method: "tools/call", params: { name: "write", arguments: {} } }, CallToolResultSchema);
    const id = await waitPending(approvals);
    await sleep(INTERVAL_MS * 3);
    approvals.decide(id, { decision: "approve", approverId: "op" });
    expect(text(await call)).toBe("write done");
    expect(intervals.created.size).toBe(0);
  });

  it("does not send progress for calls that need no approval", async () => {
    const { client } = await setup();
    const intervals = trackIntervals();
    const progress: Progress[] = [];
    const result = await client.request({ method: "tools/call", params: { name: "read", arguments: {} } }, CallToolResultSchema, {
      onprogress: (p) => progress.push(p),
    });
    expect(text(result)).toBe("read done");
    expect(progress).toEqual([]);
    expect(intervals.created.size).toBe(0);
  });
});
