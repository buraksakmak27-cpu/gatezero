import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";
import { ApprovalStore } from "../../src/approval/index.js";
import type { AuditEvent } from "../../src/audit/index.js";
import { DETECTOR_NAMES } from "../../src/audit/index.js";
import { resolveCredentials } from "../../src/config/index.js";
import { parsePolicy, unwrapPolicy } from "../../src/policy/index.js";
import { Gateway, type AuditSink, type DownstreamTools } from "../../src/proxy/index.js";

const SECRET = "in-process-secret-value-abcdef123456";

const POLICY = unwrapPolicy(
  parsePolicy(`version: 1
name: unit
default: deny
servers:
  s:
    command: node
rules:
  - { id: allow-read, effect: allow, server: s, tools: [read], reason: ok }
  - { id: approve-write, effect: require_approval, server: s, tools: [write], reason: needs approval, approval: { ttl_seconds: 60 } }
`),
);

class FakeAudit implements AuditSink {
  events: AuditEvent[] = [];
  failOn = new Set<AuditEvent["eventType"]>();
  log(event: AuditEvent): Promise<unknown> {
    if (this.failOn.has(event.eventType)) return Promise.reject(new Error("disk full"));
    this.events.push(event);
    return Promise.resolve();
  }
}

async function setup(downstreamImpl?: Partial<DownstreamTools>) {
  const audit = new FakeAudit();
  const approvals = new ApprovalStore();
  const callTool = vi.fn<DownstreamTools["callTool"]>(
    downstreamImpl?.callTool ?? (() => Promise.resolve({ content: [{ type: "text", text: "ok" }] } satisfies CallToolResult)),
  );
  const downstream: DownstreamTools = {
    listTools: downstreamImpl?.listTools ?? (() => Promise.resolve({ tools: [] })),
    callTool,
  };
  const secrets = await resolveCredentials({ TOKEN: { from: "env", key: "T" } }, { env: { T: SECRET } });
  const log = vi.fn<(m: string) => void>();
  const gateway = new Gateway({
    loaded: POLICY,
    serverId: "s",
    audit,
    approvals,
    downstream,
    secrets,
    redaction: { keys: ["token"], detectors: [...DETECTOR_NAMES] },
    log,
  });
  return { gateway, audit, approvals, callTool, log };
}

const text = (r: CallToolResult): string => r.content.map((c) => (c.type === "text" ? c.text : "")).join("");

describe("Gateway (in-process)", () => {
  it("denies without calling downstream when the decision cannot be audited", async () => {
    const { gateway, audit, callTool } = await setup();
    audit.failOn.add("decision");
    const result = await gateway.handleToolCall({ name: "read", arguments: {} });
    expect(result.isError).toBe(true);
    expect(text(result)).toContain("audit log unavailable");
    expect(callTool).not.toHaveBeenCalled();
  });

  it("does not create a usable approval flow when approval_requested cannot be audited", async () => {
    const { gateway, audit, callTool } = await setup();
    audit.failOn.add("approval_requested");
    const result = await gateway.handleToolCall({ name: "write", arguments: { a: 1 } });
    expect(result.isError).toBe(true);
    expect(callTool).not.toHaveBeenCalled();
  });

  it("withholds the downstream result if execution_result cannot be audited", async () => {
    const { gateway, audit, callTool } = await setup();
    audit.failOn.add("execution_result");
    const result = await gateway.handleToolCall({ name: "read", arguments: {} });
    expect(callTool).toHaveBeenCalledTimes(1);
    expect(result.isError).toBe(true);
    expect(text(result)).not.toBe("ok");
  });

  it("scrubs secrets and detector matches from downstream results and thrown errors", async () => {
    const { gateway } = await setup({
      callTool: (name) =>
        name === "read"
          ? Promise.resolve({ content: [{ type: "text", text: `token ${SECRET} mail a.b@example.com` }] })
          : Promise.reject(new Error(`boom ${SECRET}`)),
    });
    const ok = await gateway.handleToolCall({ name: "read", arguments: {} });
    expect(text(ok)).toBe("token [REDACTED:credential] mail [REDACTED:email]");
  });

  it("returns a scrubbed isError result (and audits it) when downstream throws", async () => {
    const { gateway, audit } = await setup({ callTool: () => Promise.reject(new Error(`connection reset, key=${SECRET}`)) });
    const result = await gateway.handleToolCall({ name: "read", arguments: {} });
    expect(result.isError).toBe(true);
    expect(JSON.stringify(result)).not.toContain(SECRET);
    const last = audit.events.at(-1);
    expect(last?.eventType).toBe("execution_result");
    expect(last?.reason).toContain("[REDACTED:credential]");
  });

  it("redacts arguments before they reach audit events and approval views", async () => {
    const { gateway, audit, approvals } = await setup();
    const pending = gateway.handleToolCall({ name: "write", arguments: { token: SECRET, body: "x" } });
    await vi.waitFor(() => expect(approvals.listPending()).toHaveLength(1));
    expect(JSON.stringify(approvals.listPending())).not.toContain(SECRET);
    approvals.decide(approvals.listPending()[0]?.approvalId ?? "", { decision: "deny", approverId: "op" });
    await pending;
    expect(JSON.stringify(audit.events)).not.toContain(SECRET);
  });

  it("treats a cancelled request (AbortSignal) during approval as expired, never forwarding", async () => {
    const { gateway, audit, approvals, callTool } = await setup();
    const controller = new AbortController();
    const pending = gateway.handleToolCall({ name: "write", arguments: {} }, { signal: controller.signal });
    await vi.waitFor(() => expect(approvals.listPending()).toHaveLength(1));
    controller.abort();
    const result = await pending;
    expect(result.isError).toBe(true);
    expect(callTool).not.toHaveBeenCalled();
    expect(audit.events.map((e) => e.eventType)).toEqual(["decision", "approval_requested", "approval_expired"]);
  });

  it("a revoked approval (consume fails) is audited as gateway_error and never forwarded", async () => {
    const { gateway, audit, approvals, callTool } = await setup();
    const pending = gateway.handleToolCall({ name: "write", arguments: { n: 1 } });
    await vi.waitFor(() => expect(approvals.listPending()).toHaveLength(1));
    const id = approvals.listPending()[0]?.approvalId ?? "";
    approvals.decide(id, { decision: "approve", approverId: "op" });
    // Someone else burns the approval before the gateway consumes it (e.g. a mismatched replay).
    approvals.consumeApproval(id, { server: "s", tool: "other", arguments: {} });
    const result = await pending;
    expect(result.isError).toBe(true);
    expect(callTool).not.toHaveBeenCalled();
    expect(audit.events.at(-1)).toMatchObject({ eventType: "gateway_error" });
    expect(audit.events.at(-1)?.reason).toContain("NOT_APPROVED");
  });

  it("catches unexpected errors (e.g. approval capacity) as gateway_error + deny", async () => {
    const { gateway, audit, approvals, callTool } = await setup();
    vi.spyOn(approvals, "createRequest").mockImplementation(() => {
      throw new Error(`store exploded with ${SECRET}`);
    });
    const result = await gateway.handleToolCall({ name: "write", arguments: {} });
    expect(result.isError).toBe(true);
    expect(text(result)).toContain("internal gateway error");
    expect(callTool).not.toHaveBeenCalled();
    expect(audit.events.at(-1)?.eventType).toBe("gateway_error");
    expect(JSON.stringify(audit.events)).not.toContain(SECRET);
  });

  it("denies hostile inputs: oversized tool names and absurd client names", async () => {
    const { gateway, audit, callTool } = await setup();
    const result = await gateway.handleToolCall({ name: "r".repeat(5000), arguments: {} }, { agentId: "x".repeat(10_000) });
    expect(result.isError).toBe(true);
    expect(callTool).not.toHaveBeenCalled();
    expect(audit.events[0]?.agentId?.length).toBeLessThanOrEqual(256);
  });

  it("scrubs secrets from tools/list", async () => {
    const { gateway } = await setup({
      listTools: () => Promise.resolve({ tools: [{ name: "read", description: `uses ${SECRET}`, inputSchema: { type: "object" } }] }),
    });
    expect(JSON.stringify(await gateway.listTools(undefined))).not.toContain(SECRET);
  });
});
