import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalStore } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES, loadPublicKey, verifyAuditLog, type AuditEntry } from "../../src/audit/index.js";
import { resolveCredentials } from "../../src/config/index.js";
import { createRootDelegation, delegateToken, type DelegationToken } from "../../src/delegation/index.js";
import { parsePolicy, unwrapPolicy } from "../../src/policy/index.js";
import { Gateway, createGatewayServer, delegationFromMeta, type DownstreamTools } from "../../src/proxy/index.js";
import { tempDir } from "../audit/helpers.js";
import { CODER, PLANNER, ROOT, at, forgeChild, newKey, rootGrant, threeHopChain } from "../delegation/helpers.js";

const POLICY = unwrapPolicy(
  parsePolicy(`version: 1
name: delegation
default: deny
servers:
  github:
    command: node
  vault:
    command: node
    require_delegation: true
rules:
  - { id: deny-destructive, effect: deny, server: github, tools: ["delete_*"], reason: Destructive operations are prohibited }
  - { id: approve-writes, effect: require_approval, server: github, tools: [create_issue], reason: Writes need a human, approval: { ttl_seconds: 60 } }
  - { id: allow-reads, effect: allow, server: github, tools: ["get_*"], reason: Reads are fine }
  - { id: allow-vault-read, effect: allow, server: vault, tools: [read_secret], reason: Vault reads }
`),
);

const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((c) => c()));
});

async function setup(options: { serverId?: string; trusted?: boolean; clock?: () => Date } = {}) {
  const dir = await tempDir();
  const auditPath = join(dir, "audit.jsonl");
  const audit = await AuditLogger.open({ path: auditPath, redaction: { keys: ["secret"], detectors: [...DETECTOR_NAMES] }, fsync: false });
  const approvals = new ApprovalStore();
  const downstreamCalls: string[] = [];
  const downstream: DownstreamTools = {
    listTools: () => Promise.resolve({ tools: [] }),
    callTool: (name) => {
      downstreamCalls.push(name);
      return Promise.resolve({ content: [{ type: "text", text: `${name} done` }] });
    },
  };
  const gateway = new Gateway({
    loaded: POLICY,
    serverId: options.serverId ?? "github",
    audit,
    approvals,
    downstream,
    secrets: await resolveCredentials({}, { env: {} }),
    redaction: { keys: ["secret"], detectors: [...DETECTOR_NAMES] },
    now: options.clock ?? (() => at(120)),
    log: () => undefined,
    delegation: { trustedRootKeys: options.trusted === false ? [] : [loadPublicKey(ROOT.publicKeyPem)] },
  });
  const server = createGatewayServer(gateway);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const client = new Client({ name: "coder-agent-client", version: "1.0.0" }, { capabilities: {} });
  await client.connect(clientTransport);
  closers.push(async () => {
    await client.close();
    await server.close();
  });

  const call = (name: string, args: Record<string, unknown>, delegation?: unknown): Promise<CallToolResult> =>
    client.request(
      {
        method: "tools/call",
        params: { name, arguments: args, ...(delegation !== undefined ? { _meta: { gatezero: { delegation } } } : {}) },
      },
      CallToolResultSchema,
    );
  const entries = async (): Promise<AuditEntry[]> => {
    await audit.flush();
    return (await readFile(auditPath, "utf8"))
      .split("\n")
      .filter((l) => l.length > 0)
      .map((l) => JSON.parse(l) as AuditEntry);
  };
  return { call, entries, approvals, downstreamCalls, auditPath };
}

const text = (r: CallToolResult): string => r.content.map((c) => (c.type === "text" ? c.text : "")).join("");
const PATH = ["user:alice", "planner-agent", "coder-agent"];

/** Root grant that allows EVERYTHING on github, delegated down to coder-agent. */
function broadChain(): DelegationToken[] {
  const root = createRootDelegation(ROOT, {
    rootPrincipal: "user:alice",
    subject: "planner-agent",
    subjectPublicKeyPem: PLANNER.publicKeyPem,
    scope: { servers: ["github", "vault"], tools: ["*"] },
    maxDepth: 2,
    ttlSeconds: 3600,
    now: at(0),
  });
  const child = delegateToken(root, PLANNER, { subject: "coder-agent", subjectPublicKeyPem: CODER.publicKeyPem, scope: root.scope, now: at(60) });
  return [root, child];
}

describe("gateway + delegation", () => {
  it("valid 3-hop chain: allowed, rootPrincipal becomes userId, full chainPath audited on every entry", async () => {
    const gw = await setup();
    const result = await gw.call("get_repo", { owner: "my-org" }, threeHopChain());
    expect(text(result)).toBe("get_repo done");
    expect(gw.downstreamCalls).toEqual(["get_repo"]);
    const entries = await gw.entries();
    expect(entries.map((e) => e.eventType)).toEqual(["decision", "execution_result"]);
    for (const entry of entries) {
      expect(entry.delegation).toEqual({ rootPrincipal: "user:alice", depth: 1, chainPath: PATH });
      expect(entry.userId).toBe("user:alice");
      expect(entry.agentId).toBe("coder-agent-client");
    }
    expect(await verifyAuditLog(gw.auditPath)).toMatchObject({ valid: true });
  });

  it("POLICY PRECEDENCE: a valid delegation granting delete_repository is still denied by deny-destructive", async () => {
    const gw = await setup();
    const result = await gw.call("delete_repository", { owner: "my-org" }, broadChain());
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/rule: deny-destructive/);
    expect(gw.downstreamCalls).toEqual([]);
    const [decision] = await gw.entries();
    expect(decision).toMatchObject({ effect: "deny", matchedRuleId: "deny-destructive", delegation: { chainPath: PATH } });
  });

  it("POLICY PRECEDENCE: a valid delegation cannot bypass require_approval", async () => {
    const gw = await setup();
    const pending = gw.call("create_issue", { title: "x" }, broadChain());
    await vi.waitFor(() => expect(gw.approvals.listPending()).toHaveLength(1));
    const view = gw.approvals.listPending()[0];
    expect(view?.userId).toBe("user:alice");
    expect(gw.downstreamCalls).toEqual([]);
    gw.approvals.decide(view?.approvalId ?? "", { decision: "approve", approverId: "bob" });
    expect(text(await pending)).toBe("create_issue done");
    expect((await gw.entries()).map((e) => e.eventType)).toEqual(["decision", "approval_requested", "approval_granted", "execution_result"]);
  });

  it("a chain that expires while the human decides is re-checked: approved but still denied", async () => {
    let now = at(120);
    const gw = await setup({ clock: () => now });
    const pending = gw.call("create_issue", { title: "x" }, threeHopChain().slice(0, 1)); // root grant: create_issue, expires at +3600
    await vi.waitFor(() => expect(gw.approvals.listPending()).toHaveLength(1));
    now = at(3600);
    gw.approvals.decide(gw.approvals.listPending()[0]?.approvalId ?? "", { decision: "approve", approverId: "bob" });
    const result = await pending;
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/EXPIRED/);
    expect(gw.downstreamCalls).toEqual([]);
    expect((await gw.entries()).at(-1)).toMatchObject({ eventType: "approval_expired" });
  });

  it("require_delegation: true -> a call without a chain is denied fail-closed (and audited)", async () => {
    const gw = await setup({ serverId: "vault" });
    const result = await gw.call("read_secret", { name: "db" });
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/Delegation required/);
    expect(gw.downstreamCalls).toEqual([]);
    expect(await gw.entries()).toEqual([expect.objectContaining({ eventType: "decision", effect: "deny", matchedRuleId: null, reason: expect.stringMatching(/Delegation required/) })]);
  });

  it("require_delegation: true -> a valid chain whose scope covers the call is allowed", async () => {
    const gw = await setup({ serverId: "vault" });
    expect(text(await gw.call("read_secret", { name: "db" }, broadChain()))).toBe("read_secret done");
  });

  it("require_delegation: true -> a valid chain scoped to another server is denied (SCOPE_DENIED)", async () => {
    const gw = await setup({ serverId: "vault" });
    const result = await gw.call("read_secret", { name: "db" }, threeHopChain());
    expect(text(result)).toMatch(/SCOPE_DENIED/);
    expect(gw.downstreamCalls).toEqual([]);
  });

  it("an escalated chain is denied even on a server that does not require delegation", async () => {
    const gw = await setup();
    const root = rootGrant();
    const forged = forgeChild(root, PLANNER, { scope: { servers: ["github"], tools: ["*"] } });
    const result = await gw.call("get_repo", {}, [root, forged]);
    expect(text(result)).toMatch(/Delegation rejected \(PRIVILEGE_ESCALATION at token 1\)/);
    expect(gw.downstreamCalls).toEqual([]);
    const [entry] = await gw.entries();
    expect(entry).toMatchObject({ effect: "deny", reason: expect.stringMatching(/PRIVILEGE_ESCALATION/) });
    expect(entry?.delegation).toBeUndefined(); // unverified claims are never recorded as identity
  });

  it("a chain from an untrusted root is denied", async () => {
    const gw = await setup();
    const fake = createRootDelegation(newKey(), {
      rootPrincipal: "user:alice",
      subject: "coder-agent",
      subjectPublicKeyPem: CODER.publicKeyPem,
      scope: { servers: ["*"], tools: ["*"] },
      maxDepth: 0,
      ttlSeconds: 3600,
      now: at(0),
    });
    expect(text(await gw.call("get_repo", {}, [fake]))).toMatch(/UNTRUSTED_ROOT/);
  });

  it("a chain is present but no trusted root keys are configured -> denied fail-closed", async () => {
    const gw = await setup({ trusted: false });
    expect(text(await gw.call("get_repo", {}, threeHopChain()))).toMatch(/no trusted delegation root keys/);
    expect(gw.downstreamCalls).toEqual([]);
  });

  it.each<[string, unknown]>([
    ["a string", "not-a-chain"],
    ["null", null],
    ["an empty array", []],
  ])("garbage under _meta.gatezero.delegation (%s) is denied, not ignored", async (_l, garbage) => {
    const gw = await setup();
    expect((await gw.call("get_repo", {}, garbage)).isError).toBe(true);
    expect(gw.downstreamCalls).toEqual([]);
  });

  it("without a chain on a normal server, behaviour is unchanged (no delegation field)", async () => {
    const gw = await setup();
    expect(text(await gw.call("get_repo", {}))).toBe("get_repo done");
    for (const entry of await gw.entries()) expect(entry.delegation).toBeUndefined();
  });
});

describe("delegationFromMeta", () => {
  it.each<[unknown, boolean]>([
    [undefined, false],
    [{}, false],
    [{ progressToken: 1 }, false],
    [{ gatezero: {} }, false],
    [{ gatezero: { delegation: [] } }, true],
    [{ gatezero: "x" }, true],
    [{ gatezero: null }, true],
  ])("%j -> present: %s", (meta, present) => {
    expect(delegationFromMeta(meta).present).toBe(present);
  });
});
