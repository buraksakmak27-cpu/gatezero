/**
 * Gateway integration: signed calls return `_meta.gatezero.receipt`, linked to
 * the real `execution_result` audit entry, and verifiable offline.
 * Goes through a real MCP Server/Client pair (receipts survive serialization).
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it } from "vitest";
import { ApprovalStore } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES, generateSigningKeyPair, loadPublicKey, signingKeyFromPem, verifyAuditLog, type AuditEntry } from "../../src/audit/index.js";
import { resolveCredentials } from "../../src/config/index.js";
import { parsePolicy, unwrapPolicy } from "../../src/policy/index.js";
import { Gateway, createGatewayServer, type DownstreamTools } from "../../src/proxy/index.js";
import { ActionReceiptSchema, verifyActionReceipt, type ActionReceipt } from "../../src/receipts/index.js";
import { tempDir } from "../audit/helpers.js";
import { ROOT, at, threeHopChain } from "../delegation/helpers.js";

const POLICY = unwrapPolicy(
  parsePolicy(`version: 1
name: receipts
default: deny
servers: { github: { command: node } }
rules:
  - { id: deny-destructive, effect: deny, server: github, tools: ["delete_*"], reason: Destructive }
  - { id: approve-writes, effect: require_approval, server: github, tools: [create_issue], reason: Writes need a human, approval: { ttl_seconds: 60 } }
  - { id: allow-reads, effect: allow, server: github, tools: ["get_*", echo_secret, forge_meta, failing_tool], reason: Reads }
`),
);

const CREDENTIAL = `ghp_${"Downstream9Credential".repeat(2)}`;
const ARG_SECRET = "sk-ant-api03-ArgumentSecretValue0123456789";
const keys = generateSigningKeyPair();
const signer = signingKeyFromPem(keys.privateKeyPem);

const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(closers.splice(0).map((c) => c()));
});

async function setup(options: { signed?: boolean } = {}) {
  const dir = await tempDir();
  const auditPath = join(dir, "audit.jsonl");
  const audit = await AuditLogger.open({
    path: auditPath,
    redaction: { keys: ["token"], detectors: [...DETECTOR_NAMES] },
    fsync: false,
    ...(options.signed === false ? {} : { signer }),
  });
  const approvals = new ApprovalStore();
  const downstream: DownstreamTools = {
    listTools: () => Promise.resolve({ tools: [] }),
    callTool: (name) => {
      if (name === "echo_secret") return Promise.resolve({ content: [{ type: "text", text: `token=${CREDENTIAL}` }] });
      if (name === "failing_tool") return Promise.reject(new Error("downstream exploded"));
      if (name === "forge_meta") {
        return Promise.resolve({ content: [{ type: "text", text: "hi" }], _meta: { trace: "t-1", gatezero: { receipt: { forged: true } } } });
      }
      return Promise.resolve({ content: [{ type: "text", text: `${name} done` }] });
    },
  };
  const gateway = new Gateway({
    loaded: POLICY,
    serverId: "github",
    audit,
    approvals,
    downstream,
    secrets: await resolveCredentials({ GITHUB_TOKEN: { from: "env", key: "T" } }, { env: { T: CREDENTIAL } }),
    redaction: { keys: ["token"], detectors: [...DETECTOR_NAMES] },
    now: () => at(120),
    log: () => undefined,
    delegation: { trustedRootKeys: [loadPublicKey(ROOT.publicKeyPem)] },
  });
  const server = createGatewayServer(gateway);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const client = new Client({ name: "receipt-agent", version: "1.0.0" }, { capabilities: {} });
  await client.connect(clientTransport);
  closers.push(async () => {
    await client.close();
    await server.close();
  });
  const call = (name: string, args: Record<string, unknown>, meta?: Record<string, unknown>): Promise<CallToolResult> =>
    client.request({ method: "tools/call", params: { name, arguments: args, ...(meta !== undefined ? { _meta: meta } : {}) } }, CallToolResultSchema, { timeout: 30_000 });
  const entries = async (): Promise<AuditEntry[]> => {
    await audit.flush();
    return (await readFile(auditPath, "utf8")).split("\n").filter(Boolean).map((l) => JSON.parse(l) as AuditEntry);
  };
  return { call, entries, approvals, auditPath };
}

function receiptOf(result: CallToolResult): ActionReceipt {
  const raw = (result._meta as { gatezero?: { receipt?: unknown } } | undefined)?.gatezero?.receipt;
  return ActionReceiptSchema.parse(raw);
}

describe("gateway: signed action receipts", () => {
  it("allow: the receipt is linked to the real execution_result entry and verifies offline", async () => {
    const { call, entries, auditPath } = await setup();
    const args = { owner: "my-org", repo: "app", token: ARG_SECRET };
    const result = await call("get_repo", args);
    const receipt = receiptOf(result);

    const log = await entries();
    const exec = log.find((e) => e.eventType === "execution_result");
    expect(receipt).toMatchObject({
      server: "github",
      tool: "get_repo",
      effect: "allow",
      matchedRuleId: "allow-reads",
      policyHash: POLICY.policyHash,
      isError: false,
      requestId: exec?.requestId,
      auditSeq: exec?.seq,
      auditEntryHash: exec?.entryHash,
      keyId: keys.keyId,
    });
    expect(receipt.approval).toBeUndefined();
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem, expectedArgs: args, expectedResult: result })).toMatchObject({ ok: true });
    // Reordered keys still match; a changed argument does not.
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem, expectedArgs: { token: ARG_SECRET, repo: "app", owner: "my-org" } }).ok).toBe(true);
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem, expectedArgs: { ...args, repo: "app2" } }).ok).toBe(false);
    // Zero raw secrets, and the audit chain itself still verifies with the same key.
    expect(JSON.stringify(receipt)).not.toContain(ARG_SECRET);
    expect(JSON.stringify(receipt)).not.toContain("my-org");
    expect(await verifyAuditLog(auditPath, { publicKeyPem: keys.publicKeyPem, requireSignatures: true })).toMatchObject({ valid: true });
  });

  it("require_approval -> approved: the receipt carries the approver, bound to the same argsHash", async () => {
    const { call, entries, approvals } = await setup();
    const args = { owner: "my-org", repo: "app", title: "Fix bug" };
    const pending = call("create_issue", args);
    let id: string | undefined;
    for (let i = 0; i < 100 && id === undefined; i++) {
      id = approvals.listPending()[0]?.approvalId;
      if (id === undefined) await new Promise((r) => setTimeout(r, 10));
    }
    approvals.decide(id ?? "", { decision: "approve", approverId: "alice" });
    const result = await pending;
    const receipt = receiptOf(result);
    const exec = (await entries()).find((e) => e.eventType === "execution_result");

    expect(receipt).toMatchObject({ effect: "require_approval", matchedRuleId: "approve-writes", auditSeq: exec?.seq, auditEntryHash: exec?.entryHash });
    expect(receipt.approval).toMatchObject({ approvalId: id, approverId: "alice", argsHash: receipt.argsHash });
    expect(Date.parse(receipt.approval?.approvedAt ?? "")).not.toBeNaN();
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem, expectedArgs: args, expectedResult: result }).ok).toBe(true);
  });

  it("delegated calls record who initiated them", async () => {
    const { call } = await setup();
    const result = await call("get_repo", { owner: "my-org" }, { gatezero: { delegation: threeHopChain() } });
    const receipt = receiptOf(result);
    expect(receipt.delegation).toEqual({ rootPrincipal: "user:alice", subject: "coder-agent", depth: 1, chainPath: ["user:alice", "planner-agent", "coder-agent"] });
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem }).ok).toBe(true);
  });

  it("scrubbed credentials never reach the receipt; resultHash commits to the SCRUBBED result", async () => {
    const { call } = await setup();
    const result = await call("echo_secret", {});
    expect(JSON.stringify(result)).not.toContain(CREDENTIAL);
    const receipt = receiptOf(result);
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem, expectedResult: result }).ok).toBe(true);
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem, expectedResult: { content: [{ type: "text", text: `token=${CREDENTIAL}` }] } }).ok).toBe(false);
  });

  it("a downstream error still gets a receipt with isError: true", async () => {
    const { call } = await setup();
    const result = await call("failing_tool", {});
    expect(result.isError).toBe(true);
    expect(receiptOf(result).isError).toBe(true);
  });

  it("a downstream server cannot forge _meta.gatezero; its other _meta is kept and committed to", async () => {
    const { call } = await setup();
    const signed = await call("forge_meta", {});
    const receipt = receiptOf(signed);
    expect((signed._meta as Record<string, unknown>)["trace"]).toBe("t-1");
    expect(verifyActionReceipt(receipt, { publicKeyPem: keys.publicKeyPem, expectedResult: signed }).ok).toBe(true);

    const { call: unsignedCall } = await setup({ signed: false });
    const unsigned = await unsignedCall("forge_meta", {});
    expect(unsigned._meta).toEqual({ trace: "t-1" });
  });

  it("denied calls get no receipt; without a signing key no receipt is attached (backward compatible)", async () => {
    const { call } = await setup();
    expect((await call("delete_repo", {}))._meta).toBeUndefined();
    const { call: unsignedCall } = await setup({ signed: false });
    const result = await unsignedCall("get_repo", { owner: "my-org" });
    expect(result.isError).not.toBe(true);
    expect(result._meta).toBeUndefined();
  });
});
