/**
 * End-to-end over Streamable HTTP on BOTH sides:
 *
 *   MCP Client --(Streamable HTTP + Bearer)--> `gatezero serve` (real CLI process)
 *              --(Streamable HTTP + injected secret header)--> remote mock MCP server
 *
 * Audit entries are Ed25519-signed and verified at the end.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateSigningKeyPair, verifyAuditLog } from "../../src/audit/index.js";
import { ActionReceiptSchema, verifyActionReceipt } from "../../src/receipts/index.js";
import { parsePolicy } from "../../src/policy/index.js";
import { startMockHttpMcpServer, type MockHttpMcpServer } from "../fixtures/mock-http-mcp-server.js";
import { APPROVAL_TOKEN, CLI_PATH, REPO_ROOT } from "./harness.js";

const DOWNSTREAM_SECRET = `remote-api-key-${"Hj4Kl5Mn6P".repeat(3)}`;
const CLIENT_TOKEN = `mcp-client-token-${"Zx1Cv2Bn3M".repeat(4)}`;

interface Running {
  readonly child: ChildProcess;
  readonly mcpUrl: string;
  readonly approvalUrl: string;
  readonly auditPath: string;
  readonly publicKeyPem: string;
  readonly stderr: () => string;
}

let mock: MockHttpMcpServer;
let gz: Running;
let dir: string;

const q = (value: string): string => JSON.stringify(value);

function policyYaml(downstreamUrl: string, auditPath: string): string {
  return `version: 1
name: http-e2e
default: deny
servers:
  remote:
    transport: http
    url: ${q(downstreamUrl)}
    headers:
      Authorization: { from: env, key: GZ_REMOTE_KEY, prefix: "Bearer " }
      X-Gatezero-Test: static-value
rules:
  - { id: deny-destructive, effect: deny, server: remote, tools: ["delete_*"], reason: Destructive operations are prohibited }
  - { id: approve-writes, effect: require_approval, server: remote, tools: [create_issue], approval: { ttl_seconds: 60 }, reason: Writes need approval }
  - { id: allow-reads, effect: allow, server: remote, tools: [get_repo, echo_auth], reason: Reads }
audit:
  sink: file
  path: ${q(auditPath)}
  hash_chain: true
`;
}

async function waitFor<T>(probe: () => T | undefined, what: string, timeoutMs = 30_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = probe();
    if (value !== undefined) return value;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

async function startServe(policyPath: string, auditPath: string, publicKeyPem: string, keyPath: string): Promise<Running> {
  let stderr = "";
  const child = spawn(
    process.execPath,
    ["--import", "tsx", CLI_PATH, "serve", "--policy", policyPath, "--server", "remote", "--port", "0",
      "--auth-token-env", "GZ_CLIENT_TOKEN", "--approval-token-env", "GZ_APPROVAL_TOKEN", "--signing-key-file", keyPath],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, GZ_REMOTE_KEY: DOWNSTREAM_SECRET, GZ_CLIENT_TOKEN: CLIENT_TOKEN, GZ_APPROVAL_TOKEN: APPROVAL_TOKEN },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  child.stderr?.on("data", (c: Buffer) => (stderr += c.toString("utf8")));
  child.stdout?.on("data", (c: Buffer) => (stderr += `[stdout] ${c.toString("utf8")}`));
  const mcpUrl = await waitFor(() => /MCP Streamable HTTP endpoint: (\S+)/.exec(stderr)?.[1] ?? (child.exitCode !== null ? "EXITED" : undefined), "gatezero serve");
  if (mcpUrl === "EXITED") throw new Error(`gatezero serve exited:\n${stderr}`);
  const approvalUrl = /approval server: (\S+)/.exec(stderr)?.[1] ?? "";
  return { child, mcpUrl, approvalUrl, auditPath, publicKeyPem, stderr: () => stderr };
}

async function connect(token = CLIENT_TOKEN): Promise<Client> {
  const client = new Client({ name: "http-e2e-agent", version: "1.0.0" }, { capabilities: {} });
  await client.connect(new StreamableHTTPClientTransport(new URL(gz.mcpUrl), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  return client;
}

const text = (result: unknown): string => JSON.stringify((result as { content?: unknown }).content ?? null);

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "gatezero-http-e2e-"));
  mock = await startMockHttpMcpServer(DOWNSTREAM_SECRET);
  const keys = generateSigningKeyPair();
  const keyPath = join(dir, "audit.key");
  await writeFile(keyPath, keys.privateKeyPem, { mode: 0o600 });
  const auditPath = join(dir, "audit.jsonl");
  const policyPath = join(dir, "policy.yaml");
  await writeFile(policyPath, policyYaml(mock.url, auditPath));
  gz = await startServe(policyPath, auditPath, keys.publicKeyPem, keyPath);
}, 60_000);

afterAll(async () => {
  if (gz !== undefined && gz.child.exitCode === null) {
    const exited = new Promise((r) => gz.child.once("exit", r));
    gz.child.kill();
    await exited;
  }
  await mock?.close();
  await rm(dir, { recursive: true, force: true });
});

describe("e2e: gatezero serve (Streamable HTTP) -> remote Streamable HTTP server", () => {
  it("1. missing or wrong Bearer token -> 401, and nothing reaches the downstream server", async () => {
    const before = mock.authorizations.length;
    const init = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "x", version: "1" } } });
    const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
    const none = await fetch(gz.mcpUrl, { method: "POST", headers, body: init });
    expect(none.status).toBe(401);
    expect(none.headers.get("www-authenticate")).toMatch(/^Bearer/);
    const wrong = await fetch(gz.mcpUrl, { method: "POST", headers: { ...headers, Authorization: `Bearer ${"w".repeat(48)}` }, body: init });
    expect(wrong.status).toBe(401);
    // The approval token is NOT a client token.
    const approvalToken = await fetch(gz.mcpUrl, { method: "POST", headers: { ...headers, Authorization: `Bearer ${APPROVAL_TOKEN}` }, body: init });
    expect(approvalToken.status).toBe(401);
    await expect(connect("x".repeat(40))).rejects.toThrow();
    expect(mock.authorizations.length).toBe(before);
    expect(mock.calls).toEqual([]);
  });

  it("2. allow: call succeeds with the injected secret header; an echoed secret is scrubbed", async () => {
    const client = await connect();
    try {
      const tools = await client.listTools();
      expect(tools.tools.map((t) => t.name)).toEqual(expect.arrayContaining(["get_repo", "create_issue"]));

      const repo = await client.callTool({ name: "get_repo", arguments: { owner: "my-org", repo: "app" } });
      expect(repo.isError).not.toBe(true);
      expect(text(repo)).toContain("my-org/app");
      const call = mock.calls.find((c) => c.tool === "get_repo");
      expect(call?.authorization).toBe(`Bearer ${DOWNSTREAM_SECRET}`);
      expect(call?.clientHeader).toBe("static-value");
      // The agent's own token is never forwarded downstream.
      expect(mock.authorizations).not.toContain(`Bearer ${CLIENT_TOKEN}`);

      const echoed = await client.callTool({ name: "echo_auth", arguments: {} });
      expect(mock.calls.find((c) => c.tool === "echo_auth")).toBeDefined();
      expect(text(echoed)).not.toContain(DOWNSTREAM_SECRET);
      expect(text(echoed)).toContain("[REDACTED:credential]");
    } finally {
      await client.close();
    }
  });

  it("3. deny: blocked before reaching the downstream server", async () => {
    const client = await connect();
    try {
      const result = await client.callTool({ name: "delete_repository", arguments: { repo: "app" } });
      expect(result.isError).toBe(true);
      expect(text(result)).toMatch(/denied/i);
      expect(mock.calls.some((c) => c.tool === "delete_repository")).toBe(false);
    } finally {
      await client.close();
    }
  });

  it("4. require_approval -> approved via the approval API -> executes exactly once; signed audit log verifies", async () => {
    let receiptLink: { seq: number; entryHash: string } | undefined;
    const client = await connect();
    try {
      const pending = client.callTool({ name: "create_issue", arguments: { title: "Fix login bug" } }, undefined, { timeout: 60_000 });
      const auth = { Authorization: `Bearer ${APPROVAL_TOKEN}` };
      let approvalId: string | undefined;
      const deadline = Date.now() + 20_000;
      while (approvalId === undefined && Date.now() < deadline) {
        const res = await fetch(`${gz.approvalUrl}/approvals/pending`, { headers: auth });
        const body = (await res.json()) as { approvals: { approvalId: string; tool: string }[] };
        approvalId = body.approvals.find((a) => a.tool === "create_issue")?.approvalId;
        if (approvalId === undefined) await new Promise((r) => setTimeout(r, 100));
      }
      expect(approvalId).toBeDefined();
      expect(mock.calls.some((c) => c.tool === "create_issue")).toBe(false); // nothing forwarded while pending

      const decided = await fetch(`${gz.approvalUrl}/approvals/${approvalId ?? ""}/decide`, {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: JSON.stringify({ decision: "approve", approverId: "alice" }),
      });
      expect(decided.status).toBe(200);

      const result = await pending;
      expect(result.isError).not.toBe(true);
      expect(text(result)).toContain("created issue: Fix login bug");
      expect(mock.calls.filter((c) => c.tool === "create_issue")).toHaveLength(1);

      // A signed action receipt travels with the result over Streamable HTTP and verifies offline.
      const receipt = ActionReceiptSchema.parse((result._meta as { gatezero?: { receipt?: unknown } }).gatezero?.receipt);
      expect(receipt).toMatchObject({ server: "remote", tool: "create_issue", effect: "require_approval", approval: { approvalId, approverId: "alice" } });
      expect(verifyActionReceipt(receipt, { publicKeyPem: gz.publicKeyPem, expectedArgs: { title: "Fix login bug" }, expectedResult: result }).ok).toBe(true);
      expect(JSON.stringify(receipt)).not.toContain(DOWNSTREAM_SECRET);
      receiptLink = { seq: receipt.auditSeq, entryHash: receipt.auditEntryHash };

      // A second decide on the consumed approval is refused (single use).
      const again = await fetch(`${gz.approvalUrl}/approvals/${approvalId ?? ""}/decide`, {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: JSON.stringify({ decision: "approve", approverId: "alice" }),
      });
      expect(again.status).toBe(409);
      expect(mock.calls.filter((c) => c.tool === "create_issue")).toHaveLength(1);
    } finally {
      await client.close();
    }

    const verified = await verifyAuditLog(gz.auditPath, { publicKeyPem: gz.publicKeyPem, requireSignatures: true });
    expect(verified).toMatchObject({ valid: true, signatureStatus: "verified" });
    const { readFile } = await import("node:fs/promises");
    const log = await readFile(gz.auditPath, "utf8");
    // The receipt points at the real execution_result entry of the signed chain.
    const linked = log.split("\n").filter(Boolean).map((l) => JSON.parse(l) as { seq: number; entryHash: string; eventType: string });
    expect(linked.find((e) => e.seq === receiptLink?.seq)).toMatchObject({ entryHash: receiptLink?.entryHash, eventType: "execution_result" });
    expect(log).not.toContain(DOWNSTREAM_SECRET);
    expect(log).not.toContain(CLIENT_TOKEN);
    expect(log).toMatch(/"eventType":"approval_granted".*Approved by alice/);
    expect(log.match(/"eventType":"execution_result"[^\n]*"tool":"create_issue"/g)).toHaveLength(1);
    expect(gz.stderr()).not.toContain(DOWNSTREAM_SECRET);
    expect(gz.stderr()).not.toContain(CLIENT_TOKEN);
  }, 60_000);

  it("5. a plaintext http:// downstream URL to a non-loopback host is rejected by the policy (fail-closed)", () => {
    const result = parsePolicy(policyYaml("http://example.com/mcp", "./audit.jsonl"));
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.message).toMatch(/loopback/);
  });
});
