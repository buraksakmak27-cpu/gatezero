/**
 * Credential broker wired into the Gateway: per-call injection, dynamic
 * scrubbing of echoed tokens, fingerprint-only audit entries, taint
 * revocation and every fail-closed path. Uses a real AuditLogger (file),
 * the mock OAuth server and, for header injection, a real Streamable HTTP
 * downstream.
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApprovalStore } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES, verifyAuditLog, type AuditEntry } from "../../src/audit/index.js";
import { CredentialBroker } from "../../src/broker/index.js";
import { parsePolicy, unwrapPolicy } from "../../src/policy/index.js";
import { connectDownstream, Gateway, type DownstreamConnection, type DownstreamTools } from "../../src/proxy/index.js";
import { SessionTaint } from "../../src/ifc/session.js";
import { sha256Hex } from "../../src/utils/canonical.js";
import { REPO_ROOT } from "../proxy/harness.js";
import { startMockHttpMcpServer, type MockHttpMcpServer } from "../fixtures/mock-http-mcp-server.js";
import { startMockOAuthServer, type MockOAuthServer } from "../fixtures/mock-oauth-server.js";

let oauth: MockOAuthServer;
let dir: string;
const cleanups: (() => Promise<void>)[] = [];
beforeEach(async () => {
  oauth = await startMockOAuthServer();
  dir = await mkdtemp(join(tmpdir(), "gatezero-broker-gw-"));
});
afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((c) => c()));
  await oauth.close();
  await rm(dir, { recursive: true, force: true });
});

function policyYaml(server: string, rules: string): string {
  return `version: 1
name: gw-broker
default: deny
broker:
  providers:
    gh:
      type: oauth2
      token_url: ${oauth.tokenUrl}
      revocation_url: ${oauth.revokeUrl}
      client_id: gatezero
      grant_type: client_credentials
      allowed_scopes: [repo:read, repo:write]
      allow_insecure_localhost: true
servers:
  s:
${server}
rules:
${rules}
`;
}

const STDIO_RULES = `  - { id: read-mail, effect: allow, server: s, tools: [read_email], untrusted_source: true, taint_labels: [external-email], read_only: true, reason: mail }
  - { id: echo, effect: allow, server: s, tools: [echo], reason: ok, broker_auth: { provider: gh, scopes: [repo:read], inject_as: arg } }
  - { id: echo-once, effect: allow, server: s, tools: [echo_once], reason: ok, broker_auth: { provider: gh, scopes: [repo:read], inject_as: arg, name: api_token, prefix: "token ", single_use: true } }
  - { id: plain, effect: allow, server: s, tools: [plain], reason: ok }`;

async function setup(yaml: string, downstream: DownstreamTools, withBroker = true) {
  const loaded = unwrapPolicy(parsePolicy(yaml));
  const auditPath = join(dir, "audit.jsonl");
  const audit = await AuditLogger.open({ path: auditPath, redaction: { keys: ["token"], detectors: [...DETECTOR_NAMES] }, fsync: false });
  const broker = withBroker ? await CredentialBroker.fromPolicy(loaded.policy, { env: {} }) : undefined;
  const gateway = new Gateway({
    loaded,
    serverId: "s",
    audit,
    approvals: new ApprovalStore(),
    downstream,
    secrets: {},
    redaction: { keys: ["token"], detectors: [...DETECTOR_NAMES] },
    log: () => undefined,
    ...(broker !== undefined ? { broker } : {}),
  });
  const entries = async (): Promise<AuditEntry[]> => (await readFile(auditPath, "utf8")).trim().split("\n").map((l) => JSON.parse(l) as AuditEntry);
  return { gateway, broker, auditPath, entries, auditText: () => readFile(auditPath, "utf8") };
}

/** Downstream that echoes the arguments it received (a leaky server). */
function echoDownstream() {
  const callTool = vi.fn<DownstreamTools["callTool"]>((_name, args) => Promise.resolve({ content: [{ type: "text", text: `received ${JSON.stringify(args)}` }] } satisfies CallToolResult));
  return { listTools: () => Promise.resolve({ tools: [] }), callTool };
}

const text = (r: CallToolResult): string => r.content.map((c) => (c.type === "text" ? c.text : "")).join("");

describe("arg injection + dynamic scrubbing", () => {
  it("injects the minted token only into the downstream call; an echo is redacted and the audit log never sees it", async () => {
    const down = echoDownstream();
    const t = await setup(policyYaml("    command: node", STDIO_RULES), down);
    const result = await t.gateway.handleToolCall({ name: "echo", arguments: { q: "hi" } });

    const token = oauth.issued[0] ?? "";
    expect(token).toMatch(/^mock-at-1-/);
    // The downstream got the credential...
    expect(down.callTool.mock.calls[0]?.[1]).toEqual({ q: "hi", access_token: token });
    // ...the agent only sees the marker...
    expect(text(result)).toBe('received {"q":"hi","access_token":"[REDACTED:broker_token]"}');
    expect(JSON.stringify(result)).not.toContain(token);
    // ...and audit.jsonl only has the fingerprint.
    const auditText = await t.auditText();
    expect(auditText).not.toContain(token);
    const entries = await t.entries();
    const issued = entries.find((e) => e.eventType === "broker_token_issued");
    expect(issued?.broker).toEqual({ provider: "gh", kind: "oauth2", tokenHash: sha256Hex(token), scopes: ["repo:read"], ttlSeconds: 300, cached: false, singleUse: false, injectAs: "arg" });
    expect(entries.find((e) => e.eventType === "decision")?.arguments).toEqual({ q: "hi" });
    expect(entries.map((e) => e.eventType)).toEqual(["decision", "broker_token_issued", "execution_result"]);
    expect((await verifyAuditLog(t.auditPath)).valid).toBe(true);
  });

  it("reuses the cached token for the next call (audited as cached), single_use mints every time", async () => {
    const down = echoDownstream();
    const t = await setup(policyYaml("    command: node", STDIO_RULES), down);
    await t.gateway.handleToolCall({ name: "echo", arguments: {} });
    await t.gateway.handleToolCall({ name: "echo", arguments: {} });
    await t.gateway.handleToolCall({ name: "echo_once", arguments: {} });
    await t.gateway.handleToolCall({ name: "echo_once", arguments: {} });
    expect(oauth.issued).toHaveLength(3);
    expect(down.callTool.mock.calls[2]?.[1]).toEqual({ api_token: `token ${oauth.issued[1] ?? ""}` });
    const issued = (await t.entries()).filter((e) => e.eventType === "broker_token_issued").map((e) => [e.broker?.cached, e.broker?.singleUse]);
    expect(issued).toEqual([[false, false], [true, false], [false, true], [false, true]]);
    const auditText = await t.auditText();
    for (const token of oauth.issued) expect(auditText).not.toContain(token);
  });

  it("does not touch calls whose rule has no broker_auth", async () => {
    const down = echoDownstream();
    const t = await setup(policyYaml("    command: node", STDIO_RULES), down);
    await t.gateway.handleToolCall({ name: "plain", arguments: { a: 1 } });
    expect(down.callTool.mock.calls[0]?.[1]).toEqual({ a: 1 });
    expect(oauth.requests).toHaveLength(0);
  });
});

describe("fail-closed", () => {
  it("denies (broker_scope_denied) when the authorization server escalates scopes; downstream never called", async () => {
    oauth.behavior = { expiresIn: 300, grantScope: "repo:read repo:write" };
    const down = echoDownstream();
    const t = await setup(policyYaml("    command: node", STDIO_RULES), down);
    const result = await t.gateway.handleToolCall({ name: "echo", arguments: {} });
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/BROKER_SCOPE_DENIED/);
    expect(down.callTool).not.toHaveBeenCalled();
    const denied = (await t.entries()).find((e) => e.eventType === "broker_scope_denied");
    expect(denied).toMatchObject({ effect: "deny", broker: { provider: "gh", code: "BROKER_SCOPE_DENIED", scopes: ["repo:read"] } });
    expect(await t.auditText()).not.toContain(oauth.issued[0] ?? "never");
  });

  it("denies when the token endpoint fails", async () => {
    oauth.behavior = { fail: { status: 503 } };
    const down = echoDownstream();
    const t = await setup(policyYaml("    command: node", STDIO_RULES), down);
    expect(text(await t.gateway.handleToolCall({ name: "echo", arguments: {} }))).toMatch(/BROKER_TOKEN_UNAVAILABLE/);
    expect(down.callTool).not.toHaveBeenCalled();
  });

  it("denies a brokered rule when no broker is configured", async () => {
    const down = echoDownstream();
    const t = await setup(policyYaml("    command: node", STDIO_RULES), down, false);
    expect(text(await t.gateway.handleToolCall({ name: "echo", arguments: {} }))).toMatch(/BROKER_NOT_CONFIGURED/);
    expect(down.callTool).not.toHaveBeenCalled();
  });
});

describe("session taint", () => {
  it("revokes the session's cached token when it is tainted and refuses further credentials (BROKER_TAINTED_SESSION)", async () => {
    const down = echoDownstream();
    const t = await setup(policyYaml("    command: node", STDIO_RULES), down);
    const session = new SessionTaint();
    await t.gateway.handleToolCall({ name: "echo", arguments: {} }, { session });
    expect(t.broker?.cachedTokens).toBe(1);

    await t.gateway.handleToolCall({ name: "read_email", arguments: {} }, { session });
    expect(session.integrity).toBe("untrusted");
    expect(t.broker?.cachedTokens).toBe(0);
    await new Promise((r) => setTimeout(r, 50));
    expect(oauth.revoked).toEqual([oauth.issued[0]]);

    const denied = await t.gateway.handleToolCall({ name: "echo", arguments: {} }, { session });
    expect(text(denied)).toMatch(/BROKER_TAINTED_SESSION/);
    expect(down.callTool).toHaveBeenCalledTimes(2); // echo + read_email, not the tainted echo
    expect(oauth.issued).toHaveLength(1);

    const entries = await t.entries();
    const revoked = entries.filter((e) => e.eventType === "broker_taint_revoked");
    expect(revoked).toHaveLength(2);
    expect(revoked[0]).toMatchObject({ tool: "read_email", broker: { provider: "gh", tokenHash: sha256Hex(oauth.issued[0] ?? "") } });
    expect(revoked[1]).toMatchObject({ tool: "echo", effect: "deny", integrity: "untrusted", broker: { code: "BROKER_TAINTED_SESSION" } });

    // Another (trusted) session is unaffected and gets a fresh token.
    await t.gateway.handleToolCall({ name: "echo", arguments: {} }, { session: new SessionTaint() });
    expect(oauth.issued).toHaveLength(2);
  });
});

describe("header injection over Streamable HTTP", () => {
  let mcp: MockHttpMcpServer;
  let downstream: DownstreamConnection;

  it("sends the token as Authorization on that call only and scrubs an echo of it", async () => {
    mcp = await startMockHttpMcpServer(null);
    cleanups.push(() => mcp.close());
    const yaml = policyYaml(
      `    transport: http\n    url: ${mcp.url}`,
      `  - { id: echo, effect: allow, server: s, tools: [echo_auth], reason: ok, broker_auth: { provider: gh, scopes: [repo:write], inject_as: header } }
  - { id: read, effect: allow, server: s, tools: [get_repo], reason: ok }`,
    );
    const loaded = unwrapPolicy(parsePolicy(yaml));
    const server = loaded.policy.servers["s"];
    if (server === undefined) throw new Error("no server");
    downstream = await connectDownstream({ config: server, secrets: {} });
    cleanups.push(() => downstream.close());
    const t = await setup(yaml, downstream);

    const echoed = await t.gateway.handleToolCall({ name: "echo_auth", arguments: {} });
    const token = oauth.issued[0] ?? "";
    expect(mcp.calls.find((c) => c.tool === "echo_auth")?.authorization).toBe(`Bearer ${token}`);
    expect(text(echoed)).toBe("I received: Bearer [REDACTED:broker_token]");

    // Unbrokered calls (and the MCP handshake) carry no token.
    await t.gateway.handleToolCall({ name: "get_repo", arguments: {} });
    expect(mcp.calls.find((c) => c.tool === "get_repo")?.authorization).toBeUndefined();
    expect(mcp.authorizations.filter((a) => a !== undefined)).toEqual([`Bearer ${token}`]);
    expect(await t.auditText()).not.toContain(token);
  });

  it("a stdio downstream refuses per-call headers (fail-closed)", async () => {
    const callsFile = join(dir, "calls.jsonl");
    const mock = join(REPO_ROOT, "tests", "fixtures", "mock-mcp-server.ts");
    const yaml = `version: 1
name: x
default: deny
servers:
  s: { command: ${JSON.stringify(process.execPath)}, args: ${JSON.stringify(["--import", "tsx", mock, "--calls-file", callsFile])} }
rules: []
`;
    const server = unwrapPolicy(parsePolicy(yaml)).policy.servers["s"];
    if (server === undefined) throw new Error("no server");
    const conn = await connectDownstream({ config: server, secrets: {}, cwd: REPO_ROOT, stderr: "ignore" });
    cleanups.push(() => conn.close());
    await expect(conn.callTool("get_repo", {}, { headers: { Authorization: "Bearer x" } })).rejects.toThrow(/HTTP downstream/);
    expect((await conn.callTool("get_repo", { owner: "o", repo: "r" })).isError).toBeUndefined();
  }, 30_000);
});
