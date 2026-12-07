import { createServer } from "node:http";
import { request } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterEach, describe, expect, it } from "vitest";
import { ApprovalStore } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES } from "../../src/audit/index.js";
import { resolveCredentials, resolveServerSecrets } from "../../src/config/index.js";
import { CircuitBreaker } from "../../src/limits/index.js";
import { parsePolicy, unwrapPolicy, type HttpServerConfig } from "../../src/policy/index.js";
import { connectDownstream, Gateway, isLoopbackHost, startHttpGateway, type DownstreamTools, type HttpGateway } from "../../src/proxy/index.js";
import { tempDir } from "../audit/helpers.js";

const TOKEN = `client-token-${"Ab3Cd4Ef5G".repeat(4)}`;
const POLICY = unwrapPolicy(
  parsePolicy(`version: 1
name: http-unit
default: deny
servers: { s: { command: node } }
rules:
  - { id: deny-destructive, effect: deny, server: s, tools: ["delete_*"], reason: Destructive }
  - { id: allow-reads, effect: allow, server: s, tools: ["get_*"], reason: Reads }
limits: { max_consecutive_denies: 2 }
`),
);

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((c) => c()));
});

async function setup(options: { maxSessions?: number; maxBodyBytes?: number } = {}) {
  const dir = await tempDir();
  const audit = await AuditLogger.open({ path: join(dir, "audit.jsonl"), redaction: { keys: [], detectors: [...DETECTOR_NAMES] }, fsync: false });
  const calls: string[] = [];
  const downstream: DownstreamTools = {
    listTools: () => Promise.resolve({ tools: [{ name: "get_repo", inputSchema: { type: "object" } }] }),
    callTool: (name) => (calls.push(name), Promise.resolve({ content: [{ type: "text", text: `${name} ok` }] })),
  };
  const breaker = new CircuitBreaker(POLICY.policy.limits ?? {});
  const gateway = new Gateway({
    loaded: POLICY,
    serverId: "s",
    audit,
    approvals: new ApprovalStore(),
    downstream,
    secrets: await resolveCredentials({}, { env: {} }),
    redaction: { keys: [], detectors: [...DETECTOR_NAMES] },
    log: () => undefined,
    breaker,
  });
  const http = await startHttpGateway({ gateway, authToken: TOKEN, log: () => undefined, ...options });
  cleanups.push(() => http.close());
  return { http, calls, breaker };
}

async function connect(http: HttpGateway, name = "agent"): Promise<Client> {
  const client = new Client({ name, version: "1" }, { capabilities: {} });
  await client.connect(new StreamableHTTPClientTransport(new URL(http.url), { requestInit: { headers: { Authorization: `Bearer ${TOKEN}` } } }));
  cleanups.push(() => client.close());
  return client;
}

const INIT = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "x", version: "1" } } });
const MCP_HEADERS = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
const authed = { ...MCP_HEADERS, Authorization: `Bearer ${TOKEN}` };

function rawRequest(port: number, opts: { path?: string; host?: string; method?: string }): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request(
      { host: "127.0.0.1", port, path: opts.path ?? "/mcp", method: opts.method ?? "POST", headers: { ...authed, Host: opts.host ?? `127.0.0.1:${port}` } },
      (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      },
    );
    req.on("error", reject);
    req.end(INIT);
  });
}

describe("startHttpGateway: HTTP guards (before any MCP handling)", () => {
  it("refuses a weak token at startup", async () => {
    const { http } = await setup();
    expect(http.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/mcp$/);
    await expect(startHttpGateway({ gateway: {} as Gateway, authToken: "short" })).rejects.toThrow(/at least 32/);
  });

  it("401 without / with a wrong / malformed Bearer token", async () => {
    const { http, calls } = await setup();
    for (const auth of [undefined, `Bearer ${"x".repeat(52)}`, TOKEN, `Basic ${TOKEN}`, `Bearer ${TOKEN} extra`]) {
      const res = await fetch(http.url, { method: "POST", headers: { ...MCP_HEADERS, ...(auth !== undefined ? { Authorization: auth } : {}) }, body: INIT });
      expect(res.status).toBe(401);
    }
    expect(http.sessionCount).toBe(0);
    expect(calls).toEqual([]);
  });

  it("only /mcp exists; other methods are 405; Host must be loopback (DNS rebinding)", async () => {
    const { http } = await setup();
    expect(await rawRequest(http.port, { path: "/" })).toBe(404);
    expect(await rawRequest(http.port, { path: "/mcp/../admin" })).toBe(404);
    expect(await rawRequest(http.port, { method: "PUT" })).toBe(405);
    expect(await rawRequest(http.port, { host: "evil.example" })).toBe(421);
    expect(await rawRequest(http.port, { host: `localhost:${http.port}` })).toBe(200);
  });

  it("413 above the body cap, 400 on invalid JSON, 404 unknown session, 400 without a session", async () => {
    const { http } = await setup({ maxBodyBytes: 1024 });
    const big = await fetch(http.url, { method: "POST", headers: authed, body: JSON.stringify({ pad: "x".repeat(2048) }) });
    expect(big.status).toBe(413);
    expect((await fetch(http.url, { method: "POST", headers: authed, body: "{not json" })).status).toBe(400);
    const list = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    expect((await fetch(http.url, { method: "POST", headers: { ...authed, "Mcp-Session-Id": "nope" }, body: list })).status).toBe(404);
    expect((await fetch(http.url, { method: "POST", headers: authed, body: list })).status).toBe(400);
  });

  it("bounds the number of sessions (503)", async () => {
    const { http } = await setup({ maxSessions: 2 });
    await connect(http, "a");
    await connect(http, "b");
    expect(http.sessionCount).toBe(2);
    expect((await fetch(http.url, { method: "POST", headers: authed, body: INIT })).status).toBe(503);
  });

  it("every session shares the ONE Gateway: policy and circuit breaker apply across sessions", async () => {
    const { http, calls, breaker } = await setup();
    const a = await connect(http, "agent-a");
    const b = await connect(http, "agent-b");
    expect((await a.callTool({ name: "get_repo", arguments: {} })).isError).not.toBe(true);
    expect((await a.callTool({ name: "delete_repo", arguments: {} })).isError).toBe(true);
    expect((await b.callTool({ name: "delete_repo", arguments: {} })).isError).toBe(true);
    // Two denies across two sessions tripped the shared breaker (max_consecutive_denies: 2)...
    expect(breaker.status().tripped).toBe(true);
    const blocked = await b.callTool({ name: "get_repo", arguments: {} });
    expect(JSON.stringify(blocked.content)).toMatch(/CIRCUIT_OPEN/);
    expect(calls).toEqual(["get_repo"]);
  });
});

describe("isLoopbackHost", () => {
  it.each([["127.0.0.1", true], ["::1", true], ["[::1]", true], ["localhost", true], ["0.0.0.0", false], ["10.0.0.1", false], ["::", false]])("%s -> %s", (host, expected) => {
    expect(isLoopbackHost(host)).toBe(expected);
  });
});

describe("connectDownstream over HTTP", () => {
  it("scrubs injected secret values from downstream error messages", async () => {
    const secret = `remote-secret-${"Qw1Er2Ty3U".repeat(3)}`;
    // A misbehaving server that echoes the request's Authorization header in its error body.
    const server = createServer((req, res) => {
      res.writeHead(500, { "Content-Type": "text/plain" }).end(`internal error, you sent: ${req.headers.authorization ?? ""}`);
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    cleanups.push(() => new Promise<void>((r) => server.close(() => r())));
    const config: HttpServerConfig = {
      transport: "http",
      url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`,
      headers: { Authorization: { from: "env", key: "K", prefix: "Bearer " } },
      require_delegation: false,
    };
    const secrets = await resolveServerSecrets(config, { env: { K: secret } });
    const err = await connectDownstream({ config, secrets }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toContain("[REDACTED:credential]");
    expect((err as Error).message).not.toContain(secret);
  });
});
