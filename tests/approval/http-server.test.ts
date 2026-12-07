import { createServer, request as httpRequest, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  MIN_TOKEN_LENGTH,
  createJsonWebhookNotifier,
  generateApprovalToken,
  startApprovalServer,
  type ApprovalServer,
  type ApprovalServerOptions,
  type ApprovalStore,
  type ApprovalView,
} from "../../src/approval/index.js";
import { ARGS, RAW_SECRET, newStore, requestInput } from "./helpers.js";

const TOKEN = generateApprovalToken();
const CALL = { server: "github", tool: "create_pull_request", arguments: ARGS };

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((c) => c()));
});

async function start(overrides: Partial<ApprovalServerOptions> = {}): Promise<{ server: ApprovalServer; store: ApprovalStore }> {
  const { store } = newStore();
  const server = await startApprovalServer({ store, token: TOKEN, ...overrides, ...(overrides.store ? {} : { store }) });
  cleanups.push(() => server.close());
  return { server, store: overrides.store ?? store };
}

const auth = (token = TOKEN): Record<string, string> => ({ Authorization: `Bearer ${token}` });

async function decide(server: ApprovalServer, id: string, body: unknown, headers = auth()): Promise<Response> {
  return fetch(`${server.url}/approvals/${id}/decide`, {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("startup", () => {
  it("binds to 127.0.0.1 on a random port", async () => {
    const { server } = await start();
    expect(server.url).toBe(`http://127.0.0.1:${server.port}`);
    expect(server.port).toBeGreaterThan(0);
  });

  it.each(["", "short-token", "x".repeat(MIN_TOKEN_LENGTH - 1)])("refuses a weak token (%j)", async (token) => {
    const { store } = newStore();
    await expect(startApprovalServer({ store, token })).rejects.toThrow(/at least/);
  });
});

describe("authentication", () => {
  it.each<[string, Record<string, string>]>([
    ["no Authorization header", {}],
    ["wrong token", auth(generateApprovalToken())],
    ["token prefix only", auth(TOKEN.slice(0, -1))],
    ["token with extra char", auth(`${TOKEN}x`)],
    ["wrong scheme", { Authorization: `Basic ${TOKEN}` }],
    ["lowercase bearer + trailing space", { Authorization: `bearer ${TOKEN} ` }],
  ])("401 for %s on every endpoint", async (_label, headers) => {
    const { server, store } = await start();
    const { approvalId } = store.createRequest(requestInput());

    const list = await fetch(`${server.url}/approvals/pending`, { headers });
    expect(list.status).toBe(401);
    expect(list.headers.get("www-authenticate")).toMatch(/^Bearer/);
    expect(await list.text()).not.toContain(approvalId);

    const res = await decide(server, approvalId, { decision: "approve", approverId: "mallory" }, headers);
    expect(res.status).toBe(401);
    expect(store.get(approvalId)?.status).toBe("pending");
  });

  it("401 is returned before routing (no endpoint enumeration)", async () => {
    const { server } = await start();
    expect((await fetch(`${server.url}/does-not-exist`)).status).toBe(401);
  });

  it("rejects requests with a non-loopback Host header (DNS rebinding)", async () => {
    const { server } = await start();
    const status = await new Promise<number>((resolve, reject) => {
      const req = httpRequest(
        { host: "127.0.0.1", port: server.port, path: "/approvals/pending", headers: { ...auth(), Host: `evil.example:${server.port}` } },
        (res: IncomingMessage) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", reject);
      req.end();
    });
    expect(status).toBe(421);
  });
});

describe("GET /approvals/pending", () => {
  it("lists pending requests with redacted arguments only", async () => {
    const { server, store } = await start();
    const { approvalId } = store.createRequest(requestInput());
    const res = await fetch(`${server.url}/approvals/pending`, { headers: auth() });
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const text = await res.text();

    expect(text).not.toContain(RAW_SECRET);
    expect(text).not.toContain("argsHash");
    const body = JSON.parse(text) as { approvals: Record<string, unknown>[] };
    expect(body.approvals).toHaveLength(1);
    expect(body.approvals[0]).toMatchObject({
      approvalId,
      server: "github",
      tool: "create_pull_request",
      status: "pending",
      ruleId: "approve-writes",
      arguments: { owner: "my-org", token: "[REDACTED]" },
    });
    expect(body.approvals[0]?.["expiresAt"]).toMatch(/Z$/);
  });

  it("does not list decided or expired requests", async () => {
    const { server, store } = await start();
    const a = store.createRequest(requestInput()).approvalId;
    store.decide(a, { decision: "deny", approverId: "bob" });
    const res = await fetch(`${server.url}/approvals/pending`, { headers: auth() });
    expect(((await res.json()) as { approvals: unknown[] }).approvals).toHaveLength(0);
  });

  it("405 for the wrong method", async () => {
    const { server } = await start();
    expect((await fetch(`${server.url}/approvals/pending`, { method: "DELETE", headers: auth() })).status).toBe(405);
  });
});

describe("POST /approvals/:id/decide", () => {
  it("full flow: pending -> approve over HTTP -> waiter wakes -> consume succeeds once", async () => {
    const { server, store } = await start();
    const { approvalId } = store.createRequest(requestInput());
    const waiting = store.waitForDecision(approvalId, 10_000);

    const res = await decide(server, approvalId, { decision: "approve", approverId: "alice", comment: "LGTM" });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { approval: Record<string, unknown> };
    expect(body.approval).toMatchObject({ status: "approved", decision: { decision: "approve", approverId: "alice", comment: "LGTM" } });

    await expect(waiting).resolves.toBe("approved");
    expect(store.consumeApproval(approvalId, CALL).ok).toBe(true);
    expect(store.consumeApproval(approvalId, CALL)).toMatchObject({ ok: false, code: "ALREADY_CONSUMED" });
  });

  it("pending -> deny over HTTP -> consume fails", async () => {
    const { server, store } = await start();
    const { approvalId } = store.createRequest(requestInput());
    const waiting = store.waitForDecision(approvalId, 10_000);
    expect((await decide(server, approvalId, { decision: "deny", approverId: "bob" })).status).toBe(200);
    await expect(waiting).resolves.toBe("denied");
    expect(store.consumeApproval(approvalId, CALL)).toMatchObject({ ok: false, code: "NOT_APPROVED" });
  });

  it("an HTTP approval still only works for the exact approved arguments", async () => {
    const { server, store } = await start();
    const { approvalId } = store.createRequest(requestInput());
    await decide(server, approvalId, { decision: "approve", approverId: "alice" });
    expect(store.consumeApproval(approvalId, { ...CALL, arguments: { ...ARGS, base: "release" } })).toMatchObject({
      ok: false,
      code: "ARGS_MISMATCH",
    });
  });

  it("409 when already decided, 404 for unknown/malformed ids, 410 when expired", async () => {
    const { store, clock } = newStore();
    const { server } = await start({ store });
    const id = store.createRequest(requestInput({ ttlSeconds: 5 })).approvalId;
    expect((await decide(server, id, { decision: "approve", approverId: "alice" })).status).toBe(200);
    expect((await decide(server, id, { decision: "deny", approverId: "mallory" })).status).toBe(409);
    expect((await decide(server, "0".repeat(32), { decision: "approve", approverId: "a" })).status).toBe(404);
    expect((await decide(server, "not-an-id", { decision: "approve", approverId: "a" })).status).toBe(404);

    const expiring = store.createRequest(requestInput({ ttlSeconds: 5 })).approvalId;
    clock.advance(5001);
    expect((await decide(server, expiring, { decision: "approve", approverId: "a" })).status).toBe(410);
  });

  it.each<[string, unknown]>([
    ["unknown decision", { decision: "maybe", approverId: "a" }],
    ["missing approverId", { decision: "approve" }],
    ["empty approverId", { decision: "approve", approverId: "" }],
    ["extra field", { decision: "approve", approverId: "a", ttlSeconds: 99999 }],
    ["array body", ["approve"]],
  ])("400 for invalid body: %s", async (_label, body) => {
    const { server, store } = await start();
    const { approvalId } = store.createRequest(requestInput());
    expect((await decide(server, approvalId, body)).status).toBe(400);
    expect(store.get(approvalId)?.status).toBe("pending");
  });

  it("400 for malformed JSON, 415 for non-JSON content type, 413 for huge bodies", async () => {
    const { server, store } = await start();
    const { approvalId } = store.createRequest(requestInput());
    const url = `${server.url}/approvals/${approvalId}/decide`;
    expect((await fetch(url, { method: "POST", headers: { ...auth(), "Content-Type": "application/json" }, body: "{" })).status).toBe(400);
    expect(
      (await fetch(url, { method: "POST", headers: { ...auth(), "Content-Type": "text/plain" }, body: '{"decision":"approve","approverId":"a"}' }))
        .status,
    ).toBe(415);
    const huge = JSON.stringify({ decision: "approve", approverId: "a", comment: "x".repeat(100_000) });
    expect((await fetch(url, { method: "POST", headers: { ...auth(), "Content-Type": "application/json" }, body: huge })).status).toBe(413);
    expect(store.get(approvalId)?.status).toBe("pending");
  });
});

describe("onRequestCreated notifications", () => {
  it("calls the hook with the redacted view", async () => {
    const seen: ApprovalView[] = [];
    const { store } = await start({ onRequestCreated: (v) => void seen.push(v) });
    const { approvalId } = store.createRequest(requestInput());
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    expect(seen[0]?.approvalId).toBe(approvalId);
    expect(JSON.stringify(seen)).not.toContain(RAW_SECRET);
  });

  it("a failing hook never crashes the server; default policy keeps the request pending", async () => {
    const errors: unknown[] = [];
    const { server, store } = await start({
      onRequestCreated: () => {
        throw new Error("webhook down");
      },
      onNotifyError: (_id, err) => errors.push(err),
    });
    const { approvalId } = store.createRequest(requestInput());
    await vi.waitFor(() => expect(errors).toHaveLength(1));
    expect(store.get(approvalId)?.status).toBe("pending");
    expect((await fetch(`${server.url}/approvals/pending`, { headers: auth() })).status).toBe(200);
  });

  it("notifyFailurePolicy 'deny' auto-denies when the hook rejects", async () => {
    const { store } = await start({ onRequestCreated: () => Promise.reject(new Error("503")), notifyFailurePolicy: "deny" });
    const { approvalId } = store.createRequest(requestInput());
    const outcome = await store.waitForDecision(approvalId, 5000);
    expect(outcome).toBe("denied");
    expect(store.get(approvalId)?.decision?.approverId).toBe("system:notification-failure");
  });

  it("notifyFailurePolicy 'deny' auto-denies when the hook times out, and aborts it", async () => {
    let aborted = false;
    const { store } = await start({
      notifyFailurePolicy: "deny",
      notifyTimeoutMs: 50,
      onRequestCreated: (_v, signal) =>
        new Promise<void>((resolve) => {
          signal.addEventListener("abort", () => {
            aborted = true;
            resolve();
          });
        }),
    });
    const { approvalId } = store.createRequest(requestInput());
    await expect(store.waitForDecision(approvalId, 5000)).resolves.toBe("denied");
    expect(aborted).toBe(true);
  });

  it("stops notifying after close()", async () => {
    const seen: ApprovalView[] = [];
    const { store } = newStore();
    const server = await startApprovalServer({ store, token: TOKEN, onRequestCreated: (v) => void seen.push(v) });
    await server.close();
    store.createRequest(requestInput());
    await new Promise((r) => setTimeout(r, 20));
    expect(seen).toHaveLength(0);
  });
});

describe("createJsonWebhookNotifier", () => {
  async function receiver(status: number): Promise<{ url: string; bodies: string[] }> {
    const bodies: string[] = [];
    const srv = createServer((req, res) => {
      let data = "";
      req.on("data", (c: Buffer) => (data += c.toString("utf8")));
      req.on("end", () => {
        bodies.push(data);
        res.writeHead(status).end();
      });
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    cleanups.push(() => new Promise((r) => srv.close(() => r())));
    return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/hook`, bodies };
  }

  it("POSTs the redacted view as JSON", async () => {
    const hook = await receiver(204);
    const { store } = await start({ onRequestCreated: createJsonWebhookNotifier(hook.url), notifyFailurePolicy: "deny" });
    const { approvalId } = store.createRequest(requestInput());
    await vi.waitFor(() => expect(hook.bodies).toHaveLength(1));
    expect(hook.bodies[0]).toContain(approvalId);
    expect(hook.bodies[0]).not.toContain(RAW_SECRET);
    expect(store.get(approvalId)?.status).toBe("pending");
  });

  it("treats non-2xx as failure (fail-closed with 'deny')", async () => {
    const hook = await receiver(500);
    const { store } = await start({ onRequestCreated: createJsonWebhookNotifier(hook.url), notifyFailurePolicy: "deny" });
    const { approvalId } = store.createRequest(requestInput());
    await expect(store.waitForDecision(approvalId, 5000)).resolves.toBe("denied");
  });

  it("refuses plain-http webhooks to non-loopback hosts", () => {
    expect(() => createJsonWebhookNotifier("http://hooks.example.com/x")).toThrow(/https/);
    expect(() => createJsonWebhookNotifier("https://hooks.example.com/x")).not.toThrow();
  });
});
