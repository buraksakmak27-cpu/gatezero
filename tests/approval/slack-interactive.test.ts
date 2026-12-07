import { afterEach, describe, expect, it } from "vitest";
import {
  ApprovalStore,
  buildSlackApprovalMessage,
  generateApprovalToken,
  signSlackRequest,
  startApprovalServer,
  verifySlackSignature,
  type ApprovalServer,
} from "../../src/approval/index.js";
import { requestInput } from "./helpers.js";

const SECRET = "8f742231b10e8888abcd99yyyzzz85a5";
const servers: ApprovalServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

async function start(withSecret = true) {
  const store = new ApprovalStore();
  const server = await startApprovalServer({ store, token: generateApprovalToken(), ...(withSecret ? { slackSigningSecret: SECRET } : {}) });
  servers.push(server);
  const approval = store.createRequest(requestInput());
  return { server, store, approval };
}

function formBody(payload: unknown): string {
  return new URLSearchParams({ payload: JSON.stringify(payload) }).toString();
}

function interaction(approvalId: string, actionId = "gatezero_approve") {
  return {
    type: "block_actions",
    user: { id: "U012ABC", username: "alice", team_id: "T1" },
    team: { id: "T1" },
    actions: [{ action_id: actionId, block_id: "gatezero_decision", value: approvalId, type: "button" }],
  };
}

async function post(server: ApprovalServer, body: string, opts: { ts?: string; sig?: string; omit?: "ts" | "sig"; contentType?: string } = {}) {
  const ts = opts.ts ?? String(Math.floor(Date.now() / 1000));
  const headers: Record<string, string> = { "Content-Type": opts.contentType ?? "application/x-www-form-urlencoded" };
  if (opts.omit !== "ts") headers["X-Slack-Request-Timestamp"] = ts;
  if (opts.omit !== "sig") headers["X-Slack-Signature"] = opts.sig ?? signSlackRequest(SECRET, ts, body);
  const res = await fetch(`${server.url}/webhooks/slack/interactions`, { method: "POST", headers, body });
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

describe("verifySlackSignature", () => {
  const now = Date.UTC(2026, 11, 7, 12, 0, 0);
  const ts = String(now / 1000);
  const body = "payload=%7B%7D";
  const sig = signSlackRequest(SECRET, ts, body);
  const base = { signingSecret: SECRET, timestampHeader: ts, signatureHeader: sig, rawBody: body, now };

  it("accepts a valid signature (Slack's documented test vector format)", () => {
    expect(verifySlackSignature(base)).toEqual({ ok: true });
    expect(sig).toMatch(/^v0=[0-9a-f]{64}$/);
  });

  it("rejects missing headers, bad formats, wrong secret, tampered body and skew beyond ±300 s", () => {
    expect(verifySlackSignature({ ...base, timestampHeader: undefined }).ok).toBe(false);
    expect(verifySlackSignature({ ...base, signatureHeader: undefined }).ok).toBe(false);
    expect(verifySlackSignature({ ...base, timestampHeader: "12.5" }).ok).toBe(false);
    expect(verifySlackSignature({ ...base, signatureHeader: sig.toUpperCase() }).ok).toBe(false);
    expect(verifySlackSignature({ ...base, signatureHeader: "v1=" + sig.slice(3) }).ok).toBe(false);
    expect(verifySlackSignature({ ...base, signingSecret: "other" }).ok).toBe(false);
    expect(verifySlackSignature({ ...base, signingSecret: "" }).ok).toBe(false);
    expect(verifySlackSignature({ ...base, rawBody: body + "x" }).ok).toBe(false);
    expect(verifySlackSignature({ ...base, now: now + 300_000 }).ok).toBe(true);
    expect(verifySlackSignature({ ...base, now: now + 301_000 })).toMatchObject({ ok: false, reason: expect.stringMatching(/replay/) });
    expect(verifySlackSignature({ ...base, now: now - 301_000 }).ok).toBe(false);
  });
});

describe("POST /webhooks/slack/interactions", () => {
  it("valid signature + gatezero_approve -> approved by slack:<id>:<username>, confirmation replaces the buttons", async () => {
    const { server, store, approval } = await start();
    const res = await post(server, formBody(interaction(approval.approvalId)));
    expect(res.status).toBe(200);
    expect(res.json["replace_original"]).toBe(true);
    expect(String(res.json["text"])).toMatch(/^Approved by slack:U012ABC:alice/);
    expect(JSON.stringify(res.json)).not.toContain("gatezero_approve"); // no buttons left
    const view = store.get(approval.approvalId);
    expect(view?.status).toBe("approved");
    expect(view?.decision?.approverId).toBe("slack:U012ABC:alice");
  });

  it("valid signature + gatezero_deny -> denied", async () => {
    const { server, store, approval } = await start();
    const res = await post(server, formBody(interaction(approval.approvalId, "gatezero_deny")));
    expect(res.status).toBe(200);
    expect(String(res.json["text"])).toMatch(/^Denied by slack:U012ABC:alice/);
    expect(store.get(approval.approvalId)?.status).toBe("denied");
  });

  it("a second click reports 'already decided' and does not change the decision", async () => {
    const { server, store, approval } = await start();
    await post(server, formBody(interaction(approval.approvalId, "gatezero_deny")));
    const again = await post(server, formBody(interaction(approval.approvalId)));
    expect(again.status).toBe(200);
    expect(String(again.json["text"])).toMatch(/already decided/);
    expect(store.get(approval.approvalId)?.status).toBe("denied");
  });

  it("unsafe Slack usernames are sanitized in approverId", async () => {
    const { server, store, approval } = await start();
    const payload = { ...interaction(approval.approvalId), user: { id: "U1", username: "<@evil> *x*" } };
    await post(server, formBody(payload));
    expect(store.get(approval.approvalId)?.decision?.approverId).toBe("slack:U1:evilx");
  });

  describe("fail-closed: 401 and the request stays pending", () => {
    type BadSig = { sig?: string; omit?: "ts" | "sig" };
    it.each<[string, BadSig]>([
      ["invalid signature", { sig: `v0=${"0".repeat(64)}` }],
      ["signature from another secret", { sig: "WRONG" }],
      ["missing timestamp header", { omit: "ts" }],
      ["missing signature header", { omit: "sig" }],
    ])("%s", async (_name, opts) => {
      const { server, store, approval } = await start();
      const body = formBody(interaction(approval.approvalId));
      const ts = String(Math.floor(Date.now() / 1000));
      const sig = opts.sig === "WRONG" ? signSlackRequest("another-secret", ts, body) : opts.sig;
      const res = await post(server, body, { ts, ...(sig !== undefined ? { sig } : {}), ...(opts.omit !== undefined ? { omit: opts.omit } : {}) });
      expect(res.status).toBe(401);
      expect(store.get(approval.approvalId)?.status).toBe("pending");
    });

    it("tampered raw body (signed approve for one id, body swapped)", async () => {
      const { server, store, approval } = await start();
      const other = store.createRequest(requestInput());
      const ts = String(Math.floor(Date.now() / 1000));
      const signed = formBody(interaction(approval.approvalId, "gatezero_deny"));
      const tampered = formBody(interaction(other.approvalId, "gatezero_approve"));
      const res = await post(server, tampered, { ts, sig: signSlackRequest(SECRET, ts, signed) });
      expect(res.status).toBe(401);
      expect(store.get(approval.approvalId)?.status).toBe("pending");
      expect(store.get(other.approvalId)?.status).toBe("pending");
    });

    it("re-encoded body (same JSON, different bytes) is rejected: the HMAC covers the exact raw bytes", async () => {
      const { server, store, approval } = await start();
      const ts = String(Math.floor(Date.now() / 1000));
      const body = formBody(interaction(approval.approvalId));
      const reencoded = body.replace("payload=", "payload=%20"); // leading space: same JSON, different bytes
      const res = await post(server, reencoded, { ts, sig: signSlackRequest(SECRET, ts, body) });
      expect(res.status).toBe(401);
      expect(store.get(approval.approvalId)?.status).toBe("pending");
    });

    it("stale timestamp (> 5 min old) with an otherwise valid signature (replay)", async () => {
      const { server, store, approval } = await start();
      const ts = String(Math.floor(Date.now() / 1000) - 301);
      const res = await post(server, formBody(interaction(approval.approvalId)), { ts });
      expect(res.status).toBe(401);
      expect(store.get(approval.approvalId)?.status).toBe("pending");
    });

    it("future timestamp (> 5 min ahead)", async () => {
      const { server, store, approval } = await start();
      const ts = String(Math.floor(Date.now() / 1000) + 301);
      const res = await post(server, formBody(interaction(approval.approvalId)), { ts });
      expect(res.status).toBe(401);
      expect(store.get(approval.approvalId)?.status).toBe("pending");
    });
  });

  describe("signed but malformed -> 400 and no state change", () => {
    it.each([
      ["unknown action", (id: string) => formBody(interaction(id, "gatezero_approve_all"))],
      ["two actions", (id: string) => formBody({ ...interaction(id), actions: [interaction(id).actions[0], interaction(id).actions[0]] })],
      ["wrong interaction type", (id: string) => formBody({ ...interaction(id), type: "view_submission" })],
      ["approvalId not in the expected format", (_id: string) => formBody(interaction("../../etc"))],
      ["missing user", (id: string) => formBody({ type: "block_actions", actions: interaction(id).actions })],
      ["payload is not JSON", (_id: string) => "payload=%7Bnot-json"],
      ["no payload field", (_id: string) => "other=1"],
    ])("%s", async (_name, makeBody) => {
      const { server, store, approval } = await start();
      const res = await post(server, makeBody(approval.approvalId));
      expect(res.status).toBe(400);
      expect(store.get(approval.approvalId)?.status).toBe("pending");
    });

    it("wrong content type", async () => {
      const { server, store, approval } = await start();
      const res = await post(server, formBody(interaction(approval.approvalId)), { contentType: "application/json" });
      expect(res.status).toBe(400);
      expect(store.get(approval.approvalId)?.status).toBe("pending");
    });
  });

  it("unknown approvalId: signed, valid shape -> 200 'unknown approval', nothing created", async () => {
    const { server, store } = await start();
    const res = await post(server, formBody(interaction("f".repeat(32))));
    expect(res.status).toBe(200);
    expect(String(res.json["text"])).toMatch(/unknown approval/);
    expect(store.get("f".repeat(32))).toBeUndefined();
  });

  it("returns 404 when no signing secret is configured (and does not touch the store)", async () => {
    const { server, store, approval } = await start(false);
    const res = await post(server, formBody(interaction(approval.approvalId)));
    expect(res.status).toBe(404);
    expect(store.get(approval.approvalId)?.status).toBe("pending");
  });

  it("only POST is accepted", async () => {
    const { server } = await start();
    expect((await fetch(`${server.url}/webhooks/slack/interactions`)).status).toBe(405);
  });

  it("does not require the Bearer token, but other API routes still do", async () => {
    const { server } = await start();
    expect((await fetch(`${server.url}/approvals/pending`)).status).toBe(401);
  });
});

describe("Slack Block Kit buttons", () => {
  const view = new ApprovalStore().createRequest(requestInput());
  const actionsOf = (msg: ReturnType<typeof buildSlackApprovalMessage>) => msg.blocks.filter((b) => (b as { type: string }).type === "actions");

  it("includes Approve/Deny buttons ONLY when interactive: true", () => {
    expect(actionsOf(buildSlackApprovalMessage(view, { approvalUrl: "http://127.0.0.1:1" }))).toHaveLength(0);
    expect(actionsOf(buildSlackApprovalMessage(view, { approvalUrl: "http://127.0.0.1:1", interactive: false }))).toHaveLength(0);
    const actions = actionsOf(buildSlackApprovalMessage(view, { approvalUrl: "http://127.0.0.1:1", interactive: true }));
    expect(actions).toHaveLength(1);
    expect(actions[0]).toMatchObject({
      elements: [
        { type: "button", action_id: "gatezero_approve", style: "primary", value: view.approvalId, text: { type: "plain_text", text: "Approve" } },
        { type: "button", action_id: "gatezero_deny", style: "danger", value: view.approvalId, text: { type: "plain_text", text: "Deny" } },
      ],
    });
  });

  it("buttons carry only the approvalId, never argument values", () => {
    const actions = actionsOf(buildSlackApprovalMessage(view, { approvalUrl: "http://127.0.0.1:1", interactive: true }));
    expect(JSON.stringify(actions)).not.toContain("my-org");
  });
});
