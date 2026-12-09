/**
 * Local HTTP approval server.
 *
 * - Binds to 127.0.0.1 only (not configurable).
 * - Every request needs `Authorization: Bearer <token>`; the token is
 *   compared in constant time and must be at least 32 characters.
 * - The Host header must name the loopback interface (DNS-rebinding guard).
 * - Responses only ever contain `ApprovalView`s (redacted arguments, no
 *   argsHash), never raw arguments.
 *
 * Endpoints:
 *   GET  /                       operator web console (no secrets in the page; strict CSP)
 *   POST /webhooks/slack/interactions  Slack buttons (only with `slackSigningSecret`;
 *                                authenticated by Slack's HMAC signature, not the Bearer token)
 *   GET  /approvals/pending
 *   POST /approvals/:id/decide   { decision: "approve"|"deny", approverId, comment? }
 *   GET  /kill-switch            breaker status              (when `killSwitch` is given)
 *   POST /kill-switch/trip       { reason, actor }  -> freeze every agent call
 *   POST /kill-switch/reset      { actor }          -> clear kill-switch / tripped breaker
 *   GET  /budget                 budget envelope status       (when `budget` is given)
 *
 * Optional `onRequestCreated` hook (e.g. Slack/Discord webhook). Hook
 * failures never crash the server; with `notifyFailurePolicy: "deny"` the
 * request is automatically denied when the notification cannot be delivered.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { z } from "zod";
import { APPROVAL_ID_PATTERN, type ApprovalStore, type ApprovalView } from "./store.js";
import { assertSafeWebhookUrl, postJsonWebhook } from "./webhook.js";
import { handleSlackInteraction } from "./slack.js";
import { CONSOLE_HEADERS, CONSOLE_HTML } from "./web-ui.js";
import type { BreakerStatus } from "../limits/breaker.js";

/** The kill-switch controls the HTTP API needs (implemented by CircuitBreaker). */
export interface KillSwitchControl {
  status(): BreakerStatus;
  trip(reason: string, actor: string): BreakerStatus;
  reset(actor: string): BreakerStatus;
}

export const MIN_TOKEN_LENGTH = 32;
const MAX_BODY_BYTES = 16 * 1024;
const LOOPBACK = "127.0.0.1";
const SYSTEM_APPROVER = "system:notification-failure";

export type NotifyFailurePolicy = "ignore" | "deny";

export interface ApprovalServerOptions {
  readonly store: ApprovalStore;
  /** Bearer token required on every request (>= 32 chars). See `generateApprovalToken`. */
  readonly token: string;
  /** TCP port; 0 (default) picks a free port. */
  readonly port?: number;
  /** Called for every new approval request (receives the redacted view only). */
  readonly onRequestCreated?: (approval: ApprovalView, signal: AbortSignal) => Promise<void> | void;
  /** What to do when `onRequestCreated` throws or times out (default "ignore"). */
  readonly notifyFailurePolicy?: NotifyFailurePolicy;
  /** Timeout for `onRequestCreated` (default 5000 ms). */
  readonly notifyTimeoutMs?: number;
  /** Observability hook for notification failures (message only, no payload). */
  readonly onNotifyError?: (approvalId: string, error: unknown) => void;
  /** Exposes the /kill-switch endpoints (404 without it). */
  readonly killSwitch?: KillSwitchControl;
  /** Exposes GET /budget (404 without it), e.g. a BudgetLedger. */
  readonly budget?: { status(): unknown };
  /** Slack app signing secret: mounts POST /webhooks/slack/interactions (404 without it). */
  readonly slackSigningSecret?: string;
  /** Clock for Slack signature freshness (epoch ms, default Date.now). */
  readonly now?: () => number;
}

const SLACK_INTERACTIONS_ROUTE = "/webhooks/slack/interactions";
/** Slack interaction payloads embed the whole message, so they can be larger than API bodies. */
const MAX_SLACK_BODY_BYTES = 256 * 1024;

export interface ApprovalServer {
  /** Base URL, e.g. http://127.0.0.1:53211 */
  readonly url: string;
  readonly port: number;
  close(): Promise<void>;
}

/** 256-bit random token, base64url. */
export function generateApprovalToken(): string {
  return randomBytes(32).toString("base64url");
}

const digest = (value: string): Buffer => createHash("sha256").update(value, "utf8").digest();

/**
 * Bearer verifier shared by the approval server and the HTTP MCP gateway:
 * constant-time, and the expected token is held only as its SHA-256 digest.
 */
export function createBearerVerifier(token: string): (authorizationHeader: string | undefined) => boolean {
  const expected = digest(token);
  return (header) => tokenMatches(header, expected);
}

/** Constant-time token check (hashing first equalizes lengths). */
function tokenMatches(header: string | undefined, expectedDigest: Buffer): boolean {
  if (typeof header !== "string") return false;
  const match = /^Bearer ([^\s]+)$/.exec(header);
  const presented = match?.[1] ?? "";
  // Always run the comparison so timing does not reveal the header format.
  const ok = timingSafeEqual(digest(presented), expectedDigest);
  return ok && match !== null;
}

const DecideBodySchema = z.strictObject({
  decision: z.enum(["approve", "deny"]),
  approverId: z.string().min(1).max(128),
  comment: z.string().max(1000).optional(),
});

const TripBodySchema = z.strictObject({
  reason: z.string().min(1).max(500),
  actor: z.string().min(1).max(128),
});

const ResetBodySchema = z.strictObject({
  actor: z.string().min(1).max(128),
});

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function send(res: ServerResponse, status: number, body: unknown, extraHeaders: Record<string, string> = {}): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders,
  });
  res.end(payload);
}

async function readRawBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > maxBytes) throw new HttpError(413, "Request body too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

const header = (req: IncomingMessage, name: string): string | undefined => {
  const value = req.headers[name];
  return typeof value === "string" ? value : undefined;
};

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const contentType = req.headers["content-type"] ?? "";
  if (!/^application\/json(\s*;.*)?$/i.test(contentType)) {
    throw new HttpError(415, "Content-Type must be application/json");
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new HttpError(413, "Request body too large");
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } catch {
    throw new HttpError(400, "Body is not valid JSON");
  }
}

/** JSON shape shown to approvers (API responses and webhooks): redacted, no argsHash. */
export function presentApproval(view: ApprovalView): Record<string, unknown> {
  return {
    approvalId: view.approvalId,
    server: view.server,
    tool: view.tool,
    arguments: view.redactedArguments,
    reason: view.reason,
    ruleId: view.ruleId,
    agentId: view.agentId,
    userId: view.userId,
    status: view.status,
    createdAt: new Date(view.createdAt).toISOString(),
    expiresAt: new Date(view.expiresAt).toISOString(),
    decision: view.decision === undefined ? undefined : { ...view.decision, decidedAt: new Date(view.decision.decidedAt).toISOString() },
    ...(view.declassification !== undefined ? { declassification: view.declassification } : {}),
  };
}

const DECIDE_ROUTE = /^\/approvals\/([^/]+)\/decide$/;

export async function startApprovalServer(options: ApprovalServerOptions): Promise<ApprovalServer> {
  if (typeof options.token !== "string" || options.token.length < MIN_TOKEN_LENGTH) {
    throw new Error(`Approval server token must be at least ${MIN_TOKEN_LENGTH} characters`);
  }
  const expectedDigest = digest(options.token);
  const { store } = options;
  let port = 0;

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const path = new URL(req.url ?? "/", `http://${LOOPBACK}`).pathname;

    // Slack interactions: authenticated by Slack's HMAC signature over the raw
    // body (they arrive through a tunnel, so the Host check does not apply).
    if (path === SLACK_INTERACTIONS_ROUTE) {
      const secret = options.slackSigningSecret;
      if (secret === undefined || secret.length === 0) throw new HttpError(404, "Not found");
      if (req.method !== "POST") throw new HttpError(405, "Method not allowed");
      const rawBody = await readRawBody(req, MAX_SLACK_BODY_BYTES);
      const result = handleSlackInteraction({
        signingSecret: secret,
        headers: {
          timestamp: header(req, "x-slack-request-timestamp"),
          signature: header(req, "x-slack-signature"),
          contentType: header(req, "content-type"),
        },
        rawBody,
        now: (options.now ?? Date.now)(),
        store,
      });
      send(res, result.status, result.body);
      if (result.responseUrl !== undefined) {
        // Slack ignores response bodies for block_actions: update the message via response_url.
        const target = new URL(result.responseUrl);
        void postJsonWebhook(target, result.body, AbortSignal.timeout(5000)).catch(() => undefined);
      }
      return;
    }

    const host = (req.headers.host ?? "").toLowerCase();
    if (host !== `${LOOPBACK}:${port}` && host !== `localhost:${port}`) {
      throw new HttpError(421, "Misdirected request");
    }
    // Operator console: public page with no secrets (the token is pasted by the operator).
    if (path === "/" && (req.method === "GET" || req.method === "HEAD")) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Content-Length": Buffer.byteLength(CONSOLE_HTML), ...CONSOLE_HEADERS });
      res.end(req.method === "HEAD" ? undefined : CONSOLE_HTML);
      return;
    }
    if (path === "/favicon.ico") throw new HttpError(404, "Not found");

    if (!tokenMatches(req.headers.authorization, expectedDigest)) {
      send(res, 401, { error: "Unauthorized" }, { "WWW-Authenticate": 'Bearer realm="gatezero-approvals"' });
      return;
    }

    if (path === "/approvals/pending") {
      if (req.method !== "GET") throw new HttpError(405, "Method not allowed");
      send(res, 200, { approvals: store.listPending().map(presentApproval) });
      return;
    }

    if (path === "/budget" && options.budget !== undefined) {
      if (req.method !== "GET") throw new HttpError(405, "Method not allowed");
      send(res, 200, { budget: options.budget.status() });
      return;
    }

    const killSwitch = options.killSwitch;
    if (killSwitch !== undefined && (path === "/kill-switch" || path.startsWith("/kill-switch/"))) {
      if (path === "/kill-switch") {
        if (req.method !== "GET") throw new HttpError(405, "Method not allowed");
        send(res, 200, { killSwitch: killSwitch.status() });
        return;
      }
      if (path === "/kill-switch/trip" || path === "/kill-switch/reset") {
        if (req.method !== "POST") throw new HttpError(405, "Method not allowed");
        const body = await readJsonBody(req);
        if (path === "/kill-switch/trip") {
          const parsed = TripBodySchema.safeParse(body);
          if (!parsed.success) {
            send(res, 400, { error: "Invalid kill-switch body", issues: parsed.error.issues.map((i) => i.message) });
            return;
          }
          send(res, 200, { killSwitch: killSwitch.trip(parsed.data.reason, parsed.data.actor) });
          return;
        }
        const parsed = ResetBodySchema.safeParse(body);
        if (!parsed.success) {
          send(res, 400, { error: "Invalid kill-switch body", issues: parsed.error.issues.map((i) => i.message) });
          return;
        }
        send(res, 200, { killSwitch: killSwitch.reset(parsed.data.actor) });
        return;
      }
      throw new HttpError(404, "Not found");
    }

    const match = DECIDE_ROUTE.exec(path);
    if (match !== null) {
      if (req.method !== "POST") throw new HttpError(405, "Method not allowed");
      const approvalId = match[1] ?? "";
      if (!APPROVAL_ID_PATTERN.test(approvalId)) throw new HttpError(404, "Unknown approval id");

      const parsed = DecideBodySchema.safeParse(await readJsonBody(req));
      if (!parsed.success) {
        send(res, 400, { error: "Invalid decision body", issues: parsed.error.issues.map((i) => i.message) });
        return;
      }
      const result = store.decide(approvalId, parsed.data);
      if (result.ok) {
        send(res, 200, { approval: presentApproval(result.approval) });
        return;
      }
      const status = { NOT_FOUND: 404, EXPIRED: 410, ALREADY_DECIDED: 409, INVALID_INPUT: 400 }[result.code];
      send(res, status, { error: result.reason, code: result.code });
      return;
    }

    throw new HttpError(404, "Not found");
  };

  const server = createServer((req, res) => {
    handle(req, res).catch((err: unknown) => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (err instanceof HttpError) send(res, err.status, { error: err.message });
      else send(res, 500, { error: "Internal error" });
    });
  });
  server.requestTimeout = 10_000;
  server.headersTimeout = 10_000;

  // Webhook / notification hook.
  const notifyTimeoutMs = options.notifyTimeoutMs ?? 5000;
  const failurePolicy = options.notifyFailurePolicy ?? "ignore";
  const notify = async (approval: ApprovalView): Promise<void> => {
    const hook = options.onRequestCreated;
    if (hook === undefined) return;
    const controller = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([
        Promise.resolve().then(() => hook(approval, controller.signal)),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(new Error(`Notification timed out after ${notifyTimeoutMs} ms`));
          }, notifyTimeoutMs);
        }),
      ]);
    } catch (err: unknown) {
      try {
        options.onNotifyError?.(approval.approvalId, err);
      } catch {
        // observability hooks must not break anything either
      }
      if (failurePolicy === "deny") {
        store.decide(approval.approvalId, {
          decision: "deny",
          approverId: SYSTEM_APPROVER,
          comment: "Approval notification could not be delivered (fail-closed)",
        });
      }
    } finally {
      clearTimeout(timer);
    }
  };
  const unsubscribe = store.subscribe((event) => {
    if (event.type === "created") void notify(event.approval);
  });

  try {
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(options.port ?? 0, LOOPBACK, () => {
        server.off("error", rejectListen);
        resolveListen();
      });
    });
  } catch (err: unknown) {
    unsubscribe();
    throw err;
  }
  port = (server.address() as AddressInfo).port;

  return {
    url: `http://${LOOPBACK}:${port}`,
    port,
    close: async () => {
      unsubscribe();
      server.closeAllConnections();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    },
  };
}

export interface JsonWebhookOptions {
  readonly headers?: Readonly<Record<string, string>>;
  /** Shape the payload (e.g. Slack `{ text }`). Defaults to the redacted view. */
  readonly format?: (approval: ApprovalView) => unknown;
}

/**
 * Ready-made `onRequestCreated` hook that POSTs JSON to a webhook URL.
 * Only the redacted view is sent. Non-2xx responses count as failures.
 */
export function createJsonWebhookNotifier(
  url: string,
  options: JsonWebhookOptions = {},
): (approval: ApprovalView, signal: AbortSignal) => Promise<void> {
  const target = assertSafeWebhookUrl(url);
  return (approval, signal) =>
    postJsonWebhook(target, options.format ? options.format(approval) : presentApproval(approval), signal, options.headers);
}
