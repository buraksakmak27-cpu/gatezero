/**
 * Agent-to-Agent (A2A) gateway: A2A JSON-RPC 2.0 traffic from a local agent
 * to its peers goes through the same enforcement as MCP tool calls.
 *
 * Pipeline for every task (fail-closed at every step):
 *   1. JSON-RPC validation, deterministic authorization (peer, method,
 *      skill, session taint) - `authorizeA2A`;
 *   2. Agent Card verification: fetched, screened for hidden instructions,
 *      digest compared in constant time with the pin
 *      (A2A_CARD_UNVERIFIED / A2A_CARD_POISONED / A2A_CARD_DRIFT, audited
 *      as a2a_integrity); the requested skill must be on the card;
 *   3. spend: per-peer cap in integer cents + the policy's budget ledger;
 *   4. human approval (require_approval), bound to sha256(canonical params);
 *   5. audit BEFORE dispatch (a write failure denies), broker credential and
 *      static secret headers, signed X-GateZero-Taint header;
 *   6. dispatch (no redirects, bounded time and size), taint the session if
 *      the peer is untrusted (and revoke its cached broker tokens), scrub the
 *      response, audit the result and sign an ActionReceipt
 *      (X-GateZero-Receipt response header).
 *
 * The local agent addresses a peer as `POST /a2a/<peerId>` (JSON-RPC body);
 * `GET /a2a/<peerId>/.well-known/agent.json` returns the VERIFIED card.
 */
import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { z } from "zod";
import type { ApprovalStore } from "../approval/store.js";
import type { AuditEvent } from "../audit/entry.js";
import { DETECTOR_NAMES, type DetectorName } from "../audit/detectors.js";
import { createRedactor, type RedactionConfig } from "../audit/redactor.js";
import type { SigningKey } from "../audit/signing.js";
import { BrokerError, type CredentialBroker } from "../broker/index.js";
import type { BudgetLedger } from "../budget/ledger.js";
import { resolveCredentials, SecretResolutionError, type ResolvedSecrets, type SecretResolverOptions } from "../config/secrets.js";
import { SessionTaint } from "../ifc/session.js";
import type { LoadedPolicy } from "../policy/loader.js";
import type { A2APeer } from "../policy/schema.js";
import type { CredentialSource } from "../config/secrets.js";
import { DynamicSecrets, createResponseScrubber, type Scrubber } from "../proxy/scrub.js";
import { issueActionReceipt, receiptHash } from "../receipts/receipt.js";
import { fetchAgentCard, readBounded, verifyAgentCard, type AgentCard, type CardFailureCode } from "./card.js";
import { A2A_DISPATCH_METHODS, authorizeA2A, extractCostCents, extractSkill } from "./policy.js";
import { createTaintHeader, RECEIPT_HEADER, TAINT_HEADER } from "./taint.js";

export const MAX_A2A_REQUEST_BYTES = 1024 * 1024;
export const MAX_A2A_RESPONSE_BYTES = 4 * 1024 * 1024;
/** JSON-RPC error code of a GateZero denial (implementation-defined server error range). */
export const A2A_DENIED_ERROR = -32010;
export const A2A_PEER_ERROR = -32011;
export const SESSION_HEADER = "x-gatezero-session";
export const APPROVAL_HEADER = "x-gatezero-approval";

const JsonRpcRequestSchema = z.looseObject({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.string().max(256), z.number(), z.null()]),
  method: z.string().min(1).max(128),
  params: z.record(z.string(), z.unknown()).default({}),
});

export interface AuditSinkLike {
  log(event: AuditEvent): Promise<unknown>;
  readonly signer?: SigningKey | undefined;
}

export interface A2AGatewayOptions {
  readonly loaded: LoadedPolicy;
  readonly audit: AuditSinkLike;
  readonly approvals: ApprovalStore;
  /** Signs ActionReceipts and X-GateZero-Taint (default: the audit sink's signer). */
  readonly signer?: SigningKey | undefined;
  readonly broker?: CredentialBroker | undefined;
  readonly ledger?: BudgetLedger | undefined;
  /** Resolved static peer header secrets, keyed `<peerId>:<Header-Name>` (see resolvePeerSecrets). */
  readonly peerSecrets?: ResolvedSecrets;
  readonly redaction?: RedactionConfig;
  readonly fetch?: typeof fetch;
  readonly now?: () => Date;
  readonly timeoutMs?: number;
  /** How long a verified Agent Card is trusted before it is fetched again (default 60 s; 0 = every task). */
  readonly cardCacheMs?: number;
  readonly log?: (message: string) => void;
}

export interface A2ACallContext {
  readonly session?: SessionTaint;
  /** A granted approval to consume for this exact task. */
  readonly approvalId?: string | undefined;
}

export interface A2AResult {
  readonly status: number;
  readonly body: unknown;
  readonly headers: Record<string, string>;
}

interface CachedCard {
  readonly card: AgentCard;
  readonly digest: string;
  readonly at: number;
}

/** Resolve every peer's secret header references (fail-closed: all or nothing). */
export async function resolvePeerSecrets(loaded: LoadedPolicy, options: SecretResolverOptions = {}): Promise<ResolvedSecrets> {
  const refs: Record<string, CredentialSource> = {};
  for (const [peerId, peer] of Object.entries(loaded.policy.a2a?.peers ?? {})) {
    for (const [name, ref] of Object.entries(peer.headers)) {
      refs[`${peerId}:${name}`] = ref.from === "env" ? { from: "env", key: ref.key } : ref.from === "file" ? { from: "file", path: ref.path } : { from: "vault", name: ref.name };
    }
  }
  const secrets = await resolveCredentials(refs, options);
  const unsafe = Object.keys(secrets).filter((k) => !/^[\t -~]*$/.test(secrets[k] ?? ""));
  if (unsafe.length > 0) {
    throw new SecretResolutionError(unsafe.map((credential) => ({ credential, code: "HEADER_UNSAFE" as const, message: "secret contains characters not allowed in an HTTP header" })));
  }
  return secrets;
}

export class A2AGateway {
  readonly #o: A2AGatewayOptions;
  readonly #now: () => Date;
  readonly #scrub: Scrubber;
  readonly #redact: (value: unknown) => unknown;
  readonly #cards = new Map<string, CachedCard>();
  readonly #cardInflight = new Map<string, Promise<CachedCard | { code: CardFailureCode; reason: string }>>();
  readonly #sessions = new Map<string, SessionTaint>();
  readonly #defaultSession = new SessionTaint();

  constructor(options: A2AGatewayOptions) {
    this.#o = options;
    this.#now = options.now ?? (() => new Date());
    const redaction = options.redaction ?? { keys: [], detectors: [...DETECTOR_NAMES] };
    this.#redact = createRedactor(redaction);
    const dynamic = options.broker?.dynamicSecrets ?? new DynamicSecrets();
    this.#scrub = createResponseScrubber(options.peerSecrets ?? {}, redaction.detectors as readonly DetectorName[], dynamic);
  }

  /** Configured peers (read-only view of the policy). */
  get peers(): Readonly<Record<string, A2APeer>> {
    return this.#o.loaded.policy.a2a?.peers ?? {};
  }

  /** Session state by id (one per `X-GateZero-Session`); shareable with an MCP Gateway in-process. */
  session(id: string | undefined): SessionTaint {
    if (id === undefined) return this.#defaultSession;
    let s = this.#sessions.get(id);
    if (s === undefined) {
      if (this.#sessions.size >= 10_000) this.#sessions.delete(this.#sessions.keys().next().value ?? "");
      s = new SessionTaint();
      this.#sessions.set(id, s);
    }
    return s;
  }

  #log(message: string): void {
    this.#o.log?.(message);
  }

  async #audit(event: Omit<AuditEvent, "policyHash" | "requestId"> & { requestId: string }): Promise<{ seq: number; entryHash: string } | undefined> {
    const written = await this.#o.audit.log({ ...event, policyHash: this.#o.loaded.policyHash } as AuditEvent);
    if (typeof written === "object" && written !== null && "seq" in written && "entryHash" in written) {
      const w = written as { seq: unknown; entryHash: unknown };
      if (typeof w.seq === "number" && typeof w.entryHash === "string") return { seq: w.seq, entryHash: w.entryHash };
    }
    return undefined;
  }

  /** Verified Agent Card of a peer (cached; single-flight). */
  async verifiedCard(peerId: string, peer: A2APeer): Promise<CachedCard | { code: CardFailureCode; reason: string }> {
    const ttl = this.#o.cardCacheMs ?? 60_000;
    const cached = this.#cards.get(peerId);
    if (cached !== undefined && this.#now().getTime() - cached.at < ttl) return cached;
    const inflight = this.#cardInflight.get(peerId);
    if (inflight !== undefined) return inflight;
    const work = (async () => {
      let raw: unknown;
      try {
        raw = await fetchAgentCard(peer.url, { ...(this.#o.fetch !== undefined ? { fetch: this.#o.fetch } : {}), timeoutMs: this.#o.timeoutMs ?? 10_000 });
      } catch (err: unknown) {
        this.#cards.delete(peerId);
        return { code: "A2A_CARD_UNVERIFIED" as const, reason: `A2A_CARD_UNVERIFIED: Agent Card could not be fetched (${this.#scrub.text(err instanceof Error ? err.message : String(err)).slice(0, 200)})` };
      }
      const v = verifyAgentCard(raw, peer.card_pin);
      if (!v.ok) {
        this.#cards.delete(peerId);
        return { code: v.code, reason: `${v.code}: ${v.reason}`.slice(0, 1000) };
      }
      const entry = { card: v.card, digest: v.digest, at: this.#now().getTime() };
      this.#cards.set(peerId, entry);
      return entry;
    })();
    this.#cardInflight.set(peerId, work);
    try {
      return await work;
    } finally {
      this.#cardInflight.delete(peerId);
    }
  }

  /** Handle one JSON-RPC request addressed to `peerId`. Never throws. */
  async handle(peerId: string, body: unknown, ctx: A2ACallContext = {}): Promise<A2AResult> {
    const requestId = randomUUID();
    const session = ctx.session ?? this.#defaultSession;
    const parsed = JsonRpcRequestSchema.safeParse(body);
    const id = parsed.success ? parsed.data.id : null;
    const deny = (code: string, reason: string, extra: Record<string, unknown> = {}): A2AResult => ({
      status: 200,
      body: { jsonrpc: "2.0", id, error: { code: A2A_DENIED_ERROR, message: reason.slice(0, 1000), data: { gatezero: { code, requestId, ...extra } } } },
      headers: {},
    });
    try {
      return await this.#handle(peerId, parsed, requestId, session, ctx, deny);
    } catch (err: unknown) {
      const message = `Gateway error (fail-closed): ${this.#scrub.text(err instanceof Error ? err.message : String(err)).slice(0, 300)}`;
      this.#log(message);
      try {
        await this.#audit({ eventType: "gateway_error", requestId, server: peerId.slice(0, 256), tool: "", effect: "deny", reason: message, arguments: {} });
      } catch {
        /* the denial below stands either way */
      }
      return deny("GATEWAY_ERROR", message);
    }
  }

  async #handle(
    peerId: string,
    parsed: ReturnType<typeof JsonRpcRequestSchema.safeParse>,
    requestId: string,
    session: SessionTaint,
    ctx: A2ACallContext,
    deny: (code: string, reason: string, extra?: Record<string, unknown>) => A2AResult,
  ): Promise<A2AResult> {
    const peerConfig = this.#o.loaded.policy.a2a?.peers;
    const trust = peerConfig !== undefined && Object.hasOwn(peerConfig, peerId) ? (peerConfig[peerId]?.trust ?? "untrusted") : "untrusted";
    const server = peerId.slice(0, 64) || "unknown";
    if (!parsed.success) {
      await this.#audit({ eventType: "a2a_task", requestId, server, tool: "", effect: "deny", reason: "A2A_INVALID_REQUEST: not a JSON-RPC 2.0 request", arguments: {}, a2a: { peer: server, method: "invalid", trust, code: "A2A_INVALID_REQUEST" } });
      return deny("A2A_INVALID_REQUEST", "A2A_INVALID_REQUEST: not a JSON-RPC 2.0 request");
    }
    const rpc = parsed.data;
    const params = rpc.params;
    const skill = extractSkill(params);
    const tool = `a2a/${rpc.method}${skill !== undefined ? `/${skill}` : ""}`.slice(0, 256);
    const a2aBase = { peer: server, method: rpc.method.slice(0, 64), ...(skill !== undefined ? { skill } : {}), trust };
    const ifc = (): Pick<AuditEvent, "integrity" | "taintSources"> => {
      const snap = session.snapshot();
      return snap.integrity === "untrusted" ? { integrity: snap.integrity, taintSources: [...snap.taintSources] } : { integrity: snap.integrity };
    };
    const auditDeny = async (code: string, reason: string, eventType: "a2a_task" | "a2a_integrity" = "a2a_task", cardDigest?: string): Promise<A2AResult> => {
      await this.#audit({
        eventType,
        requestId,
        server,
        tool,
        effect: "deny",
        matchedRuleId: `a2a:${server}`,
        reason,
        arguments: params,
        ...ifc(),
        a2a: { ...a2aBase, code, ...(cardDigest !== undefined ? { cardDigest } : {}) },
      });
      return deny(code, reason);
    };

    // 1. Deterministic authorization.
    const decision = authorizeA2A(this.#o.loaded.policy.a2a, { peerId, method: rpc.method, skill }, { integrity: session.snapshot().integrity });
    if (decision.effect === "deny") return auditDeny(decision.code, decision.reason);
    const peer = decision.peer;

    // 2. Agent Card: pin + poisoning, and the skill must be on it.
    const card = await this.verifiedCard(peerId, peer);
    if ("code" in card) return auditDeny(card.code, card.reason, "a2a_integrity");
    if (A2A_DISPATCH_METHODS.has(rpc.method) && skill !== undefined && !card.card.skills.some((s) => s.id === skill)) {
      return auditDeny("A2A_SKILL_DENIED", `A2A_SKILL_DENIED: the verified Agent Card of "${peerId}" has no skill "${skill}"`, "a2a_task", card.digest);
    }

    // 3. Spend: per-peer cap, then the budget ledger.
    const cost = extractCostCents(params);
    if (cost === null) return auditDeny("A2A_SPEND_DENIED", "A2A_SPEND_DENIED: metadata.cost_cents must be a non-negative integer (fail-closed)");
    if (peer.max_cost_cents !== undefined && A2A_DISPATCH_METHODS.has(rpc.method)) {
      if (cost === undefined) return auditDeny("A2A_SPEND_DENIED", `A2A_SPEND_DENIED: peer "${peerId}" has max_cost_cents; the task must declare metadata.cost_cents (fail-closed)`);
      if (cost > peer.max_cost_cents) return auditDeny("EXCEEDS_PER_CALL_CAP", `A2A_SPEND_DENIED (EXCEEDS_PER_CALL_CAP): ${cost} cents exceeds max_cost_cents ${peer.max_cost_cents} of peer "${peerId}"`);
    }
    const ledger = this.#o.ledger;
    let reservationId: string | undefined;
    let requiresApproval = decision.effect === "require_approval";
    const spend = cost !== undefined && cost > 0 && ledger !== undefined ? { amountMinor: cost, currency: ledger.status().currency } : undefined;
    try {
      if (spend !== undefined && ledger !== undefined) {
        const reserved = ledger.reserve({ requestId, tool, amountMinor: spend.amountMinor });
        if (!reserved.ok) return await auditDeny(reserved.code, `Budget denied (${reserved.code}): ${reserved.reason}`);
        reservationId = reserved.reservationId;
        requiresApproval ||= reserved.requiresApproval;
      }

      // 4. Human approval bound to the canonical params.
      const approvalServer = `a2a:${server}`;
      let approval: { approvalId: string; approverId: string; approvedAt: string; argsHash: string } | undefined;
      if (requiresApproval) {
        if (ctx.approvalId === undefined) {
          const view = this.#o.approvals.createRequest({
            server: approvalServer,
            tool: rpc.method,
            arguments: params,
            redactedArguments: this.#redact(params),
            ttlSeconds: peer.approval_ttl_seconds,
            reason: decision.reason,
            ruleId: decision.ruleId,
            ...(spend !== undefined ? { spend } : {}),
          });
          await this.#audit({ eventType: "approval_requested", requestId, server, tool, effect: "require_approval", matchedRuleId: decision.ruleId, reason: decision.reason, arguments: params, ...ifc(), a2a: { ...a2aBase, cardDigest: card.digest } });
          return deny("A2A_APPROVAL_REQUIRED", `A2A_APPROVAL_REQUIRED: approve ${view.approvalId}, then resend the same task with ${APPROVAL_HEADER}: ${view.approvalId}`, { approvalId: view.approvalId, expiresAt: new Date(view.expiresAt).toISOString() });
        }
        const consumed = this.#o.approvals.consumeApproval(ctx.approvalId, { server: approvalServer, tool: rpc.method, arguments: params });
        if (!consumed.ok) return await auditDeny("A2A_APPROVAL_INVALID", `A2A_APPROVAL_INVALID (${consumed.code}): ${consumed.reason}`);
        const d = consumed.approval.decision;
        approval = { approvalId: consumed.approval.approvalId, approverId: d?.approverId ?? "unknown", approvedAt: new Date(d?.decidedAt ?? this.#now().getTime()).toISOString(), argsHash: consumed.approval.argsHash };
      }

      // 5. Credentials and the taint header (only after authorization).
      const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json" };
      for (const [name, ref] of Object.entries(peer.headers)) {
        const secret = this.#o.peerSecrets?.[`${peerId}:${name}`];
        if (secret === undefined) return await auditDeny("A2A_CREDENTIAL_UNAVAILABLE", `A2A_CREDENTIAL_UNAVAILABLE: secret header ${name} of peer "${peerId}" was not resolved (fail-closed)`);
        headers[name] = `${ref.prefix ?? ""}${secret}`;
      }
      let brokerAudit: AuditEvent["broker"];
      if (peer.broker_auth !== undefined) {
        const broker = this.#o.broker;
        if (broker === undefined) return await auditDeny("BROKER_NOT_CONFIGURED", "BROKER_NOT_CONFIGURED: peer needs broker_auth but no credential broker is configured");
        try {
          const grant = await broker.acquire(peer.broker_auth, { session, subject: `a2a:${peerId}` });
          headers[peer.broker_auth.name ?? "Authorization"] = `${peer.broker_auth.prefix ?? "Bearer "}${grant.credential}`;
          brokerAudit = { provider: grant.provider, kind: grant.kind, tokenHash: grant.tokenHash, scopes: [...grant.scopes], ...(grant.ttlSeconds !== undefined ? { ttlSeconds: grant.ttlSeconds } : {}), cached: !grant.minted, singleUse: grant.singleUse, injectAs: "header" };
        } catch (err: unknown) {
          const code = err instanceof BrokerError ? err.code : "BROKER_TOKEN_UNAVAILABLE";
          return await auditDeny(code, err instanceof BrokerError ? err.message : `BROKER_TOKEN_UNAVAILABLE: ${String(err)}`.slice(0, 300));
        }
      }
      const signer = this.#o.signer ?? this.#o.audit.signer;
      if (signer !== undefined) headers[TAINT_HEADER] = createTaintHeader(session.snapshot(), { peer: server, requestId: requestId.replace(/-/g, ""), now: this.#now() }, signer);

      // Audit BEFORE dispatch: if this write fails, nothing is sent.
      await this.#audit({
        eventType: "a2a_task",
        requestId,
        server,
        tool,
        effect: decision.effect,
        matchedRuleId: decision.ruleId,
        reason: `${decision.reason} (dispatching)`,
        arguments: params,
        ...ifc(),
        ...(spend !== undefined ? { spend } : {}),
        ...(brokerAudit !== undefined ? { broker: brokerAudit } : {}),
        a2a: { ...a2aBase, cardDigest: card.digest },
      });

      // 6. Dispatch.
      let responseBody: unknown;
      let peerFailed = false;
      try {
        const response = await (this.#o.fetch ?? fetch)(peer.url, {
          method: "POST",
          headers,
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, method: rpc.method, params }),
          redirect: "error",
          signal: AbortSignal.timeout(this.#o.timeoutMs ?? 30_000),
        });
        const text = await readBounded(response, MAX_A2A_RESPONSE_BYTES);
        try {
          responseBody = JSON.parse(text) as unknown;
        } catch {
          throw new Error(`peer returned HTTP ${response.status} with a non-JSON body`);
        }
        if (typeof responseBody !== "object" || responseBody === null || Array.isArray(responseBody)) throw new Error("peer returned a non-object JSON-RPC response");
      } catch (err: unknown) {
        peerFailed = true;
        responseBody = { jsonrpc: "2.0", id: rpc.id, error: { code: A2A_PEER_ERROR, message: `A2A peer unavailable: ${this.#scrub.text(err instanceof Error ? err.message : String(err)).slice(0, 300)}` } };
      }

      // Cross-agent taint: whatever an untrusted peer returned is untrusted data.
      if (peer.trust === "untrusted") {
        const wasTrusted = session.snapshot().integrity === "trusted";
        session.taint({ tool: `${rpc.method}${skill !== undefined ? `:${skill}` : ""}`.slice(0, 256), server: `a2a:${server}`, requestId, labels: peer.taint_labels ?? ["a2a-untrusted-peer"], timestamp: this.#now().toISOString() });
        if (wasTrusted && this.#o.broker !== undefined) {
          for (const revoked of this.#o.broker.revokeSession(session)) {
            await this.#audit({ eventType: "broker_taint_revoked", requestId, server, tool, reason: `Session tainted by A2A peer "${peerId}": cached ${revoked.provider} token revoked`, arguments: {}, ...ifc(), broker: { provider: revoked.provider, kind: "oauth2", tokenHash: revoked.tokenHash, scopes: [...revoked.scopes] } });
          }
        }
      }

      // Scrub (static peer secrets -> [REDACTED:credential], broker tokens, detector matches), keep the caller's id.
      const scrubbed = this.#scrub(responseBody);
      const out = typeof scrubbed === "object" && scrubbed !== null ? { ...(scrubbed as Record<string, unknown>), jsonrpc: "2.0", id: rpc.id } : scrubbed;
      const isError = peerFailed || (typeof out === "object" && out !== null && "error" in out);

      if (reservationId !== undefined && ledger !== undefined) {
        if (isError) ledger.release(reservationId);
        else ledger.commit(reservationId);
        reservationId = undefined;
      }

      const link = await this.#audit({
        eventType: "execution_result",
        requestId,
        server,
        tool,
        effect: decision.effect,
        matchedRuleId: decision.ruleId,
        reason: isError ? "A2A task returned an error" : "A2A task completed",
        arguments: params,
        ...ifc(),
        ...(spend !== undefined ? { spend } : {}),
        a2a: { ...a2aBase, cardDigest: card.digest, ...(peerFailed ? { code: "A2A_PEER_UNAVAILABLE" } : {}) },
      });

      const responseHeaders: Record<string, string> = {};
      if (signer !== undefined && link !== undefined) {
        try {
          const receipt = issueActionReceipt(
            {
              receiptId: randomUUID(),
              requestId,
              issuedAt: this.#now().toISOString(),
              server,
              tool,
              argsHash: receiptHash(params),
              resultHash: receiptHash(out),
              isError,
              policyHash: this.#o.loaded.policyHash,
              matchedRuleId: decision.ruleId,
              effect: decision.effect,
              ...(approval !== undefined ? { approval } : {}),
              ...(spend !== undefined && !isError ? { spend } : {}),
              ...ifc(),
              reversibility: "irreversible",
              auditSeq: link.seq,
              auditEntryHash: link.entryHash,
            },
            signer,
          );
          responseHeaders[RECEIPT_HEADER] = Buffer.from(JSON.stringify(receipt), "utf8").toString("base64url");
        } catch (err: unknown) {
          this.#log(`could not issue an A2A receipt for ${requestId}: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
      return { status: 200, body: out, headers: responseHeaders };
    } finally {
      if (reservationId !== undefined && ledger !== undefined) ledger.release(reservationId);
    }
  }
}

// ---------------------------------------------------------------------------
// HTTP front end
// ---------------------------------------------------------------------------

export interface A2AServerOptions {
  readonly gateway: A2AGateway;
  readonly port?: number;
  readonly host?: string;
}

export interface A2AServer {
  readonly url: string;
  readonly port: number;
  close(): Promise<void>;
}

const ROUTE = /^\/a2a\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})(\/\.well-known\/agent\.json)?$/;

async function readBody(req: IncomingMessage, max: number): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > max) throw new Error("request body too large");
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers });
  res.end(text);
}

/** Start the A2A HTTP gateway (default 127.0.0.1, ephemeral port). */
export async function startA2AServer(options: A2AServerOptions): Promise<A2AServer> {
  const { gateway } = options;
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const path = new URL(req.url ?? "/", "http://localhost").pathname;
    const match = ROUTE.exec(path);
    if (match === null) return send(res, 404, { error: "not found: use POST /a2a/<peerId>" });
    const peerId = match[1] ?? "";
    if (match[2] !== undefined) {
      if (req.method !== "GET") return send(res, 405, { error: "method not allowed" });
      return send(res, ...(await cardResponse(gateway, peerId)));
    }
    if (req.method !== "POST") return send(res, 405, { error: "method not allowed" });
    let body: unknown;
    try {
      body = JSON.parse(await readBody(req, MAX_A2A_REQUEST_BYTES));
    } catch {
      return send(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
    }
    const sessionId = header(req, SESSION_HEADER);
    const approvalId = header(req, APPROVAL_HEADER);
    const result = await gateway.handle(peerId, body, { session: gateway.session(sessionId), approvalId });
    send(res, result.status, result.body, result.headers);
  };
  const server: Server = createServer((req, res) => {
    handler(req, res).catch(() => {
      if (!res.headersSent) send(res, 500, { error: "internal error (fail-closed)" });
      else res.end();
    });
  });
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, options.host ?? "127.0.0.1", () => resolveListen());
  });
  const { port } = server.address() as AddressInfo;
  const host = options.host ?? "127.0.0.1";
  return {
    url: `http://${host.includes(":") ? `[${host}]` : host}:${port}`,
    port,
    close: () =>
      new Promise<void>((resolveClose) => {
        server.closeAllConnections();
        server.close(() => resolveClose());
      }),
  };
}

function header(req: IncomingMessage, name: string): string | undefined {
  const v = req.headers[name];
  const value = Array.isArray(v) ? v[0] : v;
  return value !== undefined && /^[A-Za-z0-9_.:-]{1,128}$/.test(value) ? value : undefined;
}

async function cardResponse(gateway: A2AGateway, peerId: string): Promise<[number, unknown]> {
  const peers = gateway.peers;
  const peer = Object.hasOwn(peers, peerId) ? peers[peerId] : undefined;
  if (peer === undefined) return [404, { error: "A2A_PEER_DENIED: unknown peer" }];
  const card = await gateway.verifiedCard(peerId, peer);
  if ("code" in card) return [502, { error: card.reason }];
  return [200, card.card];
}
