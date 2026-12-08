/**
 * Counterparty verifier: what a merchant / SaaS API / remote MCP server runs
 * to decide whether an incoming AI agent request is genuine.
 *
 *   const verifier = createGateZeroVerifier({ registry, server: "cloudbank" });
 *   const { result } = await verifyNodeHttpRequest(verifier, req, { origin, tool: "charge" });
 *   if (!result.ok) return rejectUnverified(res, result);
 *
 * Checks, in this order (the first failure wins, nothing is "best-effort"):
 *   1. the X-GateZero-Proof header parses (size-capped, strict schema)     -> 401
 *   2. the issuer is trusted; its root key / no chain token is revoked      -> 401
 *   3. the delegation chain verifies against the issuer's ACTIVE root keys
 *      and covers (server, tool)                                            -> 401 (403 if only the scope is wrong)
 *   4. Proof-of-Possession: the leaf key signed THIS method + target + body,
 *      the timestamp is fresh, and the nonce was never seen                 -> 401
 *   5. the spend mandates on the chain cover the transaction (if priced)    -> 403
 *
 * Pure apart from the registry lookup and the in-memory replay cache.
 */

import { timingSafeEqual, verify } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { loadPublicKey } from "../audit/signing.js";
import { hashToken } from "../delegation/token.js";
import { verifyDelegationChain, type DelegationMandate } from "../delegation/verifier.js";
import { PROOF_HEADER, hashBody, normalizeTarget, parseAgentProofHeader, popSigningInput } from "./envelope.js";
import type { TrustRegistry } from "./registry.js";

export type VerifyFailureCode =
  | "MISSING_PROOF"
  | "INVALID_PROOF"
  | "UNKNOWN_ISSUER"
  | "ISSUER_UNAVAILABLE"
  | "KEY_REVOKED"
  | "TOKEN_REVOKED"
  | "INVALID_DELEGATION"
  | "SCOPE_DENIED"
  | "POP_INVALID_SIGNATURE"
  | "POP_MISMATCH"
  | "POP_STALE"
  | "REPLAY_DETECTED"
  | "REPLAY_CACHE_FULL"
  | "INVALID_SPEND_REQUEST"
  | "SPEND_MANDATE_MISSING"
  | "SPEND_MANDATE_EXCEEDED";

export interface VerifiedAgentIdentity {
  readonly issuerDomain: string;
  readonly rootPrincipal: string;
  /** The leaf agent (subject of the last token). */
  readonly agent: string;
  readonly chainPath: readonly string[];
  readonly depth: number;
  /** Effective (tightest) spend mandate along the chain, if any. */
  readonly budget?: { readonly currency: string; readonly maxPerCallMinor: number; readonly maxTotalMinor: number };
  /** Root key that minted the chain. */
  readonly keyId: string;
  readonly nonce: string;
}

export type VerifyRequestResult =
  | { readonly ok: true; readonly identity: VerifiedAgentIdentity }
  | { readonly ok: false; readonly statusCode: 401 | 403; readonly code: VerifyFailureCode; readonly reason: string };

export interface VerifyRequestInput {
  /** The X-GateZero-Proof header value. */
  readonly header: string | undefined;
  readonly method: string;
  /** Absolute URL as the counterparty serves it (e.g. https://api.cloudbank.example/v1/charge). */
  readonly target: string;
  /** Raw request body bytes, exactly as received. */
  readonly body?: string | Uint8Array;
  /** Tool / operation name the delegation scope must cover. */
  readonly tool: string;
  /** Price of this request (integer minor units) + its currency: checks the spend mandates. */
  readonly amountMinor?: number | undefined;
  readonly currency?: string | undefined;
}

export interface GateZeroVerifierOptions {
  readonly registry: TrustRegistry;
  /** Service id the delegation scope's `servers` must cover. */
  readonly server: string;
  /** Freshness window for the PoP timestamp, in both directions. Default 60 s, max 600. */
  readonly maxPopAgeSeconds?: number;
  /** Replay-cache bound. When full of unexpired nonces, requests are refused (fail-closed). Default 100 000. */
  readonly maxNonces?: number;
  /**
   * A priced request (amountMinor given) from a chain with NO spend mandate is
   * refused by default (SPEND_MANDATE_MISSING). Set true to accept it.
   */
  readonly allowUnbudgetedSpend?: boolean;
  readonly clock?: () => Date;
}

export interface GateZeroVerifier {
  verifyRequest(input: VerifyRequestInput): Promise<VerifyRequestResult>;
  /** Number of nonces currently remembered (for monitoring). */
  readonly replayCacheSize: number;
}

const CURRENCY = /^[A-Z]{3}$/;
const fail = (statusCode: 401 | 403, code: VerifyFailureCode, reason: string): VerifyRequestResult => ({ ok: false, statusCode, code, reason });

export function createGateZeroVerifier(options: GateZeroVerifierOptions): GateZeroVerifier {
  const maxAge = options.maxPopAgeSeconds ?? 60;
  if (!Number.isInteger(maxAge) || maxAge < 1 || maxAge > 600) throw new RangeError("maxPopAgeSeconds must be an integer in [1, 600]");
  const maxNonces = options.maxNonces ?? 100_000;
  if (!Number.isInteger(maxNonces) || maxNonces < 1) throw new RangeError("maxNonces must be a positive integer");
  if (typeof options.server !== "string" || options.server.length === 0) throw new TypeError("server is required");
  const clock = options.clock ?? (() => new Date());

  /** key -> expiry (ms). Insertion order == expiry order (constant TTL), so pruning stops at the first live entry. */
  const nonces = new Map<string, number>();
  const prune = (nowMs: number) => {
    for (const [key, expiresAt] of nonces) {
      if (expiresAt > nowMs) break;
      nonces.delete(key);
    }
  };

  async function verifyRequest(input: VerifyRequestInput): Promise<VerifyRequestResult> {
    try {
      // 1. Parse.
      if (input.header === undefined || input.header === "") return fail(401, "MISSING_PROOF", "missing X-GateZero-Proof header");
      const parsed = parseAgentProofHeader(input.header);
      if (!parsed.ok) return fail(401, "INVALID_PROOF", parsed.reason);
      const { issuerDomain, delegationChain: chain, pop } = parsed.envelope;
      const root = chain[0];
      const leaf = chain[chain.length - 1];
      if (root === undefined || leaf === undefined) return fail(401, "INVALID_PROOF", "empty delegation chain");

      // 2. Issuer + revocation.
      const resolved = await options.registry.resolve(issuerDomain);
      if (!resolved.ok) return fail(401, resolved.code, resolved.reason);
      const issuer = resolved.issuer;
      if (issuer.revokedKeyIds.has(root.keyId)) return fail(401, "KEY_REVOKED", `root key ${root.keyId} of ${issuerDomain} has been revoked`);
      const revokedToken = chain.find((t) => issuer.revokedTokenIds.has(t.id));
      if (revokedToken !== undefined) return fail(401, "TOKEN_REVOKED", `delegation token ${revokedToken.id} has been revoked by ${issuerDomain}`);

      // Time is read once AFTER the only await, so every check below sees the same instant.
      const now = clock();
      const nowMs = now.getTime();
      if (!Number.isFinite(nowMs)) return fail(401, "INVALID_PROOF", "verifier clock is invalid");

      // 3. Delegation chain against the issuer's ACTIVE root keys only.
      const chainResult = verifyDelegationChain(chain, { trustedRootKeys: issuer.activeKeys, server: options.server, tool: input.tool, now });
      if (!chainResult.ok) {
        return fail(chainResult.code === "SCOPE_DENIED" ? 403 : 401, chainResult.code === "SCOPE_DENIED" ? "SCOPE_DENIED" : "INVALID_DELEGATION", chainResult.reason);
      }

      // 4. Proof-of-Possession.
      const { signature, ...unsigned } = pop;
      const leafKey = loadPublicKey(leaf.subjectPublicKeyPem);
      const sigBytes = Buffer.from(signature, "base64url");
      if (sigBytes.length !== 64 || !verify(null, popSigningInput(unsigned, hashToken(leaf)), leafKey.publicKey, sigBytes)) {
        return fail(401, "POP_INVALID_SIGNATURE", "the proof is not signed by the leaf agent's key");
      }
      if (pop.method !== input.method.toUpperCase()) return fail(401, "POP_MISMATCH", "the proof was made for a different HTTP method");
      const target = normalizeTarget(input.target);
      if (target === null || pop.target !== target) return fail(401, "POP_MISMATCH", "the proof was made for a different URL");
      if (!timingSafeEqual(Buffer.from(pop.bodyHash, "utf8"), Buffer.from(hashBody(input.body), "utf8"))) {
        return fail(401, "POP_MISMATCH", "the request body does not match the proof");
      }
      const skewMs = pop.timestamp * 1000 - nowMs;
      if (Math.abs(skewMs) > maxAge * 1000) return fail(401, "POP_STALE", `the proof timestamp is outside the ±${maxAge}s window`);

      // Replay: check-and-insert with no await in between.
      prune(nowMs);
      const nonceKey = `${issuerDomain}\n${hashToken(leaf)}\n${pop.nonce}`;
      if (nonces.has(nonceKey)) return fail(401, "REPLAY_DETECTED", "this proof has already been used");
      if (nonces.size >= maxNonces) return fail(401, "REPLAY_CACHE_FULL", "replay cache is full; refusing (fail-closed)");
      // Remember for as long as the timestamp could still pass the window.
      nonces.set(nonceKey, nowMs + 2 * maxAge * 1000 + 1000);

      // 5. Spend mandates.
      const spend = checkSpend(input, chainResult.mandates, options.allowUnbudgetedSpend === true);
      if (spend !== null) return spend;

      const budget = effectiveBudget(chainResult.mandates);
      return {
        ok: true,
        identity: Object.freeze({
          issuerDomain,
          rootPrincipal: chainResult.rootPrincipal,
          agent: chainResult.subject,
          chainPath: chainResult.chainPath,
          depth: chainResult.depth,
          ...(budget !== undefined ? { budget } : {}),
          keyId: root.keyId,
          nonce: pop.nonce,
        }),
      };
    } catch {
      // Fail-closed: any unexpected error is a refusal.
      return fail(401, "INVALID_PROOF", "the agent proof could not be verified");
    }
  }

  return {
    verifyRequest,
    get replayCacheSize() {
      return nonces.size;
    },
  };
}

function checkSpend(input: VerifyRequestInput, mandates: readonly DelegationMandate[], allowUnbudgeted: boolean): VerifyRequestResult | null {
  if (input.amountMinor === undefined && input.currency === undefined) return null;
  const { amountMinor, currency } = input;
  if (amountMinor === undefined || currency === undefined || !Number.isSafeInteger(amountMinor) || amountMinor < 0 || !CURRENCY.test(currency)) {
    return fail(403, "INVALID_SPEND_REQUEST", "amountMinor (non-negative safe integer) and currency (ISO 4217) must be given together");
  }
  if (mandates.length === 0) {
    return allowUnbudgeted ? null : fail(403, "SPEND_MANDATE_MISSING", "the delegation chain carries no spend mandate");
  }
  for (const m of mandates) {
    if (m.currency !== currency) return fail(403, "SPEND_MANDATE_EXCEEDED", `spend mandate of token ${m.tokenId} is in ${m.currency}, not ${currency}`);
    if (amountMinor > m.maxPerCallMinor) {
      return fail(403, "SPEND_MANDATE_EXCEEDED", `${amountMinor} exceeds the per-call mandate of ${m.maxPerCallMinor} (token ${m.tokenId})`);
    }
    if (amountMinor > m.maxTotalMinor) {
      return fail(403, "SPEND_MANDATE_EXCEEDED", `${amountMinor} exceeds the total mandate of ${m.maxTotalMinor} (token ${m.tokenId})`);
    }
  }
  return null;
}

function effectiveBudget(mandates: readonly DelegationMandate[]): VerifiedAgentIdentity["budget"] {
  const first = mandates[0];
  if (first === undefined) return undefined;
  return Object.freeze({
    currency: first.currency,
    maxPerCallMinor: Math.min(...mandates.map((m) => m.maxPerCallMinor)),
    maxTotalMinor: Math.min(...mandates.map((m) => m.maxTotalMinor)),
  });
}

// ---------------------------------------------------------------------------
// node:http / Express / Fastify helper
// ---------------------------------------------------------------------------

export interface VerifyNodeHttpOptions {
  /** Public origin of this service as agents address it, e.g. "https://api.cloudbank.example". Never taken from Host. */
  readonly origin: string;
  readonly tool: string;
  /**
   * The raw body, if a framework already consumed the stream (e.g. Express
   * `express.raw()`). Otherwise the helper reads it (up to maxBodyBytes).
   */
  readonly body?: string | Uint8Array;
  readonly maxBodyBytes?: number;
  /** Price the request from its (authenticated) body. Throwing refuses the request. */
  readonly spend?: (body: Buffer) => { readonly amountMinor: number; readonly currency: string } | undefined;
}

export interface VerifiedNodeRequest {
  readonly result: VerifyRequestResult;
  /** The raw body (already read; parse it yourself). */
  readonly body: Buffer;
}

export class RequestBodyTooLargeError extends Error {
  override readonly name = "RequestBodyTooLargeError";
}

/** Verify a node:http IncomingMessage (also Express / Fastify's `req.raw`). */
export async function verifyNodeHttpRequest(verifier: GateZeroVerifier, req: IncomingMessage, options: VerifyNodeHttpOptions): Promise<VerifiedNodeRequest> {
  const body = options.body !== undefined ? Buffer.from(options.body) : await readBody(req, options.maxBodyBytes ?? 1024 * 1024);
  const raw = req.headers[PROOF_HEADER];
  // Exactly one header: duplicates are ambiguous, so refuse.
  if (Array.isArray(raw)) return { result: fail(401, "INVALID_PROOF", "multiple X-GateZero-Proof headers"), body };
  let target: string;
  try {
    target = new URL(req.url ?? "/", options.origin).href;
  } catch {
    return { result: fail(401, "INVALID_PROOF", "request URL could not be resolved"), body };
  }
  let priced: { readonly amountMinor: number; readonly currency: string } | undefined;
  try {
    priced = options.spend?.(body);
  } catch {
    return { result: fail(403, "INVALID_SPEND_REQUEST", "the request could not be priced"), body };
  }
  const result = await verifier.verifyRequest({
    header: raw,
    method: req.method ?? "GET",
    target,
    body,
    tool: options.tool,
    ...(priced !== undefined ? { amountMinor: priced.amountMinor, currency: priced.currency } : {}),
  });
  return { result, body };
}

/** Write a JSON refusal (401 with WWW-Authenticate, or 403). */
export function rejectUnverified(res: ServerResponse, result: Extract<VerifyRequestResult, { ok: false }>): void {
  const headers: Record<string, string> = { "content-type": "application/json", "cache-control": "no-store" };
  if (result.statusCode === 401) headers["www-authenticate"] = `GateZero-Proof error="${result.code}"`;
  res.writeHead(result.statusCode, headers);
  res.end(JSON.stringify({ error: result.code, reason: result.reason }));
}

function readBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxBytes) {
        req.destroy();
        reject(new RequestBodyTooLargeError(`request body exceeds ${maxBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}
