/**
 * Proof-of-Possession request envelope (`X-GateZero-Proof`).
 *
 * A delegation chain alone is a bearer credential: whoever holds it can
 * present it. The envelope binds ONE outbound HTTP request to the chain with a
 * fresh Ed25519 signature by the LEAF agent's private key, over:
 *
 *   "gatezero-pop-v1\n" + canonicalJson({ method, target, bodyHash, timestamp, nonce, leafTokenHash })
 *
 * so a stolen chain is useless without the leaf key, and a captured header is
 * useless for any other request (different method / URL / body), after the
 * freshness window, or a second time (nonce replay cache on the verifier).
 *
 * Optional context attestation (IFC): `contextReceipt` is the gateway-signed
 * ActionReceipt of the agent session's latest authorized call. It states
 * whether the session is "trusted" or has ingested untrusted data. When
 * present, its hash is covered by the PoP signature
 * (`contextReceiptHash`), so it cannot be swapped onto another request.
 *
 * Wire format: base64url(canonicalJson(envelope)). Parsing is size-capped and
 * fail-closed: anything unexpected is rejected, never "best-effort" accepted.
 */

import { createPrivateKey, createPublicKey, randomBytes, sign, type KeyObject } from "node:crypto";
import { z } from "zod";
import { SIGNATURE_PATTERN, type SigningKey } from "../audit/signing.js";
import { DelegationTokenSchema, MAX_CHAIN_LENGTH, hashToken, type DelegationToken } from "../delegation/token.js";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { ActionReceiptSchema, receiptHash, type ActionReceipt } from "../receipts/receipt.js";

export const POP_DOMAIN = "gatezero-pop-v1\n";
export const PROTOCOL_VERSION = "1.0";
export const PROOF_HEADER = "x-gatezero-proof";
/** Hard cap on the header value, checked before any decoding. */
export const MAX_PROOF_HEADER_BYTES = 32 * 1024;

const HEX64 = /^[0-9a-f]{64}$/;
const NONCE = /^[A-Za-z0-9_-]{22,64}$/;
const METHOD = /^[A-Z]{1,16}$/;

/** DNS hostname with a dot and an alphabetic TLD: rules out IP literals and single labels. */
export const IssuerDomainSchema = z
  .string()
  .max(253)
  .regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/, "issuerDomain must be a lowercase DNS hostname (e.g. acme.example)");

/** Canonical request target: an absolute http(s) URL without credentials or fragment. */
export const TargetSchema = z
  .string()
  .min(1)
  .max(4096)
  .refine((value) => normalizeTarget(value) === value, "target must be a normalized absolute http(s) URL without credentials or fragment");

export const PopSchema = z.strictObject({
  method: z.string().regex(METHOD, "method must be an uppercase HTTP method"),
  target: TargetSchema,
  /** sha256 hex of the raw request body bytes (empty body -> hash of ""). */
  bodyHash: z.string().regex(HEX64),
  /** Unix time in whole seconds. */
  timestamp: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  nonce: z.string().regex(NONCE),
  signature: z.string().regex(SIGNATURE_PATTERN),
});

export const AgentProofEnvelopeSchema = z.strictObject({
  protocolVersion: z.literal(PROTOCOL_VERSION),
  issuerDomain: IssuerDomainSchema,
  delegationChain: z.array(DelegationTokenSchema).min(1).max(MAX_CHAIN_LENGTH),
  pop: PopSchema,
  /** Gateway-signed receipt attesting the agent session's integrity (IFC). */
  contextReceipt: ActionReceiptSchema.optional(),
});

export type AgentProofEnvelope = z.infer<typeof AgentProofEnvelopeSchema>;
export type ProofOfPossession = z.infer<typeof PopSchema>;

export class ProofEnvelopeError extends Error {
  override readonly name = "ProofEnvelopeError";
}

/**
 * Normalize a request target to the exact string both sides sign/verify.
 * Returns null for anything that is not a plain absolute http(s) URL.
 */
export function normalizeTarget(value: string): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (url.username !== "" || url.password !== "" || url.hash !== "" || value.includes("#")) return null;
  return url.href;
}

/** sha256 hex of the raw body bytes. Strings are UTF-8. */
export function hashBody(body: string | Uint8Array | undefined): string {
  return sha256Hex(body === undefined ? "" : body);
}

/** sha256 of the context receipt, as covered by the PoP signature. */
export function contextReceiptHash(receipt: ActionReceipt): string {
  return receiptHash(receipt);
}

/** The exact bytes the leaf key signs. `contextReceiptHash` is included only when a context receipt is attached. */
export function popSigningInput(pop: Omit<ProofOfPossession, "signature">, leafTokenHash: string, contextReceiptHashHex?: string): Buffer {
  return Buffer.from(
    POP_DOMAIN +
      canonicalJson({
        method: pop.method,
        target: pop.target,
        bodyHash: pop.bodyHash,
        timestamp: pop.timestamp,
        nonce: pop.nonce,
        leafTokenHash,
        ...(contextReceiptHashHex !== undefined ? { contextReceiptHash: contextReceiptHashHex } : {}),
      }),
    "utf8",
  );
}

export interface CreateAgentProofParams {
  readonly issuerDomain: string;
  /** [root, ..., leaf]. */
  readonly delegationChain: readonly DelegationToken[];
  /** The leaf token subject's private key (KeyObject, PKCS#8 PEM, or a loaded SigningKey). */
  readonly leafPrivateKey: KeyObject | string | SigningKey;
  readonly method: string;
  /** Absolute URL of the request, e.g. https://api.cloudbank.example/v1/charge. */
  readonly target: string;
  /** Raw request body exactly as it will be sent. */
  readonly body?: string | Uint8Array;
  readonly now?: Date;
  /**
   * The ActionReceipt (`_meta.gatezero.receipt`) of the session's latest
   * gateway-authorized call: attests the session's integrity to counterparties
   * that set `requireTrustedContext`.
   */
  readonly contextReceipt?: ActionReceipt;
}

/**
 * Build the `X-GateZero-Proof` header value for one request. Throws a
 * ProofEnvelopeError if the inputs are invalid or the key does not belong to
 * the leaf token's subject (catching misconfiguration before it hits the wire).
 */
export function createAgentProofHeader(params: CreateAgentProofParams): string {
  const issuerDomain = IssuerDomainSchema.safeParse(params.issuerDomain);
  if (!issuerDomain.success) throw new ProofEnvelopeError("issuerDomain must be a lowercase DNS hostname");
  const chain = z.array(DelegationTokenSchema).min(1).max(MAX_CHAIN_LENGTH).safeParse(params.delegationChain);
  if (!chain.success) throw new ProofEnvelopeError("delegationChain must be 1-6 valid delegation tokens");
  const leaf = chain.data[chain.data.length - 1];
  if (leaf === undefined) throw new ProofEnvelopeError("delegationChain is empty");

  const method = params.method.toUpperCase();
  if (!METHOD.test(method)) throw new ProofEnvelopeError("method must be an HTTP method");
  const target = normalizeTarget(params.target);
  if (target === null) throw new ProofEnvelopeError("target must be an absolute http(s) URL without credentials or fragment");

  const privateKey = toPrivateKey(params.leafPrivateKey);
  const derivedPublic = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const leafPublic = createPublicKey(leaf.subjectPublicKeyPem).export({ type: "spki", format: "der" });
  if (!derivedPublic.equals(leafPublic)) {
    throw new ProofEnvelopeError("leafPrivateKey does not match the leaf token's subjectPublicKeyPem");
  }

  let contextReceipt: ActionReceipt | undefined;
  if (params.contextReceipt !== undefined) {
    const parsedReceipt = ActionReceiptSchema.safeParse(params.contextReceipt);
    if (!parsedReceipt.success) throw new ProofEnvelopeError("contextReceipt is not a valid GateZero action receipt");
    contextReceipt = parsedReceipt.data;
  }

  const nowMs = (params.now ?? new Date()).getTime();
  if (!Number.isFinite(nowMs)) throw new ProofEnvelopeError("invalid `now`");
  const unsigned = {
    method,
    target,
    bodyHash: hashBody(params.body),
    timestamp: Math.floor(nowMs / 1000),
    nonce: randomBytes(16).toString("base64url"),
  };
  const bound = contextReceipt !== undefined ? contextReceiptHash(contextReceipt) : undefined;
  const signature = sign(null, popSigningInput(unsigned, hashToken(leaf), bound), privateKey).toString("base64url");
  const envelope = AgentProofEnvelopeSchema.parse({
    protocolVersion: PROTOCOL_VERSION,
    issuerDomain: issuerDomain.data,
    delegationChain: chain.data,
    pop: { ...unsigned, signature },
    ...(contextReceipt !== undefined ? { contextReceipt } : {}),
  });
  const header = Buffer.from(canonicalJson(envelope), "utf8").toString("base64url");
  if (header.length > MAX_PROOF_HEADER_BYTES) throw new ProofEnvelopeError(`proof header exceeds ${MAX_PROOF_HEADER_BYTES} bytes`);
  return header;
}

export type ParseProofResult =
  | { readonly ok: true; readonly envelope: AgentProofEnvelope }
  | { readonly ok: false; readonly reason: string };

/** Decode and validate an `X-GateZero-Proof` header value. Never throws. */
export function parseAgentProofHeader(headerValue: unknown): ParseProofResult {
  try {
    if (typeof headerValue !== "string" || headerValue.length === 0) return { ok: false, reason: "missing X-GateZero-Proof header" };
    if (headerValue.length > MAX_PROOF_HEADER_BYTES) return { ok: false, reason: `X-GateZero-Proof header exceeds ${MAX_PROOF_HEADER_BYTES} bytes` };
    if (!/^[A-Za-z0-9_-]+$/.test(headerValue)) return { ok: false, reason: "X-GateZero-Proof header is not base64url" };
    const bytes = Buffer.from(headerValue, "base64url");
    // One envelope, one encoding: reject non-canonical base64url.
    if (bytes.toString("base64url") !== headerValue) return { ok: false, reason: "X-GateZero-Proof header is not canonical base64url" };
    let json: unknown;
    try {
      json = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      return { ok: false, reason: "X-GateZero-Proof header is not valid UTF-8 JSON" };
    }
    const parsed = AgentProofEnvelopeSchema.safeParse(json);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      return { ok: false, reason: `X-GateZero-Proof envelope is invalid (${issue?.path.map(String).join(".") ?? ""}: ${issue?.message ?? "invalid"})` };
    }
    return { ok: true, envelope: parsed.data };
  } catch {
    return { ok: false, reason: "X-GateZero-Proof header could not be parsed" };
  }
}

function toPrivateKey(input: KeyObject | string | SigningKey): KeyObject {
  try {
    const key = typeof input === "string" ? createPrivateKey(input) : "privateKey" in input ? input.privateKey : input;
    if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") throw new Error("not an Ed25519 private key");
    return key;
  } catch {
    throw new ProofEnvelopeError("leafPrivateKey must be an Ed25519 private key");
  }
}
