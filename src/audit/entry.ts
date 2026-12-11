/**
 * Audit entry format, hashing and single-line validation. Shared by the
 * logger (startup resume) and the verifier so both apply identical rules.
 */
import { z } from "zod";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { KEY_ID_PATTERN, SIGNATURE_PATTERN } from "./signing.js";
import { SessionIntegritySchema, TaintSourcesSchema } from "../ifc/session.js";
import { AccountabilitySchema, CompensationPlanSummarySchema, ReversibilitySchema } from "../accountability/types.js";

export const GENESIS_HASH = "0".repeat(64);

export const AUDIT_EVENT_TYPES = [
  "decision",
  "approval_requested",
  "approval_granted",
  "approval_denied",
  "approval_expired",
  "execution_result",
  "gateway_error",
  /** v0.2: call blocked by the circuit breaker / kill-switch, or a breaker trip/reset. */
  "circuit_breaker",
  /**
   * v0.2.1: a downstream tool definition failed schema pinning (TOOL_SCHEMA_DRIFT)
   * or poisoning detection (TOOL_POISONING_DETECTED), or a call to such a tool was blocked.
   */
  "tool_integrity",
  /** v0.3: the credential broker issued a credential for a call (fingerprint only, never the token). */
  "broker_token_issued",
  /** v0.3: a credential request was refused (scope escalation or other broker failure); the call was denied. */
  "broker_scope_denied",
  /** v0.3: cached tokens of a session were revoked because it became tainted, or a tainted session was refused credentials. */
  "broker_taint_revoked",
  /** v0.3: a stdio server was started with process isolation (env allowlist, cwd, caps, OS sandbox). */
  "process_isolation_applied",
  /** v0.3: os_sandbox auto found no usable OS sandbox; cross-platform isolation only. */
  "isolation_degraded",
  /** v0.3: isolation refused to start a server or killed it (cwd escape, sandbox unavailable, output cap, timeout). */
  "isolation_violation",
  /** v0.3: an Agent-to-Agent task (allowed, denied or failed). */
  "a2a_task",
  /** v0.3: an A2A peer's Agent Card failed verification (unverified, drifted from its pin, or poisoned). */
  "a2a_integrity",
] as const;

export type AuditEventType = (typeof AUDIT_EVENT_TYPES)[number];

export const DECISION_EFFECTS = ["allow", "deny", "require_approval"] as const;
export type DecisionEffect = (typeof DECISION_EFFECTS)[number];

const HashSchema = z.string().regex(/^[0-9a-f]{64}$/, "Must be a lowercase hex SHA-256 digest");
/** Exactly the format produced by `Date.prototype.toISOString()` (UTC). */
const IsoUtcSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, "Must be an ISO-8601 UTC timestamp");

/** Event fields supplied by the caller (everything except chain metadata). */
export const AuditEventSchema = z.strictObject({
  eventType: z.enum(AUDIT_EVENT_TYPES),
  requestId: z.string().min(1).max(256),
  server: z.string().max(256),
  tool: z.string().max(256),
  agentId: z.string().max(256).optional(),
  userId: z.string().max(256).optional(),
  policyHash: z.string().max(128),
  effect: z.enum(DECISION_EFFECTS).optional(),
  matchedRuleId: z.string().max(256).nullable().optional(),
  reason: z.string(),
  arguments: z.unknown(),
  evaluationMs: z.number().nonnegative().optional(),
  /** Verified delegation chain behind the call (v0.2). */
  delegation: z
    .strictObject({
      rootPrincipal: z.string().max(256),
      depth: z.number().int().min(0).max(16),
      chainPath: z.array(z.string().max(256)).min(1).max(17),
    })
    .optional(),
  /** Cost of a metered call in integer minor units (v0.2 budgets): requested, held or spent per eventType. */
  spend: z
    .strictObject({
      amountMinor: z.number().refine(Number.isSafeInteger, "safe integer").refine((n) => n >= 0, "non-negative"),
      currency: z.string().regex(/^[A-Z]{3}$/),
    })
    .optional(),
  /** IFC: integrity of the agent session when this entry was written. */
  integrity: SessionIntegritySchema.optional(),
  /** IFC: provenance of the taint (which untrusted tool calls made the session untrusted). */
  taintSources: TaintSourcesSchema.optional(),
  /** IFC: approver who declassified this one call from a tainted session. */
  declassifiedBy: z.string().min(1).max(256).optional(),
  /** Accountability of the authorizing rule (on execution_result entries). */
  reversibility: ReversibilitySchema.optional(),
  accountability: AccountabilitySchema.optional(),
  /** The sealed compensation plan (hash only; its argument values are in `arguments`). */
  compensationPlan: CompensationPlanSummarySchema.optional(),
  /** Credential broker details (v0.3): SHA-256 fingerprint only, never the credential itself. */
  broker: z
    .strictObject({
      provider: z.string().min(1).max(64),
      kind: z.enum(["oauth2", "ephemeral_secret"]),
      tokenHash: HashSchema.optional(),
      scopes: z.array(z.string().max(256)).max(64),
      ttlSeconds: z.number().int().min(0).max(86_400).optional(),
      cached: z.boolean().optional(),
      singleUse: z.boolean().optional(),
      injectAs: z.enum(["header", "arg"]).optional(),
      code: z.string().max(64).optional(),
    })
    .optional(),
  /** Process isolation of a stdio server (v0.3). */
  isolation: z
    .strictObject({
      envMode: z.enum(["strict", "minimal"]),
      sandbox: z.enum(["none", "bwrap", "sandbox-exec"]),
      osSandbox: z.enum(["off", "auto", "required"]),
      cwdConfined: z.boolean(),
      maxOutputBytes: z.number().int().min(0).optional(),
      callTimeoutMs: z.number().int().min(0).optional(),
      code: z.string().max(64).optional(),
    })
    .optional(),
  /** Agent-to-Agent task details (v0.3): peer, method, skill and the verified Agent Card digest. */
  a2a: z
    .strictObject({
      peer: z.string().min(1).max(64),
      method: z.string().min(1).max(64),
      skill: z.string().max(256).optional(),
      cardDigest: z.string().max(80).optional(),
      trust: z.enum(["trusted", "untrusted"]),
      code: z.string().max(64).optional(),
    })
    .optional(),
});

export const AuditEntrySchema = z.strictObject({
  ...AuditEventSchema.shape,
  seq: z.number().int().min(1),
  timestamp: IsoUtcSchema,
  prevHash: HashSchema,
  entryHash: HashSchema,
  /**
   * Optional Ed25519 signature over `entryHash` (v0.2). Not part of the
   * hashed body, so hash-chain and signature verification stay separate;
   * unsigned v0.1 entries remain valid.
   */
  keyId: z.string().regex(KEY_ID_PATTERN, "Must be a 16-char lowercase hex key id").optional(),
  signature: z.string().regex(SIGNATURE_PATTERN, "Must be a base64url Ed25519 signature").optional(),
});

export type AuditEvent = z.infer<typeof AuditEventSchema>;
export type AuditEntry = z.infer<typeof AuditEntrySchema>;
/** The hashed body: everything except `entryHash` and the signature fields. */
export type UnhashedAuditEntry = Omit<AuditEntry, "entryHash" | "keyId" | "signature">;

/** `entryHash = sha256Hex(canonicalJson(entry without entryHash, keyId, signature))`. */
export function computeEntryHash(entry: UnhashedAuditEntry): string {
  return sha256Hex(canonicalJson(entry));
}

export type LineCheck = { readonly ok: true; readonly entry: AuditEntry } | { readonly ok: false; readonly reason: string };

/**
 * Validate one log line in isolation: JSON, schema, canonical byte form and
 * self-hash. (Linkage to neighbouring lines is checked by the caller.)
 */
export function checkEntryLine(line: string): LineCheck {
  if (line.length === 0) return { ok: false, reason: "Empty line" };

  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return { ok: false, reason: "Line is not valid JSON" };
  }

  const result = AuditEntrySchema.safeParse(parsed);
  if (!result.success) {
    const first = result.error.issues[0];
    const where = first && first.path.length > 0 ? `${first.path.map(String).join(".")}: ` : "";
    return { ok: false, reason: `Entry does not match schema (${where}${first?.message ?? "invalid"})` };
  }
  const entry = result.data;

  // Lines are written in canonical form; any other byte form means the line
  // was edited (even if it would still parse to the same object).
  let canonical: string;
  try {
    canonical = canonicalJson(parsed);
  } catch {
    return { ok: false, reason: "Entry cannot be canonicalized" };
  }
  if (canonical !== line) return { ok: false, reason: "Line is not in canonical form" };

  if ((entry.keyId === undefined) !== (entry.signature === undefined)) {
    return { ok: false, reason: "keyId and signature must appear together" };
  }
  const { entryHash, keyId: _keyId, signature: _signature, ...unhashed } = entry;
  if (computeEntryHash(unhashed) !== entryHash) return { ok: false, reason: "entryHash mismatch (entry was modified)" };
  if (entry.seq === 1 && entry.prevHash !== GENESIS_HASH) return { ok: false, reason: "First entry must link to the genesis hash" };

  return { ok: true, entry };
}
