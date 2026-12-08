/**
 * Ed25519 delegation tokens (UCAN-inspired), canonical JSON, no dependencies.
 *
 * A chain is an array `[root, child1, child2, ...]`:
 * - root (depth 0): signed by a trusted root key; `issuer === rootPrincipal`
 *   (the human/service that started the work); grants `scope` to `subject`.
 * - child (depth n): signed with the PARENT's subject key; `issuer` = parent
 *   subject, `parentHash` = sha256Hex(canonicalJson(parent token)).
 *
 * Every hop may only NARROW: same root principal, depth +1, maxDepth and
 * expiresAt never grow, servers/tools patterns are covered by the parent's.
 * `delegateToken` refuses violations early; `verifyDelegationChain`
 * re-checks every invariant independently (a malicious agent can sign
 * anything with its own key, so issuance-time checks prove nothing).
 *
 * Signatures are over "gatezero-delegation-v1\n" + canonicalJson(token
 * without signature): a distinct domain from audit entries and checkpoints.
 */
import { randomBytes, sign, verify } from "node:crypto";
import { z } from "zod";
import { KEY_ID_PATTERN, SIGNATURE_PATTERN, loadPublicKey, type PublicVerificationKey, type SigningKey } from "../audit/signing.js";
import { MAX_GLOB_PATTERN_LENGTH } from "../policy/glob.js";
import { CurrencySchema, MinorAmountSchema } from "../policy/schema.js";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { firstUncovered } from "./scope.js";

export const DELEGATION_DOMAIN = "gatezero-delegation-v1\n";
/** Hard cap on delegation depth (a root may allow at most this many hops). */
export const MAX_DELEGATION_DEPTH = 5;
/** Longest accepted chain: root + MAX_DELEGATION_DEPTH children. */
export const MAX_CHAIN_LENGTH = MAX_DELEGATION_DEPTH + 1;

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** Principal / agent identifiers, e.g. "user:alice", "planner-agent", "svc:ci@prod". */
export const PrincipalSchema = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,127}$/, "Principal must be 1-128 chars of [A-Za-z0-9._:@/+-]");

const PatternSchema = z.string().min(1).max(MAX_GLOB_PATTERN_LENGTH);

export const DelegationScopeSchema = z.strictObject({
  servers: z.array(PatternSchema).min(1).max(64),
  tools: z.array(PatternSchema).min(1).max(256),
});

export type DelegationScope = z.infer<typeof DelegationScopeSchema>;

/**
 * Spend mandate (integer minor units). Caps what the subject, and everyone it
 * delegates to, may spend: per call, and in total over the token's lifetime.
 */
export const DelegationBudgetSchema = z.strictObject({
  currency: CurrencySchema,
  maxPerCallMinor: MinorAmountSchema,
  maxTotalMinor: MinorAmountSchema,
});

export type DelegationBudget = z.infer<typeof DelegationBudgetSchema>;

export const DelegationTokenSchema = z.strictObject({
  version: z.literal(1),
  /** Random 128-bit id (32 lowercase hex). */
  id: z.string().regex(/^[0-9a-f]{32}$/),
  depth: z.number().int().min(0).max(MAX_DELEGATION_DEPTH),
  maxDepth: z.number().int().min(0).max(MAX_DELEGATION_DEPTH),
  /** sha256Hex(canonicalJson(parent token)); absent on the root. */
  parentHash: z.string().regex(HEX64).optional(),
  rootPrincipal: PrincipalSchema,
  issuer: PrincipalSchema,
  subject: PrincipalSchema,
  subjectPublicKeyPem: z.string().min(1).max(4096),
  scope: DelegationScopeSchema,
  /** Optional spend mandate (v0.2). Once present in a chain, every descendant must carry a narrower one. */
  budget: DelegationBudgetSchema.optional(),
  issuedAt: z.string().regex(ISO),
  expiresAt: z.string().regex(ISO),
  /** keyId of the key that signed THIS token (root key, or the parent subject's key). */
  keyId: z.string().regex(KEY_ID_PATTERN),
  signature: z.string().regex(SIGNATURE_PATTERN),
});

export type DelegationToken = z.infer<typeof DelegationTokenSchema>;
export type UnsignedDelegationToken = Omit<DelegationToken, "signature">;

export type DelegationErrorCode =
  | "INVALID_TOKEN"
  | "INVALID_PARAMS"
  | "ISSUER_KEY_MISMATCH"
  | "EXPIRED"
  | "DEPTH_EXCEEDED"
  | "PRIVILEGE_ESCALATION";

/** Thrown by the issuing functions (never by the verifier). */
export class DelegationError extends Error {
  override readonly name = "DelegationError";
  constructor(
    readonly code: DelegationErrorCode,
    message: string,
  ) {
    super(message);
  }
}

const tokenMessage = (body: UnsignedDelegationToken): Buffer => Buffer.from(DELEGATION_DOMAIN + canonicalJson(body), "utf8");

/** sha256Hex(canonicalJson(token)): the value a child stores as `parentHash`. */
export function hashToken(token: DelegationToken): string {
  return sha256Hex(canonicalJson(token));
}

/** Verify a token's own signature against a public key. Never throws. */
export function verifyTokenSignature(token: DelegationToken, key: PublicVerificationKey): boolean {
  try {
    const { signature, ...body } = token;
    if (body.keyId !== key.keyId) return false;
    const bytes = Buffer.from(signature, "base64url");
    if (bytes.length !== 64 || bytes.toString("base64url") !== signature) return false;
    return verify(null, tokenMessage(body), key.publicKey, bytes);
  } catch {
    return false;
  }
}

function signToken(body: UnsignedDelegationToken, key: SigningKey): DelegationToken {
  const unsigned = DelegationTokenSchema.omit({ signature: true }).parse(body);
  const signature = sign(null, tokenMessage(unsigned), key.privateKey).toString("base64url");
  return Object.freeze(DelegationTokenSchema.parse({ ...unsigned, signature }));
}

// ---------------------------------------------------------------------------
// Attenuation (shared by issuance and verification)
// ---------------------------------------------------------------------------

export type AttenuationViolation = {
  readonly code: "BROKEN_LINK" | "DEPTH_EXCEEDED" | "PRIVILEGE_ESCALATION";
  readonly reason: string;
};

/**
 * Structural link + monotonic-narrowing checks between a parent and a child.
 * (Signatures and validity windows are checked separately by the verifier.)
 */
export function checkAttenuation(parent: DelegationToken, child: UnsignedDelegationToken): AttenuationViolation | null {
  if (child.parentHash !== hashToken(parent)) return { code: "BROKEN_LINK", reason: "parentHash does not match the parent token" };
  if (child.rootPrincipal !== parent.rootPrincipal) return { code: "BROKEN_LINK", reason: "rootPrincipal differs from the parent's" };
  if (child.issuer !== parent.subject) return { code: "BROKEN_LINK", reason: `issuer ${child.issuer} is not the parent's subject ${parent.subject}` };
  if (child.depth !== parent.depth + 1) return { code: "BROKEN_LINK", reason: `depth must be ${parent.depth + 1}, got ${child.depth}` };
  if (Date.parse(child.issuedAt) < Date.parse(parent.issuedAt)) return { code: "BROKEN_LINK", reason: "issued before its parent" };

  if (child.depth > parent.maxDepth) {
    return { code: "DEPTH_EXCEEDED", reason: `depth ${child.depth} exceeds the parent's maxDepth ${parent.maxDepth}` };
  }
  if (child.depth > child.maxDepth) return { code: "DEPTH_EXCEEDED", reason: `depth ${child.depth} exceeds its own maxDepth ${child.maxDepth}` };
  if (child.maxDepth > parent.maxDepth) {
    return { code: "PRIVILEGE_ESCALATION", reason: `maxDepth ${child.maxDepth} exceeds the parent's ${parent.maxDepth}` };
  }
  if (Date.parse(child.expiresAt) > Date.parse(parent.expiresAt)) {
    return { code: "PRIVILEGE_ESCALATION", reason: `expiresAt ${child.expiresAt} is later than the parent's ${parent.expiresAt}` };
  }
  const server = firstUncovered(parent.scope.servers, child.scope.servers);
  if (server !== null) return { code: "PRIVILEGE_ESCALATION", reason: `server pattern "${server}" is not covered by the parent's scope` };
  const tool = firstUncovered(parent.scope.tools, child.scope.tools);
  if (tool !== null) return { code: "PRIVILEGE_ESCALATION", reason: `tool pattern "${tool}" is not covered by the parent's scope` };
  return checkBudgetAttenuation(parent.budget, child.budget);
}

/** A child may add a spend mandate, or narrow its parent's; never drop, widen or re-currency it. */
function checkBudgetAttenuation(parent: DelegationBudget | undefined, child: DelegationBudget | undefined): AttenuationViolation | null {
  if (parent === undefined) return null; // adding a cap (or none) is never an escalation
  if (child === undefined) return { code: "PRIVILEGE_ESCALATION", reason: "the parent carries a spend mandate; a child cannot drop it" };
  if (child.currency !== parent.currency) {
    return { code: "PRIVILEGE_ESCALATION", reason: `spend mandate currency ${child.currency} differs from the parent's ${parent.currency}` };
  }
  if (child.maxPerCallMinor > parent.maxPerCallMinor) {
    return { code: "PRIVILEGE_ESCALATION", reason: `maxPerCallMinor ${child.maxPerCallMinor} exceeds the parent's ${parent.maxPerCallMinor}` };
  }
  if (child.maxTotalMinor > parent.maxTotalMinor) {
    return { code: "PRIVILEGE_ESCALATION", reason: `maxTotalMinor ${child.maxTotalMinor} exceeds the parent's ${parent.maxTotalMinor}` };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Issuance
// ---------------------------------------------------------------------------

export interface GrantTiming {
  /** Absolute expiry. Exactly one of expiresAt / ttlSeconds (or neither for a child: inherit). */
  readonly expiresAt?: Date | string;
  readonly ttlSeconds?: number;
  /** Clock (default `new Date()`). */
  readonly now?: Date;
}

export interface RootDelegationParams extends GrantTiming {
  readonly rootPrincipal: string;
  readonly subject: string;
  readonly subjectPublicKeyPem: string;
  readonly scope: DelegationScope;
  /** How many further hops are allowed below the root (0-5). */
  readonly maxDepth: number;
  /** Optional spend mandate for the whole chain below. */
  readonly budget?: DelegationBudget;
}

export interface DelegateParams extends GrantTiming {
  readonly subject: string;
  readonly subjectPublicKeyPem: string;
  readonly scope: DelegationScope;
  /** Defaults to the parent's maxDepth. */
  readonly maxDepth?: number;
  /** Defaults to the parent's spend mandate (if any). Must not exceed it. */
  readonly budget?: DelegationBudget;
}

const newId = (): string => randomBytes(16).toString("hex");

function normalizePublicKey(pem: string): string {
  try {
    return loadPublicKey(pem).publicKeyPem;
  } catch (err: unknown) {
    throw new DelegationError("INVALID_PARAMS", `subjectPublicKeyPem: ${err instanceof Error ? err.message : "invalid"}`);
  }
}

function expiryFrom(timing: GrantTiming, now: Date, fallback?: string): string {
  if (timing.expiresAt !== undefined && timing.ttlSeconds !== undefined) {
    throw new DelegationError("INVALID_PARAMS", "Give either expiresAt or ttlSeconds, not both");
  }
  if (timing.ttlSeconds !== undefined) {
    if (!Number.isInteger(timing.ttlSeconds) || timing.ttlSeconds <= 0) throw new DelegationError("INVALID_PARAMS", "ttlSeconds must be a positive integer");
    return new Date(now.getTime() + timing.ttlSeconds * 1000).toISOString();
  }
  if (timing.expiresAt !== undefined) {
    const date = timing.expiresAt instanceof Date ? timing.expiresAt : new Date(timing.expiresAt);
    if (Number.isNaN(date.getTime())) throw new DelegationError("INVALID_PARAMS", "expiresAt is not a valid date");
    return date.toISOString();
  }
  if (fallback !== undefined) return fallback;
  throw new DelegationError("INVALID_PARAMS", "expiresAt or ttlSeconds is required");
}

function parseOrThrow<T>(schema: z.ZodType<T>, value: unknown, what: string): T {
  const result = schema.safeParse(value);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new DelegationError("INVALID_PARAMS", `${what}: ${issue?.path.map(String).join(".") ?? ""} ${issue?.message ?? "invalid"}`.trim());
  }
  return result.data;
}

/** Mint a root grant (depth 0) signed by a trusted root key. */
export function createRootDelegation(rootKey: SigningKey, params: RootDelegationParams): DelegationToken {
  const now = params.now ?? new Date();
  const body: UnsignedDelegationToken = {
    version: 1,
    id: newId(),
    depth: 0,
    maxDepth: params.maxDepth,
    rootPrincipal: parseOrThrow(PrincipalSchema, params.rootPrincipal, "rootPrincipal"),
    issuer: params.rootPrincipal,
    subject: parseOrThrow(PrincipalSchema, params.subject, "subject"),
    subjectPublicKeyPem: normalizePublicKey(params.subjectPublicKeyPem),
    scope: parseOrThrow(DelegationScopeSchema, params.scope, "scope"),
    ...(params.budget !== undefined ? { budget: parseOrThrow(DelegationBudgetSchema, params.budget, "budget") } : {}),
    issuedAt: now.toISOString(),
    expiresAt: expiryFrom(params, now),
    keyId: rootKey.keyId,
  };
  if (!Number.isInteger(body.maxDepth) || body.maxDepth < 0 || body.maxDepth > MAX_DELEGATION_DEPTH) {
    throw new DelegationError("INVALID_PARAMS", `maxDepth must be an integer 0-${MAX_DELEGATION_DEPTH}`);
  }
  if (Date.parse(body.expiresAt) <= now.getTime()) throw new DelegationError("INVALID_PARAMS", "expiresAt must be in the future");
  return signToken(body, rootKey);
}

/**
 * Delegate a (narrower) grant to the next agent. `issuerKey` must be the
 * private key matching `parent.subjectPublicKeyPem`. Throws `DelegationError`
 * on any widening instead of silently clamping.
 */
export function delegateToken(parentToken: DelegationToken, issuerKey: SigningKey, params: DelegateParams): DelegationToken {
  const parent = parseOrThrow(DelegationTokenSchema, parentToken, "parent token");
  const now = params.now ?? new Date();
  if (issuerKey.publicKeyPem !== normalizePublicKey(parent.subjectPublicKeyPem)) {
    throw new DelegationError("ISSUER_KEY_MISMATCH", `the signing key does not belong to the parent's subject (${parent.subject})`);
  }
  if (Date.parse(parent.expiresAt) <= now.getTime()) throw new DelegationError("EXPIRED", "the parent token has expired");

  const body: UnsignedDelegationToken = {
    version: 1,
    id: newId(),
    depth: parent.depth + 1,
    maxDepth: params.maxDepth ?? parent.maxDepth,
    parentHash: hashToken(parent),
    rootPrincipal: parent.rootPrincipal,
    issuer: parent.subject,
    subject: parseOrThrow(PrincipalSchema, params.subject, "subject"),
    subjectPublicKeyPem: normalizePublicKey(params.subjectPublicKeyPem),
    scope: parseOrThrow(DelegationScopeSchema, params.scope, "scope"),
    ...(params.budget !== undefined
      ? { budget: parseOrThrow(DelegationBudgetSchema, params.budget, "budget") }
      : parent.budget !== undefined
        ? { budget: parent.budget }
        : {}),
    issuedAt: now.toISOString(),
    expiresAt: expiryFrom(params, now, parent.expiresAt),
    keyId: issuerKey.keyId,
  };
  if (body.depth > MAX_DELEGATION_DEPTH) throw new DelegationError("DEPTH_EXCEEDED", `delegation depth cannot exceed ${MAX_DELEGATION_DEPTH}`);
  const violation = checkAttenuation(parent, body);
  if (violation !== null) {
    throw new DelegationError(violation.code === "BROKEN_LINK" ? "INVALID_PARAMS" : violation.code, violation.reason);
  }
  return signToken(body, issuerKey);
}
