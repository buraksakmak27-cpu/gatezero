/**
 * Independent, deterministic delegation-chain verifier.
 *
 * Re-checks EVERY invariant from root to leaf, trusting nothing the issuer
 * did: schema, trusted root key, each signature against the previous link's
 * subject key, parentHash, depth limits, monotonic narrowing, validity
 * windows, and finally that the leaf scope covers the requested call.
 *
 * Pure: time comes from `now`; no I/O. Never throws (any internal error is a
 * failure result).
 */
import { loadPublicKey, type PublicVerificationKey } from "../audit/signing.js";
import { scopeAllows } from "./scope.js";
import { DelegationTokenSchema, MAX_CHAIN_LENGTH, checkAttenuation, verifyTokenSignature, type DelegationToken } from "./token.js";

export type DelegationFailureCode =
  | "EMPTY_CHAIN"
  | "INVALID_TOKEN"
  | "UNTRUSTED_ROOT"
  | "INVALID_SIGNATURE"
  | "BROKEN_LINK"
  | "EXPIRED"
  | "NOT_YET_VALID"
  | "DEPTH_EXCEEDED"
  | "PRIVILEGE_ESCALATION"
  | "SCOPE_DENIED";

export type DelegationVerifyResult =
  | {
      readonly ok: true;
      readonly rootPrincipal: string;
      /** Leaf subject: the agent making the call. */
      readonly subject: string;
      /** Leaf depth (0 = the root granted directly to the caller). */
      readonly depth: number;
      /** [rootPrincipal, subject of token 0, subject of token 1, ...]. */
      readonly chainPath: readonly string[];
      /** Earliest expiry along the chain (ISO). */
      readonly effectiveExpiresAt: string;
      /** Spend mandates along the chain (root to leaf), keyed by token id. ALL of them apply. */
      readonly mandates: readonly DelegationMandate[];
    }
  | { readonly ok: false; readonly code: DelegationFailureCode; readonly failedIndex: number; readonly reason: string };

/** One token's spend mandate (attenuation guarantees each is within its parent's). */
export interface DelegationMandate {
  readonly tokenId: string;
  readonly currency: string;
  readonly maxPerCallMinor: number;
  readonly maxTotalMinor: number;
}

export interface VerifyDelegationOptions {
  /** Root public keys (SPKI PEM or loaded keys) allowed to mint depth-0 grants. */
  readonly trustedRootKeys: readonly (string | PublicVerificationKey)[];
  /** The call being authorized. */
  readonly server: string;
  readonly tool: string;
  readonly now: Date;
  /** Tolerated clock skew for `issuedAt` only (default 0). Expiry is always strict. */
  readonly clockToleranceMs?: number;
}

type Failure = Extract<DelegationVerifyResult, { ok: false }>;
const failure = (code: DelegationFailureCode, failedIndex: number, reason: string): Failure => ({ ok: false, code, failedIndex, reason });

export function verifyDelegationChain(chain: unknown, options: VerifyDelegationOptions): DelegationVerifyResult {
  try {
    return verifyUnsafe(chain, options);
  } catch (err: unknown) {
    return failure("INVALID_TOKEN", -1, `Delegation chain could not be verified: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function verifyUnsafe(chain: unknown, options: VerifyDelegationOptions): DelegationVerifyResult {
  if (!Array.isArray(chain)) return failure("INVALID_TOKEN", 0, "Delegation chain must be an array of tokens");
  if (chain.length === 0) return failure("EMPTY_CHAIN", 0, "Delegation chain is empty");
  if (chain.length > MAX_CHAIN_LENGTH) {
    return failure("DEPTH_EXCEEDED", MAX_CHAIN_LENGTH, `Delegation chain has ${chain.length} tokens; at most ${MAX_CHAIN_LENGTH} are allowed`);
  }

  const trusted = new Map<string, PublicVerificationKey>();
  for (const key of options.trustedRootKeys) {
    try {
      const loaded = typeof key === "string" ? loadPublicKey(key) : key;
      trusted.set(loaded.keyId, loaded);
    } catch {
      // An unusable trusted key simply trusts nothing.
    }
  }
  if (trusted.size === 0) return failure("UNTRUSTED_ROOT", 0, "No trusted delegation root keys are configured");

  const nowMs = options.now.getTime();
  if (!Number.isFinite(nowMs)) return failure("INVALID_TOKEN", 0, "Invalid verification time");
  const tolerance = Math.max(0, options.clockToleranceMs ?? 0);

  const tokens: DelegationToken[] = [];
  let signerKey: PublicVerificationKey | undefined;
  for (let i = 0; i < chain.length; i++) {
    const parsed = DelegationTokenSchema.safeParse(chain[i]);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      return failure("INVALID_TOKEN", i, `Token does not match the delegation schema (${issue?.path.map(String).join(".") ?? ""}: ${issue?.message ?? "invalid"})`);
    }
    const token = parsed.data;
    const parent = tokens[i - 1];

    // 1. Who signed it?
    if (parent === undefined) {
      if (token.depth !== 0 || token.parentHash !== undefined || token.issuer !== token.rootPrincipal) {
        return failure("INVALID_TOKEN", i, "The first token must be a root grant (depth 0, no parentHash, issuer = rootPrincipal)");
      }
      signerKey = trusted.get(token.keyId);
      if (signerKey === undefined) return failure("UNTRUSTED_ROOT", i, `Root grant is signed by key ${token.keyId}, which is not a trusted root key`);
    } else if (token.parentHash === undefined) {
      return failure("BROKEN_LINK", i, "Delegated token has no parentHash");
    }
    if (signerKey === undefined || !verifyTokenSignature(token, signerKey)) {
      return failure("INVALID_SIGNATURE", i, parent === undefined ? "Root grant signature is invalid" : `Signature is not from the parent's subject (${parent.subject})`);
    }

    // 2. Link + monotonic narrowing (independently of whoever issued it).
    if (parent !== undefined) {
      const violation = checkAttenuation(parent, token);
      if (violation !== null) return failure(violation.code, i, violation.reason);
    } else if (token.depth > token.maxDepth) {
      return failure("DEPTH_EXCEEDED", i, "Root depth exceeds its maxDepth");
    }

    // 3. Validity window.
    const issuedAt = Date.parse(token.issuedAt);
    const expiresAt = Date.parse(token.expiresAt);
    if (!(issuedAt < expiresAt)) return failure("INVALID_TOKEN", i, "issuedAt must be before expiresAt");
    if (nowMs + tolerance < issuedAt) return failure("NOT_YET_VALID", i, `Token is not valid before ${token.issuedAt}`);
    if (nowMs >= expiresAt) return failure("EXPIRED", i, `Token expired at ${token.expiresAt}`);

    // 4. The subject's key verifies the next hop.
    try {
      signerKey = loadPublicKey(token.subjectPublicKeyPem);
    } catch {
      return failure("INVALID_TOKEN", i, "subjectPublicKeyPem is not a valid Ed25519 public key");
    }
    tokens.push(token);
  }

  const leafIndex = tokens.length - 1;
  const leaf = tokens[leafIndex];
  const root = tokens[0];
  if (leaf === undefined || root === undefined) return failure("EMPTY_CHAIN", 0, "Delegation chain is empty");
  if (!scopeAllows(leaf.scope.servers, options.server)) {
    return failure("SCOPE_DENIED", leafIndex, `Delegated scope does not include server "${options.server}"`);
  }
  if (!scopeAllows(leaf.scope.tools, options.tool)) {
    return failure("SCOPE_DENIED", leafIndex, `Delegated scope does not include tool "${options.tool}"`);
  }

  const effectiveExpiresAt = tokens.reduce((min, t) => (t.expiresAt < min ? t.expiresAt : min), root.expiresAt);
  return Object.freeze({
    ok: true as const,
    rootPrincipal: root.rootPrincipal,
    subject: leaf.subject,
    depth: leaf.depth,
    chainPath: Object.freeze([root.rootPrincipal, ...tokens.map((t) => t.subject)]),
    effectiveExpiresAt,
    mandates: Object.freeze(
      tokens.flatMap((t) => (t.budget !== undefined ? [Object.freeze({ tokenId: t.id, ...t.budget })] : [])),
    ),
  });
}
