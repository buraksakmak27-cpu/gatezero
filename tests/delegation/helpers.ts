import { sign } from "node:crypto";
import { generateSigningKeyPair, signingKeyFromPem, type SigningKey } from "../../src/audit/index.js";
import {
  DELEGATION_DOMAIN,
  createRootDelegation,
  delegateToken,
  hashToken,
  type DelegationToken,
  type UnsignedDelegationToken,
} from "../../src/delegation/index.js";
import { canonicalJson } from "../../src/utils/canonical.js";

export const newKey = (): SigningKey => signingKeyFromPem(generateSigningKeyPair().privateKeyPem);

export const ROOT = newKey();
export const PLANNER = newKey();
export const CODER = newKey();
export const REVIEWER = newKey();
export const ATTACKER = newKey();

export const NOW = new Date(Date.UTC(2026, 11, 7, 12, 0, 0));
export const at = (offsetSeconds: number): Date => new Date(NOW.getTime() + offsetSeconds * 1000);

/** user:alice -> planner-agent (github: get_*, create_issue; maxDepth 2; 1h). */
export function rootGrant(overrides: Partial<Parameters<typeof createRootDelegation>[1]> = {}): DelegationToken {
  return createRootDelegation(ROOT, {
    rootPrincipal: "user:alice",
    subject: "planner-agent",
    subjectPublicKeyPem: PLANNER.publicKeyPem,
    scope: { servers: ["github"], tools: ["get_*", "list_*", "create_issue"] },
    maxDepth: 2,
    ttlSeconds: 3600,
    now: NOW,
    ...overrides,
  });
}

/** user:alice -> planner-agent -> coder-agent (github: get_*; 30 min). */
export function threeHopChain(): DelegationToken[] {
  const root = rootGrant();
  const child = delegateToken(root, PLANNER, {
    subject: "coder-agent",
    subjectPublicKeyPem: CODER.publicKeyPem,
    scope: { servers: ["github"], tools: ["get_*"] },
    ttlSeconds: 1800,
    now: at(60),
  });
  return [root, child];
}

/**
 * What a malicious agent can do: build ANY child body and sign it with its
 * own key, bypassing delegateToken's checks entirely.
 */
export function forgeChild(
  parent: DelegationToken,
  issuerKey: SigningKey,
  overrides: Partial<UnsignedDelegationToken> = {},
  domain = DELEGATION_DOMAIN,
): DelegationToken {
  const body: UnsignedDelegationToken = {
    version: 1,
    id: "f".repeat(32),
    depth: parent.depth + 1,
    maxDepth: parent.maxDepth,
    parentHash: hashToken(parent),
    rootPrincipal: parent.rootPrincipal,
    issuer: parent.subject,
    subject: "coder-agent",
    subjectPublicKeyPem: CODER.publicKeyPem,
    scope: parent.scope,
    issuedAt: at(60).toISOString(),
    expiresAt: parent.expiresAt,
    keyId: issuerKey.keyId,
    ...overrides,
  };
  const signature = sign(null, Buffer.from(domain + canonicalJson(body), "utf8"), issuerKey.privateKey).toString("base64url");
  return { ...body, signature };
}

/** Re-sign an (edited) token with a key, keeping everything else. */
export function resign(token: DelegationToken, key: SigningKey, domain = DELEGATION_DOMAIN): DelegationToken {
  const { signature: _s, ...body } = token;
  const signature = sign(null, Buffer.from(domain + canonicalJson(body), "utf8"), key.privateKey).toString("base64url");
  return { ...body, signature };
}
