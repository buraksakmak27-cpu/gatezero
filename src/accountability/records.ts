/**
 * Signed accountability records, and their offline verifiers.
 *
 * ReversalReceipt: "the compensating action sealed in receipt X was executed
 * (or attempted and failed)". Linked to the original by `originalReceiptId`
 * and `originalReceiptHash` = sha256(canonicalJson(original signed receipt)),
 * and repeats the original's `policyHash`.
 *
 * RemediationClaim: a self-contained liability statement. It embeds the
 * original signed ActionReceipt (and, for a failed compensation, the signed
 * ReversalReceipt), repeats the fields a reader cares about (policyHash,
 * integrity, taintSources, accountability, reversibility) and binds them by
 * equality, so an insurer or auditor can verify it offline with public keys only.
 *
 * Signatures are Ed25519 over a domain prefix + canonicalJson(record without
 * `signature`). The domains differ from receipts, audit entries, checkpoints
 * and delegation tokens, so no signature can be replayed as another type.
 * Records carry hashes, ids and the compensation plan's arguments (which the
 * gateway only seals when they contain no redacted or secret data), never
 * raw call results.
 */
import { randomUUID, sign, timingSafeEqual, verify } from "node:crypto";
import { z } from "zod";
import { KEY_ID_PATTERN, loadPublicKey, SIGNATURE_PATTERN, type PublicVerificationKey, type SigningKey } from "../audit/signing.js";
import { SessionIntegritySchema, TaintSourcesSchema } from "../ifc/session.js";
import { ActionReceiptSchema, receiptHash, verifyActionReceipt, type ActionReceipt } from "../receipts/receipt.js";
import { canonicalJson } from "../utils/canonical.js";
import { AccountabilitySchema, ClaimAmountSchema, ReversibilitySchema } from "./types.js";

export const REVERSAL_DOMAIN = "gatezero-reversal-v1\n";
export const CLAIM_DOMAIN = "gatezero-claim-v1\n";
export const REVERSAL_VERSION = "1.0";
export const CLAIM_VERSION = "1.0";

const HEX64 = z.string().regex(/^[0-9a-f]{64}$/, "64 lowercase hex characters");
const ISO_UTC = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, "ISO-8601 UTC timestamp (…Z)");
const UUID = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, "UUID");
const Text = (max: number) => z.string().min(1).max(max);
const KEY_ID = z.string().regex(KEY_ID_PATTERN, "keyId");
const SIGNATURE = z.string().regex(SIGNATURE_PATTERN, "Ed25519 signature (base64url)");

// ---------------------------------------------------------------------------
// Schemas
// ---------------------------------------------------------------------------

const ReversalObjectSchema = z.strictObject({
  reversalVersion: z.literal(REVERSAL_VERSION),
  reversalId: UUID,
  issuedAt: ISO_UTC,
  originalReceiptId: UUID,
  originalReceiptHash: HEX64,
  originalKeyId: KEY_ID,
  /** Policy in force when the original call was authorized. */
  policyHash: HEX64,
  server: Text(64),
  /** The compensating tool that was called, with the sealed argumentsHash. */
  tool: Text(256),
  argumentsHash: HEX64,
  outcome: z.enum(["compensated", "failed"]),
  compensationResult: z.strictObject({ isError: z.boolean(), resultHash: HEX64 }),
  actor: Text(128),
  reason: Text(1000),
  keyId: KEY_ID,
  signature: SIGNATURE,
});

export const ReversalReceiptSchema = ReversalObjectSchema.superRefine((r, ctx) => {
  if ((r.outcome === "compensated") === r.compensationResult.isError) {
    ctx.addIssue({ code: "custom", path: ["outcome"], message: "outcome must be compensated exactly when the compensation result is not an error" });
  }
});

export type ReversalReceipt = z.infer<typeof ReversalReceiptSchema>;
export type ReversalReceiptBody = Omit<ReversalReceipt, "reversalVersion" | "keyId" | "signature">;

export const CLAIM_KINDS = ["irreversible_action", "compensation_failed", "dispute"] as const;
export type ClaimKind = (typeof CLAIM_KINDS)[number];

const ClaimObjectSchema = z.strictObject({
  claimVersion: z.literal(CLAIM_VERSION),
  claimId: UUID,
  issuedAt: ISO_UTC,
  claimant: Text(128),
  kind: z.enum(CLAIM_KINDS),
  reason: Text(2000),
  /** The action the claim is about: the full signed receipt. */
  receipt: ActionReceiptSchema,
  receiptHash: HEX64,
  // Bound copies of the receipt's fields (must be equal).
  policyHash: HEX64,
  integrity: SessionIntegritySchema.optional(),
  taintSources: TaintSourcesSchema.optional(),
  accountability: AccountabilitySchema.optional(),
  reversibility: ReversibilitySchema.optional(),
  claimedAmount: ClaimAmountSchema.optional(),
  /** The failed (or disputed) compensation, if any. */
  reversal: ReversalReceiptSchema.optional(),
  keyId: KEY_ID,
  signature: SIGNATURE,
});

export const RemediationClaimSchema = ClaimObjectSchema;
export type RemediationClaim = z.infer<typeof RemediationClaimSchema>;
type UnsignedClaim = Omit<RemediationClaim, "signature">;

// ---------------------------------------------------------------------------
// Signing primitives
// ---------------------------------------------------------------------------

const signingInput = (domain: string, unsigned: unknown): Buffer => Buffer.from(domain + canonicalJson(unsigned), "utf8");

function signRecord(domain: string, unsigned: unknown, signer: SigningKey): string {
  return sign(null, signingInput(domain, unsigned), signer.privateKey).toString("base64url");
}

function checkSignature(domain: string, record: { readonly signature: string }, key: PublicVerificationKey): boolean {
  const { signature, ...unsigned } = record;
  const bytes = Buffer.from(signature, "base64url");
  return bytes.length === 64 && bytes.toString("base64url") === signature && verify(null, signingInput(domain, unsigned), key.publicKey, bytes);
}

export const hexEqual = (a: string, b: string): boolean => {
  const x = Buffer.from(a, "hex");
  const y = Buffer.from(b, "hex");
  return x.length === 32 && y.length === 32 && timingSafeEqual(x, y);
};

export type KeyInput = string | PublicVerificationKey;

function toKey(input: KeyInput): PublicVerificationKey | null {
  try {
    return typeof input === "string" ? loadPublicKey(input) : input;
  } catch {
    return null;
  }
}

/** sha256 of the full signed receipt: what reversal receipts and claims link to. */
export function originalReceiptHash(receipt: ActionReceipt): string {
  return receiptHash(receipt);
}

const firstIssue = (error: z.ZodError): string => {
  const issue = error.issues[0];
  return `${issue?.path.map(String).join(".") ?? ""}: ${issue?.message ?? "invalid"}`;
};

// ---------------------------------------------------------------------------
// Reversal receipts
// ---------------------------------------------------------------------------

/** Sign a reversal receipt. Throws on an invalid body. */
export function sealReversalReceipt(body: ReversalReceiptBody, signer: SigningKey): ReversalReceipt {
  const unsigned = ReversalObjectSchema.omit({ signature: true }).parse({ ...body, reversalVersion: REVERSAL_VERSION, keyId: signer.keyId });
  return Object.freeze(ReversalReceiptSchema.parse({ ...unsigned, signature: signRecord(REVERSAL_DOMAIN, unsigned, signer) }));
}

export type AccountabilityFailureCode =
  | "INVALID_RECORD"
  | "INVALID_KEY"
  | "KEY_MISMATCH"
  | "BAD_SIGNATURE"
  | "INVALID_RECEIPT"
  | "LINK_MISMATCH"
  | "POLICY_MISMATCH"
  | "PLAN_MISMATCH"
  | "KIND_MISMATCH"
  | "EXCEEDS_LIABILITY_CAP"
  | "CURRENCY_MISMATCH"
  | "INVALID_REVERSAL";

export type VerifyReversalResult =
  | { readonly ok: true; readonly reversal: ReversalReceipt }
  | { readonly ok: false; readonly code: AccountabilityFailureCode; readonly reason: string };

export interface VerifyReversalOptions {
  /** Key that signed the reversal receipt. */
  readonly publicKeyPem: KeyInput;
  /** The original action receipt: checks the cryptographic link (id, hash, policy, plan). */
  readonly originalReceipt?: unknown;
  /** Key of the original receipt (default: publicKeyPem). */
  readonly originalPublicKeyPem?: KeyInput;
}

/** Verify a reversal receipt offline, and its link to the original action. Never throws. */
export function verifyReversalReceipt(reversal: unknown, options: VerifyReversalOptions): VerifyReversalResult {
  try {
    const parsed = ReversalReceiptSchema.safeParse(reversal);
    if (!parsed.success) return { ok: false, code: "INVALID_RECORD", reason: `Reversal receipt does not match the schema (${firstIssue(parsed.error)})` };
    const r = parsed.data;
    const key = toKey(options.publicKeyPem);
    if (key === null) return { ok: false, code: "INVALID_KEY", reason: "The public key is not a valid Ed25519 SPKI PEM" };
    if (r.keyId !== key.keyId) return { ok: false, code: "KEY_MISMATCH", reason: `Reversal was signed by key ${r.keyId}, not ${key.keyId}` };
    if (!checkSignature(REVERSAL_DOMAIN, r, key)) return { ok: false, code: "BAD_SIGNATURE", reason: "Invalid reversal signature (tampered, or signed for another purpose)" };

    if (options.originalReceipt !== undefined) {
      const original = verifyActionReceipt(options.originalReceipt, { publicKeyPem: options.originalPublicKeyPem ?? options.publicKeyPem });
      if (!original.ok) return { ok: false, code: "INVALID_RECEIPT", reason: `Original receipt: ${original.reason}` };
      const link = checkReversalLink(r, original.receipt);
      if (link !== null) return link;
    }
    return { ok: true, reversal: r };
  } catch (err: unknown) {
    return { ok: false, code: "INVALID_RECORD", reason: `Reversal receipt could not be verified: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function checkReversalLink(r: ReversalReceipt, original: ActionReceipt): Extract<VerifyReversalResult, { ok: false }> | null {
  if (r.originalReceiptId !== original.receiptId || r.originalKeyId !== original.keyId || !hexEqual(r.originalReceiptHash, originalReceiptHash(original))) {
    return { ok: false, code: "LINK_MISMATCH", reason: "The reversal does not reference this original receipt" };
  }
  if (!hexEqual(r.policyHash, original.policyHash)) return { ok: false, code: "POLICY_MISMATCH", reason: "The reversal names a different policyHash than the original" };
  const plan = original.compensationPlan;
  if (plan === undefined || plan.tool !== r.tool || plan.server !== r.server || !hexEqual(plan.argumentsHash, r.argumentsHash)) {
    return { ok: false, code: "PLAN_MISMATCH", reason: "The reversal did not execute the original receipt's sealed compensation plan" };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Remediation claims
// ---------------------------------------------------------------------------

export interface CreateClaimInput {
  readonly receipt: unknown;
  /** Key of the receipt (the gateway's receipt key). */
  readonly receiptPublicKeyPem: KeyInput;
  readonly signer: SigningKey;
  readonly claimant: string;
  readonly kind: ClaimKind;
  readonly reason: string;
  readonly claimedAmount?: { readonly amountMinor: number; readonly currency: string };
  /** Required for `compensation_failed`; optional for `dispute`. */
  readonly reversal?: unknown;
  /** Key of the reversal receipt (default: receiptPublicKeyPem). */
  readonly reversalPublicKeyPem?: KeyInput;
  /** Default: a random UUID. */
  readonly claimId?: string;
  readonly now?: Date;
}

export type ClaimResult =
  | { readonly ok: true; readonly claim: RemediationClaim }
  | { readonly ok: false; readonly code: AccountabilityFailureCode; readonly reason: string };

/** Build and sign a remediation claim after verifying everything it binds. Never throws. */
export function createRemediationClaim(input: CreateClaimInput): ClaimResult {
  try {
    const verified = verifyActionReceipt(input.receipt, { publicKeyPem: input.receiptPublicKeyPem });
    if (!verified.ok) return { ok: false, code: "INVALID_RECEIPT", reason: verified.reason };
    const receipt = verified.receipt;
    let reversal: ReversalReceipt | undefined;
    if (input.reversal !== undefined) {
      const rev = verifyReversalReceipt(input.reversal, {
        publicKeyPem: input.reversalPublicKeyPem ?? input.receiptPublicKeyPem,
        originalReceipt: receipt,
        originalPublicKeyPem: input.receiptPublicKeyPem,
      });
      if (!rev.ok) return { ok: false, code: "INVALID_REVERSAL", reason: rev.reason };
      reversal = rev.reversal;
    }
    const unsigned: UnsignedClaim = {
      claimVersion: CLAIM_VERSION,
      claimId: input.claimId ?? randomUUID(),
      issuedAt: (input.now ?? new Date()).toISOString(),
      claimant: input.claimant,
      kind: input.kind,
      reason: input.reason,
      receipt,
      receiptHash: originalReceiptHash(receipt),
      policyHash: receipt.policyHash,
      ...(receipt.integrity !== undefined ? { integrity: receipt.integrity } : {}),
      ...(receipt.taintSources !== undefined ? { taintSources: receipt.taintSources } : {}),
      ...(receipt.accountability !== undefined ? { accountability: receipt.accountability } : {}),
      ...(receipt.reversibility !== undefined ? { reversibility: receipt.reversibility } : {}),
      ...(input.claimedAmount !== undefined ? { claimedAmount: input.claimedAmount } : {}),
      ...(reversal !== undefined ? { reversal } : {}),
      keyId: input.signer.keyId,
    };
    const parsed = ClaimObjectSchema.omit({ signature: true }).safeParse(unsigned);
    if (!parsed.success) return { ok: false, code: "INVALID_RECORD", reason: `Invalid claim (${firstIssue(parsed.error)})` };
    const rules = checkClaimRules(parsed.data);
    if (rules !== null) return rules;
    const claim = Object.freeze(RemediationClaimSchema.parse({ ...parsed.data, signature: signRecord(CLAIM_DOMAIN, parsed.data, input.signer) }));
    return { ok: true, claim };
  } catch (err: unknown) {
    return { ok: false, code: "INVALID_RECORD", reason: `Claim could not be created: ${err instanceof Error ? err.message : String(err)}` };
  }
}

/** Semantic rules shared by creation and verification. */
function checkClaimRules(c: UnsignedClaim): Extract<ClaimResult, { ok: false }> | null {
  const r = c.receipt;
  switch (c.kind) {
    case "irreversible_action":
      if (r.reversibility === "reversible" || r.reversibility === "compensable") {
        return { ok: false, code: "KIND_MISMATCH", reason: `The action is ${r.reversibility}: roll it back (or claim compensation_failed after a failed rollback)` };
      }
      break;
    case "compensation_failed":
      if (c.reversal === undefined || c.reversal.outcome !== "failed") {
        return { ok: false, code: "KIND_MISMATCH", reason: "compensation_failed requires the signed reversal receipt of a failed compensation" };
      }
      break;
    case "dispute":
      break;
    default: {
      const unreachable: never = c.kind;
      return { ok: false, code: "KIND_MISMATCH", reason: `Unknown claim kind ${String(unreachable)}` };
    }
  }
  const cap = r.accountability;
  if (c.claimedAmount !== undefined && cap?.liabilityCapMinor !== undefined && cap.currency !== undefined) {
    if (c.claimedAmount.currency !== cap.currency) {
      return { ok: false, code: "CURRENCY_MISMATCH", reason: `The liability cap is in ${cap.currency}, the claim in ${c.claimedAmount.currency}` };
    }
    if (c.claimedAmount.amountMinor > cap.liabilityCapMinor) {
      return { ok: false, code: "EXCEEDS_LIABILITY_CAP", reason: `Claimed ${c.claimedAmount.amountMinor} exceeds the liability cap of ${cap.liabilityCapMinor} (owner ${cap.owner})` };
    }
  }
  return null;
}

export type VerifyClaimResult =
  | { readonly ok: true; readonly claim: RemediationClaim }
  | { readonly ok: false; readonly code: AccountabilityFailureCode; readonly reason: string };

export interface VerifyClaimOptions {
  /** Key that signed the claim. */
  readonly publicKeyPem: KeyInput;
  /** Key of the embedded receipt (and reversal) (default: publicKeyPem). */
  readonly receiptPublicKeyPem?: KeyInput;
}

/** Verify a remediation claim offline: signature, embedded receipt, bound fields, reversal link and rules. Never throws. */
export function verifyRemediationClaim(claim: unknown, options: VerifyClaimOptions): VerifyClaimResult {
  try {
    const parsed = RemediationClaimSchema.safeParse(claim);
    if (!parsed.success) return { ok: false, code: "INVALID_RECORD", reason: `Claim does not match the schema (${firstIssue(parsed.error)})` };
    const c = parsed.data;
    const key = toKey(options.publicKeyPem);
    if (key === null) return { ok: false, code: "INVALID_KEY", reason: "The public key is not a valid Ed25519 SPKI PEM" };
    if (c.keyId !== key.keyId) return { ok: false, code: "KEY_MISMATCH", reason: `Claim was signed by key ${c.keyId}, not ${key.keyId}` };
    if (!checkSignature(CLAIM_DOMAIN, c, key)) return { ok: false, code: "BAD_SIGNATURE", reason: "Invalid claim signature (tampered, or signed for another purpose)" };

    const receiptKey = options.receiptPublicKeyPem ?? options.publicKeyPem;
    const receipt = verifyActionReceipt(c.receipt, { publicKeyPem: receiptKey });
    if (!receipt.ok) return { ok: false, code: "INVALID_RECEIPT", reason: `Embedded receipt: ${receipt.reason}` };
    const r = receipt.receipt;
    if (!hexEqual(c.receiptHash, originalReceiptHash(r))) return { ok: false, code: "LINK_MISMATCH", reason: "receiptHash does not match the embedded receipt" };
    const bound: readonly [string, unknown, unknown][] = [
      ["policyHash", c.policyHash, r.policyHash],
      ["integrity", c.integrity, r.integrity],
      ["taintSources", c.taintSources, r.taintSources],
      ["accountability", c.accountability, r.accountability],
      ["reversibility", c.reversibility, r.reversibility],
    ];
    for (const [field, claimed, actual] of bound) {
      if (canonicalJson(claimed ?? null) !== canonicalJson(actual ?? null)) {
        return { ok: false, code: field === "policyHash" ? "POLICY_MISMATCH" : "LINK_MISMATCH", reason: `${field} differs from the embedded receipt` };
      }
    }
    if (c.reversal !== undefined) {
      const rev = verifyReversalReceipt(c.reversal, { publicKeyPem: receiptKey, originalReceipt: r, originalPublicKeyPem: receiptKey });
      if (!rev.ok) return { ok: false, code: "INVALID_REVERSAL", reason: rev.reason };
    }
    const rules = checkClaimRules(c);
    if (rules !== null) return rules;
    return { ok: true, claim: c };
  } catch (err: unknown) {
    return { ok: false, code: "INVALID_RECORD", reason: `Claim could not be verified: ${err instanceof Error ? err.message : String(err)}` };
  }
}

// ---------------------------------------------------------------------------
// Whole chain
// ---------------------------------------------------------------------------

export type AccountabilityStatus = "active" | "reversed" | "compensation_failed" | "claimed";

export interface AccountabilityChainInput {
  readonly receipt: unknown;
  readonly reversal?: unknown;
  readonly claim?: unknown;
  /** Key of the receipt and reversal. */
  readonly publicKeyPem: KeyInput;
  /** Key of the claim (default: publicKeyPem). */
  readonly claimPublicKeyPem?: KeyInput;
}

export type AccountabilityChainResult =
  | {
      readonly ok: true;
      readonly status: AccountabilityStatus;
      readonly receipt: ActionReceipt;
      readonly reversal?: ReversalReceipt;
      readonly claim?: RemediationClaim;
      readonly policyHash: string;
    }
  | { readonly ok: false; readonly stage: "receipt" | "reversal" | "claim"; readonly code: AccountabilityFailureCode; readonly reason: string };

/**
 * Verify an action receipt and whatever followed it (a reversal receipt, a
 * remediation claim), and that they all link to the same action and policy.
 * Never throws.
 */
export function verifyAccountabilityChain(input: AccountabilityChainInput): AccountabilityChainResult {
  const receipt = verifyActionReceipt(input.receipt, { publicKeyPem: input.publicKeyPem });
  if (!receipt.ok) return { ok: false, stage: "receipt", code: "INVALID_RECEIPT", reason: receipt.reason };
  const r = receipt.receipt;
  let reversal: ReversalReceipt | undefined;
  if (input.reversal !== undefined) {
    const rev = verifyReversalReceipt(input.reversal, { publicKeyPem: input.publicKeyPem, originalReceipt: r });
    if (!rev.ok) return { ok: false, stage: "reversal", code: rev.code, reason: rev.reason };
    reversal = rev.reversal;
  }
  let claim: RemediationClaim | undefined;
  if (input.claim !== undefined) {
    const verified = verifyRemediationClaim(input.claim, { publicKeyPem: input.claimPublicKeyPem ?? input.publicKeyPem, receiptPublicKeyPem: input.publicKeyPem });
    if (!verified.ok) return { ok: false, stage: "claim", code: verified.code, reason: verified.reason };
    claim = verified.claim;
    if (!hexEqual(claim.receiptHash, originalReceiptHash(r))) return { ok: false, stage: "claim", code: "LINK_MISMATCH", reason: "The claim is about a different action receipt" };
    if (reversal !== undefined && claim.reversal !== undefined && claim.reversal.reversalId !== reversal.reversalId) {
      return { ok: false, stage: "claim", code: "LINK_MISMATCH", reason: "The claim cites a different reversal receipt" };
    }
  }
  const status: AccountabilityStatus =
    claim !== undefined ? "claimed" : reversal === undefined ? "active" : reversal.outcome === "compensated" ? "reversed" : "compensation_failed";
  return {
    ok: true,
    status,
    receipt: r,
    ...(reversal !== undefined ? { reversal } : {}),
    ...(claim !== undefined ? { claim } : {}),
    policyHash: r.policyHash,
  };
}
