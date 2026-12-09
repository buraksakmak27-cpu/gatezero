/**
 * Portable Cryptographic Action Receipts.
 *
 * A receipt is a compact, self-contained, Ed25519-signed statement that
 * GateZero authorized and executed ONE tool call:
 *   - what ran:          server, tool, argsHash = sha256(canonicalJson(raw arguments)),
 *                        resultHash = sha256(canonicalJson(scrubbed result))
 *   - under which policy: policyHash, matchedRuleId, effect
 *   - who approved it:    approval { approvalId, approverId, approvedAt, argsHash }
 *   - who initiated it:   delegation { rootPrincipal, subject, depth, chainPath }
 *   - audit link:         auditSeq + auditEntryHash of the `execution_result` entry
 *   - accountability:     reversibility, accountable owner + liability cap, and for
 *                         compensable calls a sealed compensationPlan (compensating
 *                         tool, mapped arguments, argumentsHash, expiresAt)
 *   - information flow:   integrity ("trusted" | "untrusted") of the agent session
 *                         when the call was authorized, taintSources (provenance),
 *                         declassifiedBy (the approver who released a tainted call)
 *
 * It contains ONLY hashes of arguments and results, never raw values or
 * credentials. Anyone with the gateway's public key can verify it offline,
 * and a counterparty that knows the arguments (or result) it received can
 * check them against the hashes.
 *
 * Signature: Ed25519 over "gatezero-receipt-v1\n" + canonicalJson(receipt
 * without `signature`). The domain prefix makes audit-entry, checkpoint and
 * delegation signatures unusable as receipt signatures (and vice versa).
 */
import { sign, timingSafeEqual, verify } from "node:crypto";
import { z } from "zod";
import { KEY_ID_PATTERN, loadPublicKey, SIGNATURE_PATTERN, type PublicVerificationKey, type SigningKey } from "../audit/signing.js";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { SessionIntegritySchema, TaintSourcesSchema } from "../ifc/session.js";
import { AccountabilitySchema, CompensationPlanSchema, ReversibilitySchema } from "../accountability/types.js";

export const RECEIPT_DOMAIN = "gatezero-receipt-v1\n";
export const RECEIPT_VERSION = "1.0";

const HEX64 = z.string().regex(/^[0-9a-f]{64}$/, "64 lowercase hex characters");
const ISO_UTC = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, "ISO-8601 UTC timestamp (…Z)");
const UUID = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, "UUID");
const Text = (max: number) => z.string().min(1).max(max);

export const ReceiptApprovalSchema = z.strictObject({
  approvalId: z.string().regex(/^[0-9a-f]{32}$/, "approvalId"),
  approverId: Text(128),
  approvedAt: ISO_UTC,
  /** The argument hash the human approval was bound to (must equal the receipt's argsHash). */
  argsHash: HEX64,
});

export const ReceiptDelegationSchema = z.strictObject({
  rootPrincipal: Text(256),
  subject: Text(256),
  depth: z.number().int().min(0).max(16),
  chainPath: z.array(Text(256)).min(1).max(17),
});

const ReceiptObjectSchema = z.strictObject({
  receiptVersion: z.literal(RECEIPT_VERSION),
  receiptId: UUID,
  requestId: UUID,
  issuedAt: ISO_UTC,
  server: Text(64),
  tool: Text(256),
  argsHash: HEX64,
  resultHash: HEX64,
  isError: z.boolean(),
  policyHash: HEX64,
  matchedRuleId: Text(128),
  effect: z.enum(["allow", "require_approval"]),
  approval: ReceiptApprovalSchema.optional(),
  delegation: ReceiptDelegationSchema.optional(),
  /** Amount committed against the budget for this call (integer minor units). */
  spend: z
    .strictObject({
      amountMinor: z.number().refine(Number.isSafeInteger, "safe integer").refine((n) => n >= 0, "non-negative"),
      currency: z.string().regex(/^[A-Z]{3}$/, "currency code"),
    })
    .optional(),
  /** Session integrity when the call was authorized (absent in pre-IFC receipts). */
  integrity: SessionIntegritySchema.optional(),
  taintSources: TaintSourcesSchema.optional(),
  declassifiedBy: Text(128).optional(),
  /** How the action can be undone (absent in pre-accountability receipts). */
  reversibility: ReversibilitySchema.optional(),
  accountability: AccountabilitySchema.optional(),
  /** Sealed compensating action (compensable, successful calls only). */
  compensationPlan: CompensationPlanSchema.optional(),
  auditSeq: z.number().int().positive(),
  auditEntryHash: HEX64,
  keyId: z.string().regex(KEY_ID_PATTERN, "keyId"),
  signature: z.string().regex(SIGNATURE_PATTERN, "Ed25519 signature (base64url)"),
});

export const ActionReceiptSchema = ReceiptObjectSchema.superRefine((r, ctx) => {
  // Internal consistency: a human-approved receipt must carry its approval, bound to the same arguments.
  if (r.effect === "require_approval" && r.approval === undefined) {
    ctx.addIssue({ code: "custom", path: ["approval"], message: "require_approval receipts must include the approval" });
  }
  if (r.effect === "allow" && r.approval !== undefined) {
    ctx.addIssue({ code: "custom", path: ["approval"], message: "allow receipts must not include an approval" });
  }
  if (r.approval !== undefined && r.approval.argsHash !== r.argsHash) {
    ctx.addIssue({ code: "custom", path: ["approval", "argsHash"], message: "approval was bound to different arguments" });
  }
  // IFC consistency: provenance only on tainted receipts; declassification only by the approver of this call.
  if (r.integrity === "untrusted" && (r.taintSources === undefined || r.taintSources.length === 0)) {
    ctx.addIssue({ code: "custom", path: ["taintSources"], message: "untrusted receipts must name their taint sources" });
  }
  if (r.integrity !== "untrusted" && r.taintSources !== undefined && r.taintSources.length > 0) {
    ctx.addIssue({ code: "custom", path: ["taintSources"], message: "only untrusted receipts may carry taint sources" });
  }
  if (r.declassifiedBy !== undefined && (r.integrity !== "untrusted" || r.approval === undefined || r.approval.approverId !== r.declassifiedBy)) {
    ctx.addIssue({ code: "custom", path: ["declassifiedBy"], message: "declassifiedBy must be the approver of an untrusted, human-approved call" });
  }
  if (r.compensationPlan !== undefined) {
    const plan = r.compensationPlan;
    if (r.reversibility !== "compensable" || r.isError) {
      ctx.addIssue({ code: "custom", path: ["compensationPlan"], message: "only successful compensable calls carry a compensation plan" });
    }
    if (plan.server !== r.server) ctx.addIssue({ code: "custom", path: ["compensationPlan", "server"], message: "compensation must run on the same server" });
    let hash: string | undefined;
    try {
      hash = sha256Hex(canonicalJson(plan.arguments));
    } catch {
      hash = undefined;
    }
    if (hash !== plan.argumentsHash) ctx.addIssue({ code: "custom", path: ["compensationPlan", "argumentsHash"], message: "argumentsHash does not match the plan's arguments" });
  }
  if (r.delegation !== undefined) {
    const path = r.delegation.chainPath;
    if (path[0] !== r.delegation.rootPrincipal || path[path.length - 1] !== r.delegation.subject || path.length !== r.delegation.depth + 2) {
      ctx.addIssue({ code: "custom", path: ["delegation"], message: "delegation chainPath is inconsistent with rootPrincipal / subject / depth" });
    }
  }
});

export type ActionReceipt = z.infer<typeof ActionReceiptSchema>;
/** What the gateway supplies; receiptVersion, keyId and signature are added on issue. */
export type ActionReceiptBody = Omit<ActionReceipt, "receiptVersion" | "keyId" | "signature">;

/** sha256Hex(canonicalJson(value)): the hash used for argsHash and resultHash. */
export function receiptHash(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

/**
 * The part of a CallToolResult that `resultHash` commits to: the result as
 * returned to the agent, minus `_meta.gatezero` (where the receipt itself is
 * attached), and minus `_meta` if nothing else is left in it.
 */
export function resultForReceipt(result: unknown): unknown {
  if (typeof result !== "object" || result === null || Array.isArray(result) || !Object.hasOwn(result, "_meta")) return result;
  const { _meta, ...rest } = result as Record<string, unknown>;
  if (typeof _meta !== "object" || _meta === null || Array.isArray(_meta)) return { ...rest, _meta };
  const meta = { ..._meta } as Record<string, unknown>;
  delete meta["gatezero"];
  return Object.keys(meta).length > 0 ? { ...rest, _meta: meta } : rest;
}

const message = (unsigned: Omit<ActionReceipt, "signature">): Buffer => Buffer.from(RECEIPT_DOMAIN + canonicalJson(unsigned), "utf8");

/** Sign a receipt. Throws on an invalid body (never signs something that would not verify). */
export function issueActionReceipt(body: ActionReceiptBody, signer: SigningKey): ActionReceipt {
  const unsigned = ReceiptObjectSchema.omit({ signature: true }).parse({ ...body, receiptVersion: RECEIPT_VERSION, keyId: signer.keyId });
  const signature = sign(null, message(unsigned), signer.privateKey).toString("base64url");
  return Object.freeze(ActionReceiptSchema.parse({ ...unsigned, signature }));
}

export type ReceiptFailureCode = "INVALID_RECEIPT" | "INVALID_KEY" | "KEY_MISMATCH" | "BAD_SIGNATURE" | "ARGS_MISMATCH" | "RESULT_MISMATCH";

export type ReceiptVerifyResult =
  | { readonly ok: true; readonly receipt: ActionReceipt }
  | { readonly ok: false; readonly code: ReceiptFailureCode; readonly reason: string };

export interface VerifyReceiptOptions {
  /** The gateway's Ed25519 public key (SPKI PEM or a loaded key). */
  readonly publicKeyPem: string | PublicVerificationKey;
  /** Arguments the verifier believes were executed; checked against argsHash. */
  readonly expectedArgs?: unknown;
  /** Result the verifier received; checked against resultHash (`_meta.gatezero` is ignored). */
  readonly expectedResult?: unknown;
}

const hexEqual = (a: string, b: string): boolean => {
  const x = Buffer.from(a, "hex");
  const y = Buffer.from(b, "hex");
  return x.length === 32 && y.length === 32 && timingSafeEqual(x, y);
};

/** Verify a receipt offline. Never throws. */
export function verifyActionReceipt(receipt: unknown, options: VerifyReceiptOptions): ReceiptVerifyResult {
  try {
    return verifyUnsafe(receipt, options);
  } catch (err: unknown) {
    return { ok: false, code: "INVALID_RECEIPT", reason: `Receipt could not be verified: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function verifyUnsafe(receipt: unknown, options: VerifyReceiptOptions): ReceiptVerifyResult {
  const parsed = ActionReceiptSchema.safeParse(receipt);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return { ok: false, code: "INVALID_RECEIPT", reason: `Receipt does not match the schema (${issue?.path.map(String).join(".") ?? ""}: ${issue?.message ?? "invalid"})` };
  }
  const r = parsed.data;

  let key: PublicVerificationKey;
  try {
    key = typeof options.publicKeyPem === "string" ? loadPublicKey(options.publicKeyPem) : options.publicKeyPem;
  } catch {
    return { ok: false, code: "INVALID_KEY", reason: "The public key is not a valid Ed25519 SPKI PEM" };
  }
  if (r.keyId !== key.keyId) return { ok: false, code: "KEY_MISMATCH", reason: `Receipt was signed by key ${r.keyId}, not ${key.keyId}` };

  const { signature, ...unsigned } = r;
  const bytes = Buffer.from(signature, "base64url");
  if (bytes.length !== 64 || bytes.toString("base64url") !== signature || !verify(null, message(unsigned), key.publicKey, bytes)) {
    return { ok: false, code: "BAD_SIGNATURE", reason: "Invalid receipt signature (tampered, or signed for another purpose)" };
  }

  if (Object.hasOwn(options, "expectedArgs") && !hexEqual(receiptHash(options.expectedArgs ?? {}), r.argsHash)) {
    return { ok: false, code: "ARGS_MISMATCH", reason: "The supplied arguments do not match argsHash" };
  }
  if (Object.hasOwn(options, "expectedResult") && !hexEqual(receiptHash(resultForReceipt(options.expectedResult)), r.resultHash)) {
    return { ok: false, code: "RESULT_MISMATCH", reason: "The supplied result does not match resultHash" };
  }
  return { ok: true, receipt: r };
}
