/**
 * Accountability primitives shared by the gateway, receipts, reversal
 * receipts and remediation claims. No imports of receipts here (receipts
 * import this module).
 */
import { z } from "zod";

export const REVERSIBILITY = ["reversible", "compensable", "irreversible"] as const;
export type Reversibility = (typeof REVERSIBILITY)[number];
export const ReversibilitySchema = z.enum(REVERSIBILITY);

const HEX64 = z.string().regex(/^[0-9a-f]{64}$/, "64 lowercase hex characters");
const ISO_UTC = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, "ISO-8601 UTC timestamp (…Z)");
const CURRENCY = z.string().regex(/^[A-Z]{3}$/, "3-letter currency code");
const MINOR = z.number().refine(Number.isSafeInteger, "safe integer").refine((n) => n >= 0, "non-negative");

/** Who answers for a call, and up to what amount (integer minor units). */
export const AccountabilitySchema = z
  .strictObject({
    owner: z.string().min(1).max(128),
    liabilityCapMinor: MINOR.optional(),
    currency: CURRENCY.optional(),
  })
  .refine((a) => (a.liabilityCapMinor === undefined) === (a.currency === undefined), "liabilityCapMinor and currency must be given together");

export type Accountability = z.infer<typeof AccountabilitySchema>;

/** Upper bound on the size of the mapped compensation arguments (canonical JSON bytes). */
export const MAX_COMPENSATION_ARGS_BYTES = 8 * 1024;

/**
 * The compensating action, resolved and sealed when the original call
 * succeeded: exactly which tool to call, with exactly which arguments, until when.
 */
export const CompensationPlanSchema = z.strictObject({
  server: z.string().min(1).max(64),
  tool: z.string().min(1).max(256),
  arguments: z.record(z.string().min(1).max(64), z.unknown()),
  /** sha256(canonicalJson(arguments)). */
  argumentsHash: HEX64,
  expiresAt: ISO_UTC,
});

export type CompensationPlan = z.infer<typeof CompensationPlanSchema>;

/** What the audit log records about a plan: no argument values (they are in the redacted `arguments` already). */
export const CompensationPlanSummarySchema = z.strictObject({
  server: z.string().min(1).max(64),
  tool: z.string().min(1).max(256),
  argumentsHash: HEX64,
  expiresAt: ISO_UTC,
});

export type CompensationPlanSummary = z.infer<typeof CompensationPlanSummarySchema>;

export const ClaimAmountSchema = z.strictObject({ amountMinor: MINOR, currency: CURRENCY });
export type ClaimAmount = z.infer<typeof ClaimAmountSchema>;
