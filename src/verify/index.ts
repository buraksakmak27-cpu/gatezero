/**
 * gatezero-core/verify: the counterparty side of the GateZero trust network.
 * Verify incoming AI agent requests (who initiated them, proof that the caller
 * holds the leaf key, revocation, spend mandates) with zero runtime services.
 */
export * from "./envelope.js";
export * from "./registry.js";
export * from "./verifier.js";
// Offline accountability verification: action receipt -> reversal receipt / remediation claim.
export {
  verifyAccountabilityChain,
  verifyRemediationClaim,
  verifyReversalReceipt,
  RemediationClaimSchema,
  ReversalReceiptSchema,
  type AccountabilityChainResult,
  type AccountabilityStatus,
  type RemediationClaim,
  type ReversalReceipt,
  type VerifyClaimResult,
  type VerifyReversalResult,
} from "../accountability/records.js";
