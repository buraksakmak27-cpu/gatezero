/**
 * gatezero-core/verify: the counterparty side of the GateZero trust network.
 * Verify incoming AI agent requests (who initiated them, proof that the caller
 * holds the leaf key, revocation, spend mandates) with zero runtime services.
 */
export * from "./envelope.js";
export * from "./registry.js";
export * from "./verifier.js";
