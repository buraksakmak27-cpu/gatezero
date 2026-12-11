/**
 * Deterministic control evaluation: `(evidence) -> control results`.
 *
 * Pure: no I/O, no clock, no network. Each control is a list of
 * requirements; the status is
 *   - evidenced       every requirement is met (and backed by policy hash /
 *                     verified audit / verified signatures where it says so),
 *   - partial         at least one CORE requirement is met, some are not,
 *   - not_configured  no core requirement is met.
 * Every unmet requirement yields exactly one actionable 1-line gap. A runtime
 * control never counts as evidenced without a verified audit log.
 */
import { COMPLIANCE_FRAMEWORKS, type ComplianceFrameworkId, type ControlDefinition } from "./frameworks.js";
import type { AuditStats, AuditVerification, PolicyFacts, RecordStats } from "./evidence.js";

export const CONTROL_STATUSES = ["evidenced", "partial", "not_configured"] as const;
export type ControlStatus = (typeof CONTROL_STATUSES)[number];

/** Machine-verifiable metric values: never raw arguments, results, reasons or secrets. */
export type EvidenceValue = string | number | boolean | null | readonly string[] | Readonly<Record<string, number>>;
export type ControlEvidence = Readonly<Record<string, EvidenceValue>>;

export interface ControlResult {
  readonly id: string;
  readonly title: string;
  readonly status: ControlStatus;
  readonly evidence: ControlEvidence;
  readonly gaps: readonly string[];
}

export interface StatusCounts {
  readonly evidenced: number;
  readonly partial: number;
  readonly not_configured: number;
}

export interface FrameworkResult {
  readonly framework: ComplianceFrameworkId;
  readonly title: string;
  readonly summary: StatusCounts;
  readonly controls: readonly ControlResult[];
}

export interface ComplianceEvidence {
  readonly policy: PolicyFacts;
  readonly audit: AuditVerification;
  readonly auditStats: AuditStats;
  readonly records: RecordStats;
}

interface Requirement {
  readonly met: boolean;
  readonly gap: string;
  /** At least one core requirement must be met for the control to count as configured at all. */
  readonly core?: boolean;
}

interface ControlSpec {
  readonly requirements: readonly Requirement[];
  readonly evidence: ControlEvidence;
}

function decide(def: ControlDefinition, spec: ControlSpec): ControlResult {
  const gaps = spec.requirements.filter((r) => !r.met).map((r) => r.gap);
  const coreMet = spec.requirements.some((r) => r.core === true && r.met);
  const status: ControlStatus = gaps.length === 0 ? "evidenced" : coreMet ? "partial" : "not_configured";
  return Object.freeze({ id: def.id, title: def.title, status, evidence: Object.freeze({ ...spec.evidence }), gaps: Object.freeze(gaps) });
}

export function countStatuses(controls: readonly { readonly status: ControlStatus }[]): StatusCounts {
  const counts = { evidenced: 0, partial: 0, not_configured: 0 };
  for (const c of controls) counts[c.status]++;
  return counts;
}

// ---------------------------------------------------------------------------
// Shared requirements
// ---------------------------------------------------------------------------

function auditVerified(ev: ComplianceEvidence, what: string): Requirement {
  const a = ev.audit;
  if (!a.provided) return { met: false, gap: `No audit log supplied: pass --audit <audit.jsonl> to evidence ${what}.` };
  if (a.signatureStatus === "invalid") {
    return { met: false, gap: `Audit log signatures failed verification at line ${a.failedLine ?? 0}: investigate forged entries before relying on ${what}.` };
  }
  if (!a.chainValid) return { met: false, gap: `Audit log failed hash-chain verification at line ${a.failedLine ?? 0}: investigate tampering before relying on ${what}.` };
  if (ev.auditStats.entryCount === 0) return { met: false, gap: `The audit log is empty: run the gateway so decisions evidencing ${what} are recorded.` };
  return { met: true, gap: "" };
}

function auditSigned(ev: ComplianceEvidence): Requirement {
  switch (ev.audit.signatureStatus) {
    case "verified":
      return { met: true, gap: "" };
    case "unverified":
      return { met: false, gap: "Audit entries are signed but no public key was given: pass --key or --public-key to verify the Ed25519 signatures." };
    case "unsigned":
      return { met: false, gap: "Audit entries are not Ed25519-signed: run the gateway with --signing-key-env / --signing-key-file." };
    case "invalid":
    case null:
      return { met: false, gap: "Audit entry signatures are not verified: supply a valid, signed audit log and its public key." };
    default: {
      const never: never = ev.audit.signatureStatus;
      return never;
    }
  }
}

function recordsValid(ev: ComplianceEvidence): Requirement {
  const r = ev.records;
  if (r.invalidRecords > 0) return { met: false, gap: `${r.invalidRecords} receipt/reversal/claim file(s) failed schema or signature verification: investigate before submitting this evidence.` };
  if (r.unverifiedRecords > 0) return { met: false, gap: `${r.unverifiedRecords} signed record(s) could not be verified: pass --key or --public-key.` };
  return { met: true, gap: "" };
}

const auditEvidence = (ev: ComplianceEvidence): ControlEvidence => ({
  auditChainValid: ev.audit.chainValid,
  auditEntryCount: ev.auditStats.entryCount,
});

const anomalyCount = (s: AuditStats, ...codes: string[]): number => codes.reduce((n, c) => n + (s.blockedEventsByCode[c] ?? 0), 0);

// ---------------------------------------------------------------------------
// Controls
// ---------------------------------------------------------------------------

type Evaluator = (ev: ComplianceEvidence) => ControlSpec;

const ifcConfigured = (p: PolicyFacts): Requirement => ({
  core: true,
  met: p.untrustedSourceRules > 0,
  gap: "No rule marks an untrusted source: set untrusted_source: true (with taint_labels) on tools that ingest external content.",
});
const ifcIsolation = (p: PolicyFacts): Requirement => ({
  core: true,
  met: p.isolateUntrustedFlow || p.requiresTrustedContextRules > 0,
  gap: "Tainted sessions are not isolated: set isolate_untrusted_flow: true or requires_trusted_context on state-changing rules.",
});
const redactionConfigured = (p: PolicyFacts): Requirement => ({
  core: true,
  met: p.redactionDetectors > 0 || p.redactionKeys > 0,
  gap: "No audit/response redaction configured: add audit.redact.detectors (and keys) so secrets and PII are scrubbed.",
});
const brokerConfigured = (p: PolicyFacts): Requirement => ({
  core: true,
  met: p.oauth2Providers + p.ephemeralProviders > 0 || p.vaultCredentialRefs + p.brokerCredentialRefs > 0,
  gap: "No credential broker or vault in use: add a broker: block (OAuth 2.1 scoped tokens) or { from: vault } credentials.",
});
const noStandingSecrets = (p: PolicyFacts): Requirement => ({
  met: p.envCredentialRefs + p.fileCredentialRefs === 0,
  gap: `${p.envCredentialRefs + p.fileCredentialRefs} credential(s) are still standing host env/file secrets: move them into the vault (gatezero vault set) or a broker provider.`,
});
const noPlaintext = (p: PolicyFacts): Requirement => ({
  met: p.plaintextSecretFindings === 0,
  gap: `${p.plaintextSecretFindings} plaintext credential(s) in the policy: replace them with { from: vault | env } references and rotate them.`,
});
const pinningEnforced = (p: PolicyFacts): Requirement => ({
  core: true,
  met: p.schemaPinningConfigured && p.schemaPinningMode === "enforce",
  gap: p.schemaPinningConfigured ? "Schema pinning is in warn mode: set schema_pinning.mode: enforce." : "Tool schema pinning is off: add schema_pinning (run gatezero pin to record digests).",
});
const toolsPinned = (p: PolicyFacts): Requirement => ({
  met: p.pinnedToolsCount > 0 && p.unpinnedServerIds.length === 0,
  gap:
    p.pinnedToolsCount === 0
      ? "No tool definitions are pinned: run gatezero pin and add the sha256 digests to schema_pins."
      : `Server(s) without pinned tools: ${p.unpinnedServerIds.join(", ")}: run gatezero pin for them.`,
});
const poisoningOn = (p: PolicyFacts): Requirement => ({
  met: p.schemaPinningConfigured && p.detectToolPoisoning,
  gap: "Tool-poisoning detection is off: set schema_pinning.detect_tool_poisoning: true.",
});

const CONTROLS: Readonly<Record<string, Evaluator>> = {
  // ----- AIUC-1 -------------------------------------------------------------
  "AIUC-1.1": (ev) => {
    const p = ev.policy;
    const s = ev.auditStats;
    return {
      requirements: [
        ifcConfigured(p),
        ifcIsolation(p),
        auditVerified(ev, "data-flow isolation"),
        { met: s.entriesWithIntegrity > 0 || !ev.audit.chainValid, gap: "No audit entry records session integrity: upgrade the gateway so IFC state is logged on every decision." },
      ],
      evidence: {
        untrustedSourceRules: p.untrustedSourceRules,
        requiresTrustedContextRules: p.requiresTrustedContextRules,
        isolateUntrustedFlow: p.isolateUntrustedFlow,
        ...auditEvidence(ev),
        entriesWithIntegrity: s.entriesWithIntegrity,
        untrustedSessionEntries: s.untrustedSessionEntries,
        taintViolations: anomalyCount(s, "TAINT_VIOLATION"),
        declassifiedCalls: s.declassifiedCalls,
      },
    };
  },
  "AIUC-1.2": (ev) => {
    const p = ev.policy;
    const s = ev.auditStats;
    return {
      requirements: [
        { core: true, met: p.budgetConfigured, gap: "No spend envelope: add a budget block with max_per_call_minor and window_limit_minor (integer minor units)." },
        { core: true, met: p.liabilityCapRules > 0, gap: "No liability cap: set accountability.liability_cap_cents (+ currency) on rules that move money or data." },
        auditVerified(ev, "spend enforcement"),
      ],
      evidence: {
        budgetConfigured: p.budgetConfigured,
        currency: p.budgetCurrency,
        maxPerCallMinor: p.maxPerCallMinor,
        windowLimitMinor: p.windowLimitMinor,
        approvalThresholdMinor: p.approvalThresholdMinor,
        liabilityCapRules: p.liabilityCapRules,
        ...auditEvidence(ev),
        meteredEntries: s.entriesWithSpend,
        budgetExhaustedCount: anomalyCount(s, "BUDGET_EXHAUSTED"),
        perCallCapDenials: anomalyCount(s, "EXCEEDS_PER_CALL_CAP", "MANDATE_EXCEEDED"),
      },
    };
  },
  "AIUC-1.3": (ev) => {
    const p = ev.policy;
    const e = ev.auditStats.eventCounts;
    return {
      requirements: [
        { core: true, met: p.approvalRules > 0, gap: "No human-in-the-loop: add require_approval rules for high-risk tools." },
        auditVerified(ev, "human approvals"),
      ],
      evidence: {
        approvalRules: p.approvalRules,
        maxApprovalTtlSeconds: p.maxApprovalTtlSeconds,
        approvalBinding: "tool+server+sha256(canonical-args)+ttl, single-use, constant-time compare",
        ...auditEvidence(ev),
        approvalsRequested: e["approval_requested"] ?? 0,
        approvalsGranted: e["approval_granted"] ?? 0,
        approvalsDenied: e["approval_denied"] ?? 0,
        approvalsExpired: e["approval_expired"] ?? 0,
      },
    };
  },
  "AIUC-1.4": (ev) => {
    const p = ev.policy;
    const s = ev.auditStats;
    return {
      requirements: [pinningEnforced(p), poisoningOn(p), toolsPinned(p)],
      evidence: {
        schemaPinningMode: p.schemaPinningMode,
        detectToolPoisoning: p.detectToolPoisoning,
        pinnedToolsCount: p.pinnedToolsCount,
        serversCount: p.serversCount,
        unpinnedServers: p.unpinnedServerIds,
        ...auditEvidence(ev),
        schemaDriftEvents: anomalyCount(s, "TOOL_SCHEMA_DRIFT", "TOOL_SCHEMA_UNVERIFIED"),
        poisoningEvents: anomalyCount(s, "TOOL_POISONING_DETECTED"),
      },
    };
  },
  "AIUC-1.5": (ev) => {
    const p = ev.policy;
    const s = ev.auditStats;
    return {
      requirements: [brokerConfigured(p), noStandingSecrets(p), noPlaintext(p), redactionConfigured(p)],
      evidence: {
        oauth2Providers: p.oauth2Providers,
        ephemeralProviders: p.ephemeralProviders,
        brokerBoundRules: p.brokerBoundRules,
        vaultCredentialRefs: p.vaultCredentialRefs,
        brokerCredentialRefs: p.brokerCredentialRefs,
        envCredentialRefs: p.envCredentialRefs,
        fileCredentialRefs: p.fileCredentialRefs,
        plaintextSecretFindings: p.plaintextSecretFindings,
        redactionDetectors: p.redactionDetectors,
        ...auditEvidence(ev),
        redactionCount: s.redactionCount,
        brokerTokenEventsCount: s.brokerTokenEventsCount,
      },
    };
  },
  "AIUC-1.6": (ev) => {
    const p = ev.policy;
    const r = ev.records;
    return {
      requirements: [
        { core: true, met: p.compensationRules > 0, gap: "No rollback plans: add compensation (tool + arg_map) to rules whose actions can be undone." },
        { core: true, met: p.accountabilityRules > 0, gap: "No accountable owner: set accountability.owner on rules that change state." },
        { met: r.signedReceiptsCount > 0, gap: r.provided ? "No verified ActionReceipt in --receipts: run the gateway with a signing key so receipts are issued." : "No receipts supplied: pass --receipts <dir> with signed ActionReceipts / ReversalReceipts / RemediationClaims." },
        recordsValid(ev),
        auditVerified(ev, "the accountability chain"),
      ],
      evidence: {
        compensationRules: p.compensationRules,
        accountabilityRules: p.accountabilityRules,
        irreversibleRules: p.irreversibleRules,
        ...auditEvidence(ev),
        signedReceiptsCount: r.signedReceiptsCount,
        receiptsWithCompensationPlan: r.receiptsWithCompensationPlan,
        reversalsCount: r.reversalsCount,
        claimsCount: r.claimsCount,
        invalidRecords: r.invalidRecords,
      },
    };
  },

  // ----- DORA ---------------------------------------------------------------
  "DORA-Art6": (ev) => {
    const p = ev.policy;
    const s = ev.auditStats;
    return {
      requirements: [
        { core: true, met: p.defaultDecision === "deny" && p.rulesCount > 0, gap: "The policy has no rules: everything is denied, define explicit allow / approval rules." },
        auditVerified(ev, "policy-bound decisions"),
        { met: s.entriesUnderCurrentPolicy > 0 || !ev.audit.chainValid, gap: "No audit entry is bound to this policy's hash: the log was produced under a different policy version." },
      ],
      evidence: {
        defaultDecision: p.defaultDecision,
        failClosed: true,
        policyHash: p.policyHash,
        rulesCount: p.rulesCount,
        ...auditEvidence(ev),
        entriesUnderCurrentPolicy: s.entriesUnderCurrentPolicy,
        distinctPolicyHashes: s.distinctPolicyHashes,
        gatewayErrorsDenied: s.gatewayErrors,
      },
    };
  },
  "DORA-Art9": (ev) => {
    const p = ev.policy;
    return {
      requirements: [ifcConfigured(p), redactionConfigured(p), brokerConfigured(p), pinningEnforced(p)],
      evidence: {
        untrustedSourceRules: p.untrustedSourceRules,
        isolateUntrustedFlow: p.isolateUntrustedFlow,
        redactionDetectors: p.redactionDetectors,
        redactionKeys: p.redactionKeys,
        oauth2Providers: p.oauth2Providers,
        brokerBoundRules: p.brokerBoundRules,
        schemaPinningMode: p.schemaPinningMode,
        pinnedToolsCount: p.pinnedToolsCount,
      },
    };
  },
  "DORA-Art10": (ev) => {
    const p = ev.policy;
    const s = ev.auditStats;
    return {
      requirements: [
        { core: true, met: p.auditConfigured || ev.audit.provided, gap: "No audit sink: add audit: { sink: file, path, hash_chain: true } to the policy." },
        auditVerified(ev, "detection"),
        auditSigned(ev),
        poisoningOn(p),
      ],
      evidence: {
        ...auditEvidence(ev),
        auditSignatureStatus: ev.audit.signatureStatus,
        auditHeadHash: ev.audit.headHash,
        schemaDriftEvents: anomalyCount(s, "TOOL_SCHEMA_DRIFT", "TOOL_SCHEMA_UNVERIFIED"),
        poisoningEvents: anomalyCount(s, "TOOL_POISONING_DETECTED"),
        taintViolations: anomalyCount(s, "TAINT_VIOLATION"),
        circuitBreakerEvents: s.eventCounts["circuit_breaker"] ?? 0,
      },
    };
  },
  "DORA-Art11": (ev) => {
    const p = ev.policy;
    const r = ev.records;
    return {
      requirements: [
        { core: true, met: p.compensationRules > 0, gap: "No compensable rollback plans: add compensation to state-changing rules (gatezero rollback executes them exactly once)." },
        { core: true, met: p.limitsConfigured, gap: "No circuit breaker: add limits (max_calls_per_minute, max_consecutive_denies, tool_limits)." },
        recordsValid(ev),
      ],
      evidence: {
        compensationRules: p.compensationRules,
        reversalLocking: "exactly-once reversal ledger (atomic lock per receipt)",
        limitsConfigured: p.limitsConfigured,
        maxCallsPerMinute: p.maxCallsPerMinute,
        maxConsecutiveDenies: p.maxConsecutiveDenies,
        toolLimits: p.toolLimits,
        reversalsCount: r.reversalsCount,
        reversalsCompensated: r.reversalsCompensated,
        reversalsFailed: r.reversalsFailed,
        circuitBreakerEvents: ev.auditStats.eventCounts["circuit_breaker"] ?? 0,
      },
    };
  },
  "DORA-Art17": (ev) => {
    const s = ev.auditStats;
    const r = ev.records;
    const verified = auditVerified(ev, "incident classification");
    return {
      requirements: [
        { ...verified, core: true },
        { core: true, met: r.signedReceiptsCount > 0, gap: "No verified signed receipts: issue receipts (gateway signing key) so incidents can be reported with RemediationClaims." },
        recordsValid(ev),
      ],
      evidence: {
        ...auditEvidence(ev),
        denyDecisions: s.denyDecisions,
        policyDenials: s.policyDenials,
        blockedEventsByCode: s.blockedEventsByCode,
        gatewayErrors: s.gatewayErrors,
        claimsCount: r.claimsCount,
        claimsByKind: r.claimsByKind,
        timeRangeFrom: s.firstTimestamp,
        timeRangeTo: s.lastTimestamp,
      },
    };
  },
  "DORA-Art28": (ev) => {
    const p = ev.policy;
    return {
      requirements: [pinningEnforced(p), toolsPinned(p), poisoningOn(p)],
      evidence: {
        serversCount: p.serversCount,
        httpServers: p.httpServers,
        stdioServers: p.stdioServers,
        pinnedToolsCount: p.pinnedToolsCount,
        unpinnedServers: p.unpinnedServerIds,
        detectToolPoisoning: p.detectToolPoisoning,
        delegationRequiredServers: p.delegationRequiredServers,
        counterpartyVerification: "gatezero-core/verify (Proof-of-Possession, .well-known key registry) available to integrators; not configured in policy",
      },
    };
  },

  // ----- SOC 2 --------------------------------------------------------------
  "SOC2-CC6.1": (ev) => {
    const p = ev.policy;
    return {
      requirements: [
        { core: true, met: p.defaultDecision === "deny" && p.rulesCount > 0, gap: "The policy has no rules: define least-privilege allow / approval rules per tool." },
        { met: p.wildcardAllowRuleIds.length === 0, gap: `Rule(s) ${p.wildcardAllowRuleIds.join(", ")} allow every tool ("*"): list the tools explicitly (least privilege).` },
        brokerConfigured(p),
        noStandingSecrets(p),
        noPlaintext(p),
      ],
      evidence: {
        defaultDecision: p.defaultDecision,
        rulesCount: p.rulesCount,
        allowRules: p.allowRules,
        denyRules: p.denyRules,
        approvalRules: p.approvalRules,
        wildcardAllowRules: p.wildcardAllowRuleIds,
        brokerBoundRules: p.brokerBoundRules,
        envCredentialRefs: p.envCredentialRefs,
        plaintextSecretFindings: p.plaintextSecretFindings,
      },
    };
  },
  "SOC2-CC6.6": (ev) => {
    const p = ev.policy;
    return {
      requirements: [ifcConfigured(p), ifcIsolation(p), redactionConfigured(p)],
      evidence: {
        untrustedSourceRules: p.untrustedSourceRules,
        isolateUntrustedFlow: p.isolateUntrustedFlow,
        requiresTrustedContextRules: p.requiresTrustedContextRules,
        redactionDetectors: p.redactionDetectors,
        redactionKeys: p.redactionKeys,
        responseScrubbing: "credentials, detector matches and brokered tokens are scrubbed from results before they reach the model",
        redactionCount: ev.auditStats.redactionCount,
      },
    };
  },
  "SOC2-CC6.7": (ev) => {
    const p = ev.policy;
    return {
      requirements: [
        { core: true, met: p.oauth2Providers > 0, gap: "No OAuth 2.1 broker provider: issue scoped, short-lived tokens via broker.providers (type: oauth2) instead of static keys." },
        { core: true, met: p.vaultCredentialRefs > 0, gap: "No vault-held secrets: store remaining static secrets with gatezero vault set (AES-256-GCM)." },
        redactionConfigured(p),
        { met: p.insecureLoopbackProviders === 0, gap: `${p.insecureLoopbackProviders} broker provider(s) use allow_insecure_localhost: use https token endpoints in production.` },
      ],
      evidence: {
        oauth2Providers: p.oauth2Providers,
        ephemeralProviders: p.ephemeralProviders,
        vaultCredentialRefs: p.vaultCredentialRefs,
        vaultCipher: "aes-256-gcm + scrypt",
        insecureLoopbackProviders: p.insecureLoopbackProviders,
        redactionDetectors: p.redactionDetectors,
        brokerTokenEventsCount: ev.auditStats.brokerTokenEventsCount,
      },
    };
  },
  "SOC2-CC7.2": (ev) => {
    return {
      requirements: [
        { core: true, met: ev.policy.auditConfigured || ev.audit.provided, gap: "No audit sink: add audit: { sink: file, path, hash_chain: true } to the policy." },
        auditVerified(ev, "tamper-evident logging"),
        auditSigned(ev),
      ],
      evidence: {
        ...auditEvidence(ev),
        auditSignatureStatus: ev.audit.signatureStatus,
        auditKeyId: ev.audit.keyId,
        signedEntryCount: ev.auditStats.signedEntryCount,
        auditHeadHash: ev.audit.headHash,
        auditFailedLine: ev.audit.failedLine,
      },
    };
  },
  "SOC2-CC7.3": (ev) => {
    const p = ev.policy;
    const s = ev.auditStats;
    return {
      requirements: [
        {
          core: true,
          met: p.schemaPinningConfigured || p.untrustedSourceRules > 0 || p.limitsConfigured,
          gap: "No anomaly detection configured: enable schema_pinning, IFC (untrusted_source) or limits.",
        },
        auditVerified(ev, "anomaly evaluation"),
        recordsValid(ev),
      ],
      evidence: {
        ...auditEvidence(ev),
        blockedEventsByCode: s.blockedEventsByCode,
        schemaDriftEvents: anomalyCount(s, "TOOL_SCHEMA_DRIFT", "TOOL_SCHEMA_UNVERIFIED"),
        poisoningEvents: anomalyCount(s, "TOOL_POISONING_DETECTED"),
        taintViolations: anomalyCount(s, "TAINT_VIOLATION"),
        claimsCount: ev.records.claimsCount,
      },
    };
  },
  "SOC2-CC8.1": (ev) => {
    const p = ev.policy;
    const s = ev.auditStats;
    return {
      requirements: [
        { core: true, met: true, gap: "" },
        toolsPinned(p),
        auditVerified(ev, "policy change history"),
      ],
      evidence: {
        policyHash: p.policyHash,
        pinnedToolsCount: p.pinnedToolsCount,
        ...auditEvidence(ev),
        distinctPolicyHashes: s.distinctPolicyHashes,
        entriesUnderCurrentPolicy: s.entriesUnderCurrentPolicy,
      },
    };
  },
};

/** Evaluate the selected frameworks. Pure and deterministic. */
export function evaluateFrameworks(ev: ComplianceEvidence, frameworks: readonly ComplianceFrameworkId[]): FrameworkResult[] {
  return frameworks.map((id) => {
    const def = COMPLIANCE_FRAMEWORKS[id];
    const controls = def.controls.map((control) => {
      const evaluate = CONTROLS[control.id];
      if (evaluate === undefined) throw new Error(`No evaluator for control ${control.id}`);
      return decide(control, evaluate(ev));
    });
    return Object.freeze({ framework: id, title: def.title, summary: countStatuses(controls), controls: Object.freeze(controls) });
  });
}
