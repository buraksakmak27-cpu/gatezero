/**
 * Evidence collection for the compliance pack: pure functions that reduce a
 * parsed policy, verified audit entries and verified signed records to
 * COUNTS, HASHES and policy-authored identifiers.
 *
 * Nothing here copies a tool argument, a result, a decision `reason`, an
 * approver comment or a secret: block codes are matched against a fixed
 * allow-list, and plaintext-secret findings are counted, never quoted.
 */
import type { AuditEntry } from "../audit/entry.js";
import type { LoadedPolicy } from "../policy/loader.js";
import type { Rule } from "../policy/schema.js";
import { effectivePinning } from "../policy/toolpin.js";
import { detectArgSecrets, detectKnownSecret, detectSecret, detectUrlSecret } from "../scan/secrets.js";

// ---------------------------------------------------------------------------
// Policy facts
// ---------------------------------------------------------------------------

export interface PolicyFacts {
  readonly policyName: string;
  readonly policyHash: string;
  readonly defaultDecision: "deny";
  readonly rulesCount: number;
  readonly allowRules: number;
  readonly denyRules: number;
  readonly approvalRules: number;
  /** Allow / approval rules whose tool list contains the bare `*` wildcard. */
  readonly wildcardAllowRuleIds: readonly string[];
  readonly maxApprovalTtlSeconds: number | null;
  // IFC
  readonly untrustedSourceRules: number;
  readonly requiresTrustedContextRules: number;
  readonly readOnlyRules: number;
  readonly isolateUntrustedFlow: boolean;
  // Budget & accountability
  readonly budgetConfigured: boolean;
  readonly budgetCurrency: string | null;
  readonly maxPerCallMinor: number | null;
  readonly windowLimitMinor: number | null;
  readonly approvalThresholdMinor: number | null;
  readonly accountabilityRules: number;
  readonly liabilityCapRules: number;
  readonly compensationRules: number;
  readonly irreversibleRules: number;
  // Tool integrity
  readonly schemaPinningConfigured: boolean;
  readonly schemaPinningMode: "enforce" | "warn" | null;
  readonly detectToolPoisoning: boolean;
  readonly pinnedToolsCount: number;
  readonly serversCount: number;
  readonly httpServers: number;
  readonly stdioServers: number;
  readonly unpinnedServerIds: readonly string[];
  readonly delegationRequiredServers: number;
  // Credentials
  readonly oauth2Providers: number;
  readonly ephemeralProviders: number;
  readonly insecureLoopbackProviders: number;
  readonly brokerBoundRules: number;
  readonly vaultCredentialRefs: number;
  readonly brokerCredentialRefs: number;
  readonly envCredentialRefs: number;
  readonly fileCredentialRefs: number;
  /** Literal credentials found in the policy text (counted, never quoted). */
  readonly plaintextSecretFindings: number;
  // Audit & limits
  readonly auditConfigured: boolean;
  readonly redactionKeys: number;
  readonly redactionDetectors: number;
  readonly limitsConfigured: boolean;
  readonly maxCallsPerMinute: number | null;
  readonly maxConsecutiveDenies: number | null;
  readonly toolLimits: number;
}

const ruleTools = (rule: Rule): readonly string[] => rule.tools;

/** Reduce a loaded policy to facts. Pure. */
export function collectPolicyFacts(loaded: LoadedPolicy): PolicyFacts {
  const { policy, policyHash } = loaded;
  const rules = policy.rules;
  let untrusted = 0;
  let trustedCtx = 0;
  let readOnly = 0;
  let accountability = 0;
  let liability = 0;
  let compensation = 0;
  let irreversible = 0;
  let brokerBound = 0;
  let maxTtl: number | null = null;
  const wildcard: string[] = [];
  for (const rule of rules) {
    if (rule.effect === "deny") continue;
    if (rule.untrusted_source === true) untrusted++;
    if (rule.requires_trusted_context === true) trustedCtx++;
    if (rule.read_only === true) readOnly++;
    if (rule.accountability !== undefined) accountability++;
    if (rule.accountability?.liability_cap_cents !== undefined) liability++;
    if (rule.compensation !== undefined) compensation++;
    if (rule.reversibility === "irreversible") irreversible++;
    if (rule.broker_auth !== undefined) brokerBound++;
    if (ruleTools(rule).includes("*")) wildcard.push(rule.id);
    if (rule.effect === "require_approval") maxTtl = Math.max(maxTtl ?? 0, rule.approval.ttl_seconds);
  }

  let pinned = Object.keys(policy.schema_pinning?.pins ?? {}).length;
  let http = 0;
  let stdio = 0;
  let delegation = 0;
  let vaultRefs = 0;
  let brokerRefs = 0;
  let envRefs = 0;
  let fileRefs = 0;
  let plaintext = 0;
  const unpinned: string[] = [];
  const countRef = (from: string): void => {
    if (from === "vault") vaultRefs++;
    else if (from === "broker") brokerRefs++;
    else if (from === "env") envRefs++;
    else if (from === "file") fileRefs++;
  };
  for (const [id, server] of Object.entries(policy.servers).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (server.require_delegation) delegation++;
    const serverPins = Object.keys(server.schema_pins ?? {}).length;
    pinned += serverPins;
    if ((effectivePinning(policy, id)?.pins.size ?? 0) === 0) unpinned.push(id);
    if (server.transport === "http") {
      http++;
      if (detectUrlSecret(server.url) !== null) plaintext++;
      for (const [name, value] of Object.entries(server.headers)) {
        if (typeof value === "string") {
          if (detectSecret(value, name) !== null) plaintext++;
        } else countRef(value.from);
      }
    } else {
      stdio++;
      if (detectKnownSecret(server.command) !== null) plaintext++;
      plaintext += detectArgSecrets(server.args).length;
      for (const source of Object.values(server.credentials)) countRef(source.from);
    }
  }

  let oauth2 = 0;
  let ephemeral = 0;
  let insecure = 0;
  for (const provider of Object.values(policy.broker?.providers ?? {})) {
    if (provider.type === "oauth2") {
      oauth2++;
      if (provider.allow_insecure_localhost) insecure++;
      if (provider.client_secret_ref !== undefined) countRef(provider.client_secret_ref.from);
      if (provider.subject_token_ref !== undefined) countRef(provider.subject_token_ref.from);
    } else {
      ephemeral++;
      // A host_env ephemeral secret is a standing secret on the GateZero host (never in a child).
      if (provider.source.from === "vault") vaultRefs++;
      else envRefs++;
    }
  }
  // Any other string in the policy (descriptions, rule conditions) holding a known credential format.
  plaintext += countKnownSecrets({ rules: policy.rules, description: policy.description ?? "", name: policy.name });

  const redact = policy.audit?.redact;
  return Object.freeze({
    policyName: policy.name,
    policyHash,
    defaultDecision: policy.default,
    rulesCount: rules.length,
    allowRules: rules.filter((r) => r.effect === "allow").length,
    denyRules: rules.filter((r) => r.effect === "deny").length,
    approvalRules: rules.filter((r) => r.effect === "require_approval").length,
    wildcardAllowRuleIds: wildcard,
    maxApprovalTtlSeconds: maxTtl,
    untrustedSourceRules: untrusted,
    requiresTrustedContextRules: trustedCtx,
    readOnlyRules: readOnly,
    isolateUntrustedFlow: policy.isolate_untrusted_flow === true,
    budgetConfigured: policy.budget !== undefined,
    budgetCurrency: policy.budget?.currency ?? null,
    maxPerCallMinor: policy.budget?.max_per_call_minor ?? null,
    windowLimitMinor: policy.budget?.window_limit_minor ?? null,
    approvalThresholdMinor: policy.budget?.approval_threshold_minor ?? null,
    accountabilityRules: accountability,
    liabilityCapRules: liability,
    compensationRules: compensation,
    irreversibleRules: irreversible,
    schemaPinningConfigured: policy.schema_pinning !== undefined || pinned > 0,
    schemaPinningMode: policy.schema_pinning?.mode ?? (pinned > 0 ? "enforce" : null),
    detectToolPoisoning: policy.schema_pinning?.detect_tool_poisoning ?? pinned > 0,
    pinnedToolsCount: pinned,
    serversCount: http + stdio,
    httpServers: http,
    stdioServers: stdio,
    unpinnedServerIds: unpinned,
    delegationRequiredServers: delegation,
    oauth2Providers: oauth2,
    ephemeralProviders: ephemeral,
    insecureLoopbackProviders: insecure,
    brokerBoundRules: brokerBound,
    vaultCredentialRefs: vaultRefs,
    brokerCredentialRefs: brokerRefs,
    envCredentialRefs: envRefs,
    fileCredentialRefs: fileRefs,
    plaintextSecretFindings: plaintext,
    auditConfigured: policy.audit !== undefined,
    redactionKeys: redact?.keys.length ?? 0,
    redactionDetectors: redact?.detectors.length ?? 0,
    limitsConfigured: policy.limits !== undefined,
    maxCallsPerMinute: policy.limits?.max_calls_per_minute ?? null,
    maxConsecutiveDenies: policy.limits?.max_consecutive_denies ?? null,
    toolLimits: policy.limits?.tool_limits?.length ?? 0,
  });
}

function countKnownSecrets(value: unknown, depth = 0): number {
  if (depth > 32) return 0;
  if (typeof value === "string") return detectKnownSecret(value) !== null ? 1 : 0;
  if (Array.isArray(value)) return value.reduce<number>((n, v) => n + countKnownSecrets(v, depth + 1), 0);
  if (typeof value === "object" && value !== null) return Object.values(value).reduce<number>((n, v) => n + countKnownSecrets(v, depth + 1), 0);
  return 0;
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

/** Result of verifying the audit log (hash chain + Ed25519 signatures). */
export interface AuditVerification {
  readonly provided: boolean;
  /** The whole hash chain verified (false if not provided). */
  readonly chainValid: boolean;
  /** Signatures: verified against a key, present but unverifiable, absent, or failing. */
  readonly signatureStatus: "verified" | "unverified" | "unsigned" | "invalid" | null;
  readonly keyId: string | null;
  /** 1-based line where verification failed (null when valid / not provided). */
  readonly failedLine: number | null;
  /** Hash of the last verified entry (null if none). */
  readonly headHash: string | null;
}

/**
 * Block / anomaly codes counted from audit entries. A fixed allow-list: the
 * free-text `reason` itself is never copied into the bundle.
 */
export const BLOCK_CODES = [
  "TAINT_VIOLATION",
  "BUDGET_EXHAUSTED",
  "EXCEEDS_PER_CALL_CAP",
  "MANDATE_EXCEEDED",
  "CURRENCY_MISMATCH",
  "INVALID_AMOUNT",
  "TOOL_SCHEMA_DRIFT",
  "TOOL_POISONING_DETECTED",
  "TOOL_SCHEMA_UNVERIFIED",
  "CIRCUIT_OPEN",
  "KILL_SWITCH_ACTIVE",
  "RATE_LIMIT_EXCEEDED",
  "BROKER_SCOPE_DENIED",
  "BROKER_TAINTED_SESSION",
  "BROKER_TOKEN_UNAVAILABLE",
  "BROKER_NOT_CONFIGURED",
  "BROKER_UNKNOWN_PROVIDER",
] as const;
export type BlockCode = (typeof BLOCK_CODES)[number];

export interface AuditStats {
  /** Entries covered (the verified prefix when the chain is broken). */
  readonly entryCount: number;
  readonly signedEntryCount: number;
  readonly firstTimestamp: string | null;
  readonly lastTimestamp: string | null;
  readonly eventCounts: Readonly<Record<string, number>>;
  readonly allowDecisions: number;
  readonly denyDecisions: number;
  readonly approvalDecisions: number;
  readonly blockedEventsByCode: Readonly<Record<string, number>>;
  /** Denials that carry no specific code (policy rule or default deny). */
  readonly policyDenials: number;
  readonly gatewayErrors: number;
  /** `[REDACTED…]` markers in logged arguments (secrets/PII removed before hashing). */
  readonly redactionCount: number;
  readonly brokerTokenEventsCount: number;
  readonly entriesWithIntegrity: number;
  readonly untrustedSessionEntries: number;
  readonly declassifiedCalls: number;
  readonly entriesWithSpend: number;
  readonly entriesWithCompensationPlan: number;
  readonly entriesUnderCurrentPolicy: number;
  readonly distinctPolicyHashes: number;
}

const ZERO_EVENTS = (): Record<string, number> => ({});

/** Reduce (verified) audit entries to statistics. Pure. */
export function collectAuditStats(entries: readonly AuditEntry[], currentPolicyHash: string): AuditStats {
  const eventCounts = ZERO_EVENTS();
  const blocked: Record<string, number> = {};
  const hashes = new Set<string>();
  let allow = 0;
  let deny = 0;
  let approval = 0;
  let policyDenials = 0;
  let redactions = 0;
  let broker = 0;
  let withIntegrity = 0;
  let untrusted = 0;
  let declassified = 0;
  let spend = 0;
  let compensation = 0;
  let current = 0;
  let signed = 0;
  for (const e of entries) {
    eventCounts[e.eventType] = (eventCounts[e.eventType] ?? 0) + 1;
    if (e.policyHash.length > 0) hashes.add(e.policyHash);
    if (e.policyHash === currentPolicyHash) current++;
    if (e.signature !== undefined) signed++;
    if (e.eventType === "decision") {
      if (e.effect === "allow") allow++;
      else if (e.effect === "deny") deny++;
      else if (e.effect === "require_approval") approval++;
    }
    if (e.eventType.startsWith("broker_")) broker++;
    if (e.integrity !== undefined) withIntegrity++;
    if (e.integrity === "untrusted") untrusted++;
    if (e.declassifiedBy !== undefined) declassified++;
    if (e.spend !== undefined) spend++;
    if (e.compensationPlan !== undefined) compensation++;
    redactions += countRedactions(e.arguments);
    const code = blockCodeOf(e);
    if (code !== null) blocked[code] = (blocked[code] ?? 0) + 1;
    else if (e.eventType === "decision" && e.effect === "deny") policyDenials++;
  }
  return Object.freeze({
    entryCount: entries.length,
    signedEntryCount: signed,
    firstTimestamp: entries[0]?.timestamp ?? null,
    lastTimestamp: entries.at(-1)?.timestamp ?? null,
    eventCounts: sortRecord(eventCounts),
    allowDecisions: allow,
    denyDecisions: deny,
    approvalDecisions: approval,
    blockedEventsByCode: sortRecord(blocked),
    policyDenials,
    gatewayErrors: eventCounts["gateway_error"] ?? 0,
    redactionCount: redactions,
    brokerTokenEventsCount: broker,
    entriesWithIntegrity: withIntegrity,
    untrustedSessionEntries: untrusted,
    declassifiedCalls: declassified,
    entriesWithSpend: spend,
    entriesWithCompensationPlan: compensation,
    entriesUnderCurrentPolicy: current,
    distinctPolicyHashes: hashes.size,
  });
}

/** Statistics of "no audit log" (every count zero). */
export const emptyAuditStats = (policyHash: string): AuditStats => collectAuditStats([], policyHash);

/**
 * The block code of an entry, if it records a blocked call or an anomaly:
 * the broker code, or the first allow-listed code in the reason. Only
 * deny-type entries are classified (an allowed call never counts as blocked).
 */
function blockCodeOf(e: AuditEntry): BlockCode | null {
  if (e.broker?.code !== undefined) {
    const code = BLOCK_CODES.find((c) => c === e.broker?.code);
    if (code !== undefined) return code;
  }
  const relevant = e.effect === "deny" || e.eventType === "tool_integrity" || e.eventType === "circuit_breaker";
  if (!relevant) return null;
  let best: BlockCode | null = null;
  let bestAt = Number.POSITIVE_INFINITY;
  for (const code of BLOCK_CODES) {
    const at = e.reason.indexOf(code);
    if (at >= 0 && at < bestAt) {
      best = code;
      bestAt = at;
    }
  }
  return best;
}

function countRedactions(value: unknown, depth = 0): number {
  if (depth > 64) return 0;
  if (typeof value === "string") return value.split("[REDACTED").length - 1;
  if (Array.isArray(value)) return value.reduce<number>((n, v) => n + countRedactions(v, depth + 1), 0);
  if (typeof value === "object" && value !== null) return Object.values(value).reduce<number>((n, v) => n + countRedactions(v, depth + 1), 0);
  return 0;
}

const sortRecord = (r: Record<string, number>): Record<string, number> =>
  Object.fromEntries(Object.entries(r).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));

// ---------------------------------------------------------------------------
// Signed records (receipts, reversals, claims)
// ---------------------------------------------------------------------------

export interface RecordStats {
  /** A receipts directory was scanned. */
  readonly provided: boolean;
  /** A public key was available to verify signatures. */
  readonly verificationKey: boolean;
  readonly filesScanned: number;
  readonly signedReceiptsCount: number;
  readonly receiptsWithCompensationPlan: number;
  readonly receiptsWithApproval: number;
  readonly reversalsCount: number;
  readonly reversalsCompensated: number;
  readonly reversalsFailed: number;
  readonly claimsCount: number;
  readonly claimsByKind: Readonly<Record<string, number>>;
  /** Well-formed records whose signature could not be checked (no key given). */
  readonly unverifiedRecords: number;
  /** Records that failed schema or signature verification, or unrecognized JSON files. */
  readonly invalidRecords: number;
}

export const emptyRecordStats = (): RecordStats =>
  Object.freeze({
    provided: false,
    verificationKey: false,
    filesScanned: 0,
    signedReceiptsCount: 0,
    receiptsWithCompensationPlan: 0,
    receiptsWithApproval: 0,
    reversalsCount: 0,
    reversalsCompensated: 0,
    reversalsFailed: 0,
    claimsCount: 0,
    claimsByKind: {},
    unverifiedRecords: 0,
    invalidRecords: 0,
  });
