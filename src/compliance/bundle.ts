/**
 * Signed compliance & cyber-insurance evidence bundle (`gatezero.compliance.v1`).
 *
 *   generateComplianceBundle()  policy + audit.jsonl (+ receipts dir) ->
 *                               verified evidence -> control results ->
 *                               canonical payload, bundleDigest, Ed25519 signature
 *   verifyComplianceBundle()    offline: schema, digest (constant-time),
 *                               signature, key pin, internal consistency.
 *
 * The bundle carries counts, hashes and policy identifiers only: never tool
 * arguments, results, decision reasons or secrets.
 */
import { sign, timingSafeEqual, verify } from "node:crypto";
import { readdir, readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { ActionReceiptSchema, verifyActionReceipt } from "../receipts/receipt.js";
import { RemediationClaimSchema, ReversalReceiptSchema, verifyRemediationClaim, verifyReversalReceipt } from "../accountability/records.js";
import { checkEntryLine, type AuditEntry } from "../audit/entry.js";
import { computeKeyId, KEY_ID_PATTERN, loadPublicKey, SIGNATURE_PATTERN, type PublicVerificationKey, type SigningKey } from "../audit/signing.js";
import { verifyAuditLines } from "../audit/verifier.js";
import { loadPolicyFromFile } from "../policy/loader.js";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { VERSION } from "../version.js";
import {
  collectAuditStats,
  collectPolicyFacts,
  emptyRecordStats,
  type AuditStats,
  type AuditVerification,
  type RecordStats,
} from "./evidence.js";
import { CONTROL_STATUSES, countStatuses, evaluateFrameworks, type FrameworkResult, type StatusCounts } from "./evaluator.js";
import { COMPLIANCE_FRAMEWORK_IDS, COMPLIANCE_FRAMEWORKS, OUT_OF_SCOPE_NOTE, type ComplianceFrameworkId } from "./frameworks.js";

export const COMPLIANCE_SCHEMA = "gatezero.compliance.v1";
/** Domain separation: a bundle signature can never be replayed as an audit or receipt signature. */
export const COMPLIANCE_SIGNATURE_DOMAIN = "gatezero-compliance-v1\n";
export const MAX_COMPLIANCE_BUNDLE_BYTES = 16 * 1024 * 1024;
export const MAX_COMPLIANCE_AUDIT_BYTES = 256 * 1024 * 1024;
export const MAX_RECORD_FILES = 10_000;
export const MAX_RECORD_FILE_BYTES = 4 * 1024 * 1024;

export class ComplianceError extends Error {
  override readonly name = "ComplianceError";
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

const HEX64 = z.string().regex(/^[0-9a-f]{64}$/);
const ISO_UTC = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
const Count = z.number().int().min(0).refine(Number.isSafeInteger);

const EvidenceValueSchema = z.union([
  z.string().max(1024),
  z.number().refine(Number.isFinite),
  z.boolean(),
  z.null(),
  z.array(z.string().max(256)).max(1000),
  z.record(z.string().max(64), Count),
]);

const StatusCountsSchema = z.strictObject({ evidenced: Count, partial: Count, not_configured: Count });
const TotalsSchema = z.strictObject({ ...StatusCountsSchema.shape, total: Count });

const ControlResultSchema = z.strictObject({
  id: z.string().min(1).max(32),
  title: z.string().min(1).max(256),
  status: z.enum(CONTROL_STATUSES),
  evidence: z.record(z.string().min(1).max(64), EvidenceValueSchema),
  gaps: z.array(z.string().min(1).max(1024)).max(32),
});

const FrameworkResultSchema = z.strictObject({
  framework: z.enum(COMPLIANCE_FRAMEWORK_IDS),
  title: z.string().min(1).max(256),
  summary: StatusCountsSchema,
  controls: z.array(ControlResultSchema).min(1).max(64),
});

const PayloadSchema = z.strictObject({
  schema: z.literal(COMPLIANCE_SCHEMA),
  generatedAt: ISO_UTC,
  generator: z.strictObject({ name: z.literal("gatezero-core"), version: z.string().min(1).max(64) }),
  frameworks: z.array(z.enum(COMPLIANCE_FRAMEWORK_IDS)).min(1).max(COMPLIANCE_FRAMEWORK_IDS.length),
  policyName: z.string().min(1).max(128),
  policyHash: HEX64,
  auditHeadHash: HEX64.nullable(),
  timeRange: z.strictObject({ from: ISO_UTC, to: ISO_UTC }).nullable(),
  audit: z.strictObject({
    provided: z.boolean(),
    chainValid: z.boolean(),
    signatureStatus: z.enum(["verified", "unverified", "unsigned", "invalid"]).nullable(),
    keyId: z.string().regex(KEY_ID_PATTERN).nullable(),
    failedLine: Count.nullable(),
    entryCount: Count,
  }),
  records: z.strictObject({
    provided: z.boolean(),
    verificationKey: z.boolean(),
    filesScanned: Count,
    signedReceiptsCount: Count,
    reversalsCount: Count,
    claimsCount: Count,
    unverifiedRecords: Count,
    invalidRecords: Count,
  }),
  results: z.array(FrameworkResultSchema).min(1).max(COMPLIANCE_FRAMEWORK_IDS.length),
  readiness: z.strictObject({
    auditChainVerified: z.boolean(),
    signed: z.boolean(),
    perFramework: z.partialRecord(z.enum(COMPLIANCE_FRAMEWORK_IDS), TotalsSchema),
    overall: TotalsSchema,
  }),
  out_of_scope_note: z.string().min(1).max(2048),
  publicKey: z.string().max(4096).nullable(),
  keyId: z.string().regex(KEY_ID_PATTERN).nullable(),
});

export const ComplianceBundleSchema = z.strictObject({
  ...PayloadSchema.shape,
  bundleDigest: HEX64,
  signature: z.string().regex(SIGNATURE_PATTERN).nullable(),
});

export type ComplianceBundle = z.infer<typeof ComplianceBundleSchema>;
export type ComplianceBundlePayload = z.infer<typeof PayloadSchema>;
export type ComplianceTotals = z.infer<typeof TotalsSchema>;

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

export interface GenerateComplianceOptions {
  readonly policyPath: string;
  readonly auditPath?: string | undefined;
  /** Directory of ActionReceipt / ReversalReceipt / RemediationClaim JSON files. */
  readonly receiptsDir?: string | undefined;
  /** Ed25519 key that signs the bundle; its public half also verifies audit & record signatures. */
  readonly signingKey?: SigningKey | undefined;
  /** Public key for audit & record signatures (default: the signing key's public half). */
  readonly publicKeyPem?: string | undefined;
  readonly frameworks?: readonly ComplianceFrameworkId[] | undefined;
  readonly now?: (() => Date) | undefined;
  readonly generatorVersion?: string | undefined;
}

/** Build, evaluate and (optionally) sign a compliance bundle. Throws `ComplianceError` on unusable input. */
export async function generateComplianceBundle(options: GenerateComplianceOptions): Promise<ComplianceBundle> {
  const loaded = await loadPolicyFromFile(options.policyPath);
  if (!loaded.ok) throw new ComplianceError(`policy ${options.policyPath}: ${loaded.error.message}`);
  const frameworks = options.frameworks ?? [...COMPLIANCE_FRAMEWORK_IDS];
  if (frameworks.length === 0) throw new ComplianceError("no framework selected");

  let verificationKey: PublicVerificationKey | undefined;
  try {
    verificationKey = options.publicKeyPem !== undefined ? loadPublicKey(options.publicKeyPem) : options.signingKey;
  } catch (err: unknown) {
    throw new ComplianceError(`public key: ${err instanceof Error ? err.message : String(err)}`);
  }

  const policyFacts = collectPolicyFacts(loaded.value);
  const { verification, entries } =
    options.auditPath !== undefined ? await verifyAuditFile(options.auditPath, verificationKey) : { verification: NO_AUDIT, entries: [] };
  const auditStats = collectAuditStats(entries, loaded.value.policyHash);
  const records = options.receiptsDir !== undefined ? await scanRecords(options.receiptsDir, verificationKey) : emptyRecordStats();

  const results = evaluateFrameworks({ policy: policyFacts, audit: verification, auditStats, records }, frameworks);
  const payload = buildPayload({
    generatedAt: (options.now ?? (() => new Date()))().toISOString(),
    version: options.generatorVersion ?? VERSION,
    frameworks,
    policyName: policyFacts.policyName,
    policyHash: policyFacts.policyHash,
    verification,
    auditStats,
    records,
    results,
    signer: options.signingKey,
  });
  return sealBundle(payload, options.signingKey);
}

const NO_AUDIT: AuditVerification = Object.freeze({ provided: false, chainValid: false, signatureStatus: null, keyId: null, failedLine: null, headHash: null });

interface PayloadInput {
  readonly generatedAt: string;
  readonly version: string;
  readonly frameworks: readonly ComplianceFrameworkId[];
  readonly policyName: string;
  readonly policyHash: string;
  readonly verification: AuditVerification;
  readonly auditStats: AuditStats;
  readonly records: RecordStats;
  readonly results: readonly FrameworkResult[];
  readonly signer: SigningKey | undefined;
}

function totals(c: StatusCounts): ComplianceTotals {
  return { evidenced: c.evidenced, partial: c.partial, not_configured: c.not_configured, total: c.evidenced + c.partial + c.not_configured };
}

function buildPayload(i: PayloadInput): ComplianceBundlePayload {
  const perFramework: Partial<Record<ComplianceFrameworkId, ComplianceTotals>> = {};
  for (const r of i.results) perFramework[r.framework] = totals(r.summary);
  const s = i.auditStats;
  return PayloadSchema.parse({
    schema: COMPLIANCE_SCHEMA,
    generatedAt: i.generatedAt,
    generator: { name: "gatezero-core", version: i.version },
    frameworks: [...i.frameworks],
    policyName: i.policyName,
    policyHash: i.policyHash,
    auditHeadHash: i.verification.headHash,
    timeRange: s.firstTimestamp !== null && s.lastTimestamp !== null ? { from: s.firstTimestamp, to: s.lastTimestamp } : null,
    audit: {
      provided: i.verification.provided,
      chainValid: i.verification.chainValid,
      signatureStatus: i.verification.signatureStatus,
      keyId: i.verification.keyId,
      failedLine: i.verification.failedLine,
      entryCount: s.entryCount,
    },
    records: {
      provided: i.records.provided,
      verificationKey: i.records.verificationKey,
      filesScanned: i.records.filesScanned,
      signedReceiptsCount: i.records.signedReceiptsCount,
      reversalsCount: i.records.reversalsCount,
      claimsCount: i.records.claimsCount,
      unverifiedRecords: i.records.unverifiedRecords,
      invalidRecords: i.records.invalidRecords,
    },
    results: i.results,
    readiness: {
      auditChainVerified: i.verification.chainValid,
      signed: i.signer !== undefined,
      perFramework,
      overall: totals(countStatuses(i.results.flatMap((r) => r.controls))),
    },
    out_of_scope_note: OUT_OF_SCOPE_NOTE,
    publicKey: i.signer?.publicKeyPem ?? null,
    keyId: i.signer?.keyId ?? null,
  });
}

const signingInput = (digest: string): Buffer => Buffer.from(COMPLIANCE_SIGNATURE_DOMAIN + digest, "utf8");

function sealBundle(payload: ComplianceBundlePayload, signer: SigningKey | undefined): ComplianceBundle {
  const bundleDigest = sha256Hex(canonicalJson(payload));
  const signature = signer !== undefined ? sign(null, signingInput(bundleDigest), signer.privateKey).toString("base64url") : null;
  return ComplianceBundleSchema.parse({ ...payload, bundleDigest, signature });
}

/** Human-diffable serialization (the digest is over canonical JSON, so formatting does not matter). */
export function serializeComplianceBundle(bundle: ComplianceBundle): string {
  return `${JSON.stringify(bundle, null, 2)}\n`;
}

// ---------------------------------------------------------------------------
// Audit verification (reuses the audit verifier; never exports raw entries)
// ---------------------------------------------------------------------------

async function verifyAuditFile(path: string, key: PublicVerificationKey | undefined): Promise<{ verification: AuditVerification; entries: AuditEntry[] }> {
  let bytes: Buffer;
  try {
    const info = await stat(path);
    if (!info.isFile()) throw new ComplianceError(`audit log ${path} is not a regular file`);
    if (info.size > MAX_COMPLIANCE_AUDIT_BYTES) throw new ComplianceError(`audit log ${path} is larger than ${MAX_COMPLIANCE_AUDIT_BYTES} bytes`);
    bytes = await readFile(path);
  } catch (err: unknown) {
    if (err instanceof ComplianceError) throw err;
    throw new ComplianceError(`cannot read audit log ${path}: ${err instanceof Error ? err.message : String(err)}`);
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { verification: { ...NO_AUDIT, provided: true, failedLine: 1 }, entries: [] };
  }
  // A missing final newline is an incomplete (or truncated) last entry: it fails verification.
  const lines = text.length === 0 ? [] : (text.endsWith("\n") ? text.slice(0, -1) : `${text}\n`).split("\n");
  const verifiedPrefix = (count: number): AuditEntry[] =>
    lines.slice(0, count).flatMap((line) => {
      const check = checkEntryLine(line);
      return check.ok ? [check.entry] : [];
    });

  const chain = verifyAuditLines(lines);
  if (!chain.valid) {
    const entries = verifiedPrefix(Math.max(0, chain.failedLine - 1));
    return {
      verification: { provided: true, chainValid: false, signatureStatus: null, keyId: null, failedLine: chain.failedLine, headHash: entries.at(-1)?.entryHash ?? null },
      entries,
    };
  }
  const entries = verifiedPrefix(lines.length);
  const head = entries.at(-1)?.entryHash ?? null;
  if (chain.signatureStatus === "unverified" && key !== undefined) {
    const signed = verifyAuditLines(lines, { publicKeyPem: key.publicKeyPem, requireSignatures: true });
    if (!signed.valid) {
      return {
        verification: { provided: true, chainValid: false, signatureStatus: "invalid", keyId: key.keyId, failedLine: signed.failedLine, headHash: head },
        entries: verifiedPrefix(Math.max(0, signed.failedLine - 1)),
      };
    }
    return { verification: { provided: true, chainValid: true, signatureStatus: "verified", keyId: key.keyId, failedLine: null, headHash: head }, entries };
  }
  return { verification: { provided: true, chainValid: true, signatureStatus: chain.signatureStatus, keyId: null, failedLine: null, headHash: head }, entries };
}

// ---------------------------------------------------------------------------
// Signed records
// ---------------------------------------------------------------------------

type RecordKind = "receipt" | "reversal" | "claim";

function classify(value: unknown): { kind: RecordKind; record: unknown } | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  if (Object.hasOwn(value, "receiptVersion")) return { kind: "receipt", record: value };
  if (Object.hasOwn(value, "reversalVersion")) return { kind: "reversal", record: value };
  if (Object.hasOwn(value, "claimVersion")) return { kind: "claim", record: value };
  // A whole CallToolResult carrying `_meta.gatezero.receipt`.
  const meta: unknown = (value as { _meta?: unknown })._meta;
  if (typeof meta === "object" && meta !== null) {
    const gz: unknown = (meta as { gatezero?: unknown }).gatezero;
    if (typeof gz === "object" && gz !== null && Object.hasOwn(gz, "receipt")) return { kind: "receipt", record: (gz as { receipt?: unknown }).receipt };
  }
  return null;
}

async function scanRecords(dir: string, key: PublicVerificationKey | undefined): Promise<RecordStats> {
  let names: string[];
  try {
    names = (await readdir(dir, { withFileTypes: true })).filter((d) => d.isFile() && d.name.toLowerCase().endsWith(".json")).map((d) => d.name);
  } catch (err: unknown) {
    throw new ComplianceError(`cannot read receipts directory ${dir}: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (names.length > MAX_RECORD_FILES) throw new ComplianceError(`receipts directory ${dir} has more than ${MAX_RECORD_FILES} JSON files`);
  names.sort();

  const s = { ...emptyRecordStats(), provided: true, verificationKey: key !== undefined, claimsByKind: {} as Record<string, number> };
  for (const name of names) {
    s.filesScanned++;
    let parsed: unknown;
    try {
      const path = join(dir, name);
      if ((await stat(path)).size > MAX_RECORD_FILE_BYTES) throw new Error("too large");
      parsed = JSON.parse(await readFile(path, "utf8")) as unknown;
    } catch {
      s.invalidRecords++;
      continue;
    }
    const found = classify(parsed);
    if (found === null) {
      s.invalidRecords++;
      continue;
    }
    if (key === undefined) {
      const schema = found.kind === "receipt" ? ActionReceiptSchema : found.kind === "reversal" ? ReversalReceiptSchema : RemediationClaimSchema;
      if (schema.safeParse(found.record).success) s.unverifiedRecords++;
      else s.invalidRecords++;
      continue;
    }
    switch (found.kind) {
      case "receipt": {
        const v = verifyActionReceipt(found.record, { publicKeyPem: key });
        if (!v.ok) {
          s.invalidRecords++;
          break;
        }
        s.signedReceiptsCount++;
        if (v.receipt.compensationPlan !== undefined) s.receiptsWithCompensationPlan++;
        if (v.receipt.approval !== undefined) s.receiptsWithApproval++;
        break;
      }
      case "reversal": {
        const v = verifyReversalReceipt(found.record, { publicKeyPem: key });
        if (!v.ok) {
          s.invalidRecords++;
          break;
        }
        s.reversalsCount++;
        if (v.reversal.outcome === "compensated") s.reversalsCompensated++;
        else s.reversalsFailed++;
        break;
      }
      case "claim": {
        const v = verifyRemediationClaim(found.record, { publicKeyPem: key });
        if (!v.ok) {
          s.invalidRecords++;
          break;
        }
        s.claimsCount++;
        s.claimsByKind[v.claim.kind] = (s.claimsByKind[v.claim.kind] ?? 0) + 1;
        break;
      }
      default: {
        const never: never = found.kind;
        throw new Error(`unreachable ${String(never)}`);
      }
    }
  }
  s.claimsByKind = Object.fromEntries(Object.entries(s.claimsByKind).sort(([a], [b]) => (a < b ? -1 : 1)));
  return Object.freeze(s);
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/**
 * - pinned:        signature verified AND the key matches the caller's key.
 * - self_asserted: signature verified against the key carried in the bundle
 *                  (proves integrity, not who produced it: pin the key).
 * - unsigned:      digest only; anyone could have recomputed it.
 */
export type ComplianceTrust = "pinned" | "self_asserted" | "unsigned";

export type ComplianceVerifyResult =
  | { readonly valid: true; readonly trust: ComplianceTrust; readonly keyId: string | null; readonly bundle: ComplianceBundle }
  | { readonly valid: false; readonly reason: string };

/**
 * Verify a compliance bundle offline. Prefer passing the serialized JSON.
 * With `publicKey`, the bundle must be signed by exactly that key. Never throws.
 */
export function verifyComplianceBundle(bundle: string | unknown, publicKey?: string | PublicVerificationKey): ComplianceVerifyResult {
  try {
    return verifyUnsafe(bundle, publicKey);
  } catch (err: unknown) {
    return { valid: false, reason: `bundle could not be verified: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function verifyUnsafe(input: unknown, publicKey: string | PublicVerificationKey | undefined): ComplianceVerifyResult {
  const fail = (reason: string): ComplianceVerifyResult => ({ valid: false, reason });
  let value: unknown = input;
  if (typeof input === "string") {
    if (input.length > MAX_COMPLIANCE_BUNDLE_BYTES) return fail("bundle is too large");
    try {
      value = JSON.parse(input);
    } catch {
      return fail("bundle is not valid JSON");
    }
  }
  if (typeof value === "object" && value !== null && (value as { schema?: unknown }).schema !== COMPLIANCE_SCHEMA) {
    return fail(`unsupported schema (expected ${COMPLIANCE_SCHEMA})`);
  }
  const parsed = ComplianceBundleSchema.safeParse(value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return fail(`bundle does not match the ${COMPLIANCE_SCHEMA} schema (${issue?.path.join(".") ?? ""}: ${issue?.message ?? "invalid"})`);
  }
  const bundle = parsed.data;
  const { bundleDigest, signature, ...payload } = bundle;

  const digest = Buffer.from(sha256Hex(canonicalJson(payload)), "hex");
  if (!timingSafeEqual(digest, Buffer.from(bundleDigest, "hex"))) return fail("bundleDigest mismatch: the bundle was modified after it was generated");

  const inconsistency = checkConsistency(bundle);
  if (inconsistency !== null) return fail(`inconsistent bundle: ${inconsistency}`);

  let pinned: PublicVerificationKey | undefined;
  if (publicKey !== undefined) {
    try {
      pinned = typeof publicKey === "string" ? loadPublicKey(publicKey) : publicKey;
    } catch (err: unknown) {
      return fail(`public key: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  if (signature === null) {
    if (bundle.publicKey !== null || bundle.keyId !== null || bundle.readiness.signed) return fail("bundle claims a signing key but carries no signature");
    if (pinned !== undefined) return fail("bundle is unsigned, but a public key was given: it must be signed by that key");
    return { valid: true, trust: "unsigned", keyId: null, bundle };
  }
  if (bundle.publicKey === null || bundle.keyId === null || !bundle.readiness.signed) return fail("signed bundle does not carry its public key");
  let embedded: PublicVerificationKey;
  try {
    embedded = loadPublicKey(bundle.publicKey);
  } catch {
    return fail("embedded public key is not a valid Ed25519 SPKI PEM");
  }
  if (computeKeyId(embedded.publicKey) !== bundle.keyId) return fail("keyId does not match the embedded public key");
  if (pinned !== undefined && pinned.keyId !== embedded.keyId) return fail(`bundle was signed by key ${bundle.keyId}, not the expected ${pinned.keyId}`);
  const sig = Buffer.from(signature, "base64url");
  if (sig.length !== 64 || sig.toString("base64url") !== signature) return fail("malformed signature");
  if (!verify(null, signingInput(bundleDigest), (pinned ?? embedded).publicKey, sig)) return fail("invalid Ed25519 signature");
  return { valid: true, trust: pinned !== undefined ? "pinned" : "self_asserted", keyId: bundle.keyId, bundle };
}

/** Structural invariants a generator always satisfies. Returns the first violation, or null. */
function checkConsistency(b: ComplianceBundle): string | null {
  const expectedOrder = COMPLIANCE_FRAMEWORK_IDS.filter((f) => b.frameworks.includes(f));
  if (expectedOrder.length !== b.frameworks.length || expectedOrder.some((f, i) => b.frameworks[i] !== f)) return "frameworks are duplicated or out of order";
  if (b.results.length !== b.frameworks.length) return "results do not match the frameworks list";
  for (const [i, r] of b.results.entries()) {
    const def = COMPLIANCE_FRAMEWORKS[r.framework];
    if (r.framework !== b.frameworks[i] || r.title !== def.title) return `framework result ${i} is not ${b.frameworks[i] ?? "?"}`;
    if (r.controls.length !== def.controls.length) return `${r.framework}: control list does not match the catalog`;
    for (const [j, c] of r.controls.entries()) {
      const cd = def.controls[j];
      if (cd === undefined || c.id !== cd.id || c.title !== cd.title) return `${r.framework}: control ${j} is not ${cd?.id ?? "?"}`;
      if ((c.status === "evidenced") !== (c.gaps.length === 0)) return `${c.id}: status ${c.status} does not match its gaps`;
    }
    const counted = countStatuses(r.controls);
    if (!sameCounts(counted, r.summary)) return `${r.framework}: summary does not match control statuses`;
    const per = b.readiness.perFramework[r.framework];
    if (per === undefined || !sameCounts(counted, per) || per.total !== r.controls.length) return `${r.framework}: readiness does not match control statuses`;
  }
  if (Object.keys(b.readiness.perFramework).length !== b.frameworks.length) return "readiness lists other frameworks";
  const overall = countStatuses(b.results.flatMap((r) => r.controls));
  if (!sameCounts(overall, b.readiness.overall) || b.readiness.overall.total !== overall.evidenced + overall.partial + overall.not_configured) {
    return "overall readiness does not match control statuses";
  }
  if (b.readiness.auditChainVerified !== b.audit.chainValid) return "readiness.auditChainVerified does not match audit.chainValid";
  if (b.audit.chainValid && !b.audit.provided) return "audit chain marked valid without an audit log";
  if (b.timeRange !== null && b.timeRange.from > b.timeRange.to) return "timeRange is reversed";
  if (b.out_of_scope_note !== OUT_OF_SCOPE_NOTE) return "out_of_scope_note was altered";
  return null;
}

const sameCounts = (a: StatusCounts, b: StatusCounts): boolean => a.evidenced === b.evidenced && a.partial === b.partial && a.not_configured === b.not_configured;
