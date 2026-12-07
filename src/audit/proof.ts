/**
 * Compliance proof bundles: a self-contained, offline-verifiable export of an
 * audit log.
 *
 * `exportProofBundle` verifies the log first and refuses to export anything
 * that fails (fail-closed). The bundle is serialized as canonical JSON
 * (RFC 8785 style), so the same inputs always produce the same bytes.
 *
 * `verifyProofBundle` re-checks everything from the bundle alone: canonical
 * form, bundleHash, every entry's hash chain, every Ed25519 signature, the
 * signed checkpoint, and that the summary matches the entries.
 *
 * Trust model: signatures prove the entries were written by the holder of the
 * private key whose public key is IN the bundle. Someone who rewrites the log
 * can also generate a new key and re-sign everything, so an auditor must pin
 * the expected key (`trustedPublicKeyPem` / `trustedKeyId`, obtained out of
 * band). Without a pin the result says `trust: "self_asserted"`.
 * `bundleHash` only detects accidental corruption of unsigned fields
 * (generatedAt, metadata); it is not a signature.
 */
import { readFile, stat } from "node:fs/promises";
import { z } from "zod";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { AUDIT_EVENT_TYPES, DECISION_EFFECTS, checkEntryLine, type AuditEntry, type AuditEventType, type DecisionEffect } from "./entry.js";
import { KEY_ID_PATTERN, SignedCheckpointSchema, loadPublicKey } from "./signing.js";
import { verifyAuditLines, type VerifyOptions } from "./verifier.js";
import { VERSION } from "../version.js";

export const PROOF_BUNDLE_VERSION = "1.0";
/** Refuse to load audit logs / bundles larger than this into memory. */
export const MAX_PROOF_INPUT_BYTES = 256 * 1024 * 1024;

const HASH = /^[0-9a-f]{64}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const countsOf = <K extends string>(keys: readonly K[]) => z.strictObject(Object.fromEntries(keys.map((k) => [k, z.number().int().min(0)])) as Record<K, z.ZodNumber>);

export const VerificationSummarySchema = z.strictObject({
  entryCount: z.number().int().min(0),
  firstSeq: z.number().int().nullable(),
  lastSeq: z.number().int().nullable(),
  firstTimestamp: z.string().regex(ISO).nullable(),
  lastTimestamp: z.string().regex(ISO).nullable(),
  lastHash: z.string().regex(HASH),
  policyHashes: z.array(z.string()),
  eventCounts: countsOf(AUDIT_EVENT_TYPES),
  decisionCounts: countsOf(DECISION_EFFECTS),
  signatureStatus: z.enum(["verified", "unsigned"]),
  keyId: z.string().regex(KEY_ID_PATTERN).nullable(),
  checkpointSeq: z.number().int().nullable(),
});

export type VerificationSummary = z.infer<typeof VerificationSummarySchema>;

const MetadataSchema = z
  .record(z.string().min(1).max(128), z.string().max(4096))
  .refine((m) => Object.keys(m).length <= 64, "At most 64 metadata entries");

export const ProofBundleSchema = z.strictObject({
  bundleVersion: z.literal(PROOF_BUNDLE_VERSION),
  generatedAt: z.string().regex(ISO),
  generator: z.strictObject({ name: z.literal("gatezero-core"), version: z.string().max(64) }),
  metadata: MetadataSchema,
  publicKeyPem: z.string().max(4096).nullable(),
  keyId: z.string().regex(KEY_ID_PATTERN).nullable(),
  checkpoint: SignedCheckpointSchema.nullable(),
  verificationSummary: VerificationSummarySchema,
  entries: z.array(z.unknown()),
  /** sha256Hex(canonicalJson(bundle without bundleHash)). */
  bundleHash: z.string().regex(HASH),
});

export type ProofBundle = z.infer<typeof ProofBundleSchema>;

export class ProofExportError extends Error {
  override readonly name = "ProofExportError";
}

export interface ExportProofOptions {
  readonly auditFilePath: string;
  /** Required if the log is signed; every signature is then verified. */
  readonly publicKeyPem?: string;
  /** Signed checkpoint (parsed JSON) proving the log was not truncated. */
  readonly checkpoint?: unknown;
  /** Free-form labels (e.g. system, period, auditor). Not covered by any signature. */
  readonly metadata?: Readonly<Record<string, string>>;
  /** Clock injection (default `new Date()`). */
  readonly now?: () => Date;
  /** Generator version recorded in the bundle (default: the GateZero version). */
  readonly generatorVersion?: string;
}

function summarize(entries: readonly AuditEntry[], keyId: string | null, checkpointSeq: number | null, lastHash: string): VerificationSummary {
  const eventCounts = Object.fromEntries(AUDIT_EVENT_TYPES.map((t) => [t, 0])) as Record<AuditEventType, number>;
  const decisionCounts = Object.fromEntries(DECISION_EFFECTS.map((e) => [e, 0])) as Record<DecisionEffect, number>;
  const policyHashes = new Set<string>();
  let firstTimestamp: string | null = null;
  let lastTimestamp: string | null = null;
  for (const entry of entries) {
    eventCounts[entry.eventType]++;
    if (entry.eventType === "decision" && entry.effect !== undefined) decisionCounts[entry.effect]++;
    if (entry.policyHash.length > 0) policyHashes.add(entry.policyHash);
    if (firstTimestamp === null || entry.timestamp < firstTimestamp) firstTimestamp = entry.timestamp;
    if (lastTimestamp === null || entry.timestamp > lastTimestamp) lastTimestamp = entry.timestamp;
  }
  return {
    entryCount: entries.length,
    firstSeq: entries[0]?.seq ?? null,
    lastSeq: entries.at(-1)?.seq ?? null,
    firstTimestamp,
    lastTimestamp,
    lastHash,
    policyHashes: [...policyHashes].sort(),
    eventCounts,
    decisionCounts,
    signatureStatus: keyId !== null ? "verified" : "unsigned",
    keyId,
    checkpointSeq,
  };
}

const parseEntries = (lines: readonly string[]): AuditEntry[] =>
  lines.map((line) => {
    const check = checkEntryLine(line);
    if (!check.ok) throw new ProofExportError(`Unexpected invalid entry after verification: ${check.reason}`);
    return check.entry;
  });

/** Read an audit log fully (UTF-8, newline-terminated) and split it into lines. Throws `ProofExportError`. */
export async function readAuditLogLines(path: string): Promise<string[]> {
  let bytes: Buffer;
  try {
    const info = await stat(path);
    if (!info.isFile()) throw new ProofExportError(`Audit log ${path} is not a regular file`);
    if (info.size > MAX_PROOF_INPUT_BYTES) throw new ProofExportError(`Audit log ${path} is larger than ${MAX_PROOF_INPUT_BYTES} bytes`);
    bytes = await readFile(path);
  } catch (err: unknown) {
    if (err instanceof ProofExportError) throw err;
    throw new ProofExportError(`Cannot read audit log ${path}: ${err instanceof Error ? err.message : String(err)}`);
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new ProofExportError(`Audit log ${path} is not valid UTF-8`);
  }
  if (text.length === 0) return [];
  if (!text.endsWith("\n")) throw new ProofExportError(`Audit log ${path} does not end with a newline (incomplete last entry)`);
  return text.slice(0, -1).split("\n");
}

const withoutHash = (bundle: Record<string, unknown>): Record<string, unknown> =>
  Object.fromEntries(Object.entries(bundle).filter(([k]) => k !== "bundleHash"));

/**
 * Verify an audit log and package it as a proof bundle. Reads the file once
 * and verifies exactly the bytes it exports. Throws `ProofExportError` if
 * anything fails verification (never exports an unverified log).
 */
export async function exportProofBundle(options: ExportProofOptions): Promise<ProofBundle> {
  const lines = await readAuditLogLines(options.auditFilePath);
  const verifyOptions: VerifyOptions = {
    ...(options.publicKeyPem !== undefined ? { publicKeyPem: options.publicKeyPem, requireSignatures: true } : {}),
    ...(options.checkpoint !== undefined ? { checkpoint: options.checkpoint } : {}),
  };
  const result = verifyAuditLines(lines, verifyOptions);
  if (!result.valid) {
    throw new ProofExportError(`Refusing to export: audit log failed verification at line ${result.failedLine}: ${result.reason}`);
  }
  if (result.signatureStatus === "unverified") {
    throw new ProofExportError("Refusing to export: the log is signed, pass its public key so every signature is verified");
  }
  const metadata = MetadataSchema.safeParse(options.metadata ?? {});
  if (!metadata.success) throw new ProofExportError(`Invalid metadata: ${metadata.error.issues[0]?.message ?? "invalid"}`);

  const entries = parseEntries(lines);
  const key = options.publicKeyPem !== undefined ? loadPublicKey(options.publicKeyPem) : null;
  const checkpoint = result.checkpointSeq !== null ? SignedCheckpointSchema.parse(options.checkpoint) : null;

  const body = {
    bundleVersion: PROOF_BUNDLE_VERSION,
    generatedAt: (options.now ?? (() => new Date()))().toISOString(),
    generator: { name: "gatezero-core" as const, version: options.generatorVersion ?? VERSION },
    metadata: { ...metadata.data },
    publicKeyPem: key?.publicKeyPem ?? null,
    keyId: key?.keyId ?? null,
    checkpoint,
    verificationSummary: summarize(entries, key?.keyId ?? null, checkpoint?.seq ?? null, result.lastHash),
    entries,
  };
  return ProofBundleSchema.parse({ ...body, bundleHash: sha256Hex(canonicalJson(body)) });
}

/** Deterministic serialization: canonical JSON plus a trailing newline. */
export function serializeProofBundle(bundle: ProofBundle): string {
  return `${canonicalJson(bundle)}\n`;
}

export interface VerifyProofOptions {
  /** Pin the signing key (PEM obtained out of band). */
  readonly trustedPublicKeyPem?: string;
  /** Pin the signing key by keyId (obtained out of band). */
  readonly trustedKeyId?: string;
}

/**
 * - pinned:        signatures verified AND the key matches the auditor's pin.
 * - self_asserted: signatures verified against the key carried in the bundle.
 * - unsigned:      hash chain only (v0.1 log); proves internal consistency, not authorship.
 */
export type ProofTrust = "pinned" | "self_asserted" | "unsigned";

export type ProofVerifyResult =
  | { readonly valid: true; readonly trust: ProofTrust; readonly keyId: string | null; readonly summary: VerificationSummary }
  | { readonly valid: false; readonly reason: string };

/**
 * Verify a proof bundle offline. Accepts the serialized JSON (preferred:
 * the exact bytes are checked) or an already-parsed value. Never throws.
 */
export function verifyProofBundle(bundleJson: string | unknown, options: VerifyProofOptions = {}): ProofVerifyResult {
  try {
    return verifyProofBundleUnsafe(bundleJson, options);
  } catch (err: unknown) {
    return { valid: false, reason: `Bundle could not be verified: ${err instanceof Error ? err.message : String(err)}` };
  }
}

function verifyProofBundleUnsafe(input: unknown, options: VerifyProofOptions): ProofVerifyResult {
  const fail = (reason: string): ProofVerifyResult => ({ valid: false, reason });

  let parsed: unknown = input;
  if (typeof input === "string") {
    if (input.length > MAX_PROOF_INPUT_BYTES) return fail("Bundle is too large");
    const text = input.endsWith("\n") ? input.slice(0, -1) : input;
    try {
      parsed = JSON.parse(text);
    } catch {
      return fail("Bundle is not valid JSON");
    }
    if (canonicalJson(parsed) !== text) return fail("Bundle is not in canonical form (it was modified after export)");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return fail("Bundle must be a JSON object");

  const raw = parsed as Record<string, unknown>;
  if (typeof raw.bundleHash !== "string" || sha256Hex(canonicalJson(withoutHash(raw))) !== raw.bundleHash) {
    return fail("bundleHash mismatch (bundle was modified)");
  }
  const schema = ProofBundleSchema.safeParse(parsed);
  if (!schema.success) {
    const issue = schema.error.issues[0];
    return fail(`Bundle does not match the proof bundle schema (${issue?.path.map(String).join(".") ?? ""}: ${issue?.message ?? "invalid"})`);
  }
  const bundle = schema.data;

  // Key consistency and pinning.
  let keyId: string | null = null;
  if (bundle.publicKeyPem !== null) {
    let key;
    try {
      key = loadPublicKey(bundle.publicKeyPem);
    } catch {
      return fail("Bundle public key is invalid");
    }
    if (key.keyId !== bundle.keyId) return fail("Bundle keyId does not match its public key");
    keyId = key.keyId;
  } else if (bundle.keyId !== null) {
    return fail("Bundle has a keyId but no public key");
  }

  let pinnedKeyId: string | undefined = options.trustedKeyId;
  if (options.trustedPublicKeyPem !== undefined) {
    let pinned;
    try {
      pinned = loadPublicKey(options.trustedPublicKeyPem);
    } catch {
      return fail("Trusted public key is invalid");
    }
    if (pinnedKeyId !== undefined && pinnedKeyId !== pinned.keyId) return fail("trustedKeyId and trustedPublicKeyPem disagree");
    pinnedKeyId = pinned.keyId;
  }
  if (pinnedKeyId !== undefined) {
    if (keyId === null) return fail("Bundle is unsigned, but a trusted signing key was required");
    if (keyId !== pinnedKeyId) return fail(`Bundle is signed by key ${keyId}, not the trusted key ${pinnedKeyId}`);
  }

  // Re-verify every entry exactly as written (canonical lines).
  const lines = bundle.entries.map((entry) => canonicalJson(entry));
  const result = verifyAuditLines(lines, {
    ...(bundle.publicKeyPem !== null ? { publicKeyPem: bundle.publicKeyPem, requireSignatures: true } : {}),
    ...(bundle.checkpoint !== null ? { checkpoint: bundle.checkpoint } : {}),
  });
  if (!result.valid) {
    const where = result.failedLine > 0 ? `entry ${result.failedLine}` : "bundle";
    return fail(`Audit entries failed verification at ${where}: ${result.reason}`);
  }
  if (result.signatureStatus === "unverified") return fail("Bundle contains signed entries but no public key");

  const entries = lines.map((line) => {
    const check = checkEntryLine(line);
    if (!check.ok) throw new Error(check.reason);
    return check.entry;
  });
  const expected = summarize(entries, keyId, bundle.checkpoint?.seq ?? null, result.lastHash);
  if (canonicalJson(expected) !== canonicalJson(bundle.verificationSummary)) {
    return fail("verificationSummary does not match the entries");
  }

  const trust: ProofTrust = keyId === null ? "unsigned" : pinnedKeyId !== undefined ? "pinned" : "self_asserted";
  return { valid: true, trust, keyId, summary: bundle.verificationSummary };
}
