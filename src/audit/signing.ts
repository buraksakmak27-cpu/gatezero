/**
 * Ed25519 signing for the audit log (Node's built-in `node:crypto`, no deps).
 *
 * - `keyId` = first 16 hex chars of SHA-256(public key, SPKI DER): a stable,
 *   public fingerprint.
 * - Entry signatures cover `entryHash` (which already commits to the whole
 *   entry and, through `prevHash`, to every earlier entry).
 * - Checkpoint signatures cover the canonical JSON of the checkpoint body.
 * - Both are domain-separated, so an entry signature can never be replayed as
 *   a checkpoint signature or vice versa.
 *
 * Fail-closed and secret-safe: loading problems throw `SigningKeyError` whose
 * messages name the source (env var / path) but never contain key bytes or
 * underlying crypto error text. Verification helpers never throw: malformed
 * input is simply "not valid".
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { isAbsolute, resolve } from "node:path";
import { inspect } from "node:util";
import { z } from "zod";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";

export const KEY_ID_PATTERN = /^[0-9a-f]{16}$/;
/** Ed25519 signatures are 64 bytes = 86 base64url characters (no padding). */
export const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{86}$/;
const HASH_PATTERN = /^[0-9a-f]{64}$/;
const ISO_UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const ENTRY_DOMAIN = "gatezero/audit-entry/v1\n";
const CHECKPOINT_DOMAIN = "gatezero/audit-checkpoint/v1\n";

/** A signing key file is never this big. */
export const MAX_SIGNING_KEY_FILE_BYTES = 16 * 1024;

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

export interface SigningKeyPair {
  readonly keyId: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

/** A loaded private key plus its public half. Never printable or serializable. */
export interface SigningKey {
  readonly keyId: string;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  readonly publicKeyPem: string;
}

export interface PublicVerificationKey {
  readonly keyId: string;
  readonly publicKey: KeyObject;
  /** Normalized SPKI PEM. */
  readonly publicKeyPem: string;
}

export type SigningKeyErrorCode =
  | "ENV_MISSING"
  | "ENV_EMPTY"
  | "FILE_UNREADABLE"
  | "FILE_NOT_REGULAR"
  | "FILE_TOO_LARGE"
  | "FILE_EMPTY"
  | "INVALID_KEY"
  | "WRONG_KEY_TYPE"
  | "INVALID_PUBLIC_KEY";

export class SigningKeyError extends Error {
  override readonly name = "SigningKeyError";
  constructor(
    readonly code: SigningKeyErrorCode,
    message: string,
  ) {
    super(message);
  }
}

export type SigningKeySource = { readonly from: "env" | "file"; readonly key: string };

export interface LoadSigningKeyOptions {
  /** Environment for `from: "env"` (default `process.env`). */
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** Base directory for relative paths (default `process.cwd()`). */
  readonly baseDir?: string;
}

const SAFE_PLACEHOLDER = "[SigningKey: REDACTED]";

/** Deterministic public fingerprint of an Ed25519 public key. */
export function computeKeyId(publicKey: KeyObject): string {
  return sha256Hex(publicKey.export({ type: "spki", format: "der" })).slice(0, 16);
}

const isEd25519 = (key: KeyObject): boolean => key.asymmetricKeyType === "ed25519";

/** Generate a new Ed25519 key pair (PKCS#8 / SPKI PEM). */
export function generateSigningKeyPair(): SigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    keyId: computeKeyId(publicKey),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

function seal(key: SigningKey): SigningKey {
  Object.defineProperty(key, "toJSON", { value: () => SAFE_PLACEHOLDER, enumerable: false });
  Object.defineProperty(key, inspect.custom, { value: () => SAFE_PLACEHOLDER, enumerable: false });
  return Object.freeze(key);
}

/** Build a `SigningKey` from PEM text. Throws `SigningKeyError` (no key bytes in messages). */
export function signingKeyFromPem(pem: string, label = "signing key"): SigningKey {
  // Env vars often carry PEM with literal "\n" sequences instead of newlines.
  const text = !pem.includes("\n") && pem.includes("\\n") ? pem.replace(/\\n/g, "\n") : pem;
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey({ key: text, format: "pem" });
  } catch {
    throw new SigningKeyError("INVALID_KEY", `${label} is not a valid unencrypted PEM private key (PKCS#8 Ed25519 expected)`);
  }
  if (!isEd25519(privateKey)) {
    throw new SigningKeyError("WRONG_KEY_TYPE", `${label} must be an Ed25519 key (got ${privateKey.asymmetricKeyType ?? "unknown"})`);
  }
  const publicKey = createPublicKey(privateKey);
  return seal({
    keyId: computeKeyId(publicKey),
    privateKey,
    publicKey,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  });
}

const errnoCode = (err: unknown): string =>
  typeof err === "object" && err !== null && typeof (err as { code?: unknown }).code === "string"
    ? (err as { code: string }).code
    : "UNKNOWN";

/**
 * Load an Ed25519 private key from an env var or a file (PEM, PKCS#8).
 * Fail-closed: any problem throws `SigningKeyError`.
 */
export async function loadSigningKey(source: SigningKeySource, options: LoadSigningKeyOptions = {}): Promise<SigningKey> {
  if (source.from === "env") {
    const env = options.env ?? process.env;
    const value = Object.hasOwn(env, source.key) ? env[source.key] : undefined;
    if (value === undefined) throw new SigningKeyError("ENV_MISSING", `signing key environment variable ${source.key} is not set`);
    if (value.trim().length === 0) throw new SigningKeyError("ENV_EMPTY", `signing key environment variable ${source.key} is empty`);
    return signingKeyFromPem(value, `signing key in ${source.key}`);
  }

  const path = isAbsolute(source.key) ? source.key : resolve(options.baseDir ?? process.cwd(), source.key);
  let size: number;
  try {
    const info = await stat(path);
    if (!info.isFile()) throw new SigningKeyError("FILE_NOT_REGULAR", `signing key file ${path} is not a regular file`);
    size = info.size;
  } catch (err: unknown) {
    if (err instanceof SigningKeyError) throw err;
    throw new SigningKeyError("FILE_UNREADABLE", `signing key file ${path} cannot be read (${errnoCode(err)})`);
  }
  if (size > MAX_SIGNING_KEY_FILE_BYTES) {
    throw new SigningKeyError("FILE_TOO_LARGE", `signing key file ${path} is larger than ${MAX_SIGNING_KEY_FILE_BYTES} bytes`);
  }
  let content: string;
  try {
    content = await readFile(path, "utf8");
  } catch (err: unknown) {
    throw new SigningKeyError("FILE_UNREADABLE", `signing key file ${path} cannot be read (${errnoCode(err)})`);
  }
  if (content.trim().length === 0) throw new SigningKeyError("FILE_EMPTY", `signing key file ${path} is empty`);
  return signingKeyFromPem(content, `signing key file ${path}`);
}

/**
 * Parse an Ed25519 public key (SPKI PEM). Private-key PEMs are refused, so a
 * private key is never accidentally distributed as "the public key".
 */
export function loadPublicKey(pem: string): PublicVerificationKey {
  if (/PRIVATE KEY/.test(pem)) {
    throw new SigningKeyError("INVALID_PUBLIC_KEY", "expected a public key but got a private key (never distribute the private key)");
  }
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: pem, format: "pem" });
  } catch {
    throw new SigningKeyError("INVALID_PUBLIC_KEY", "public key is not a valid PEM (SPKI) public key");
  }
  if (!isEd25519(publicKey)) {
    throw new SigningKeyError("INVALID_PUBLIC_KEY", `public key must be Ed25519 (got ${publicKey.asymmetricKeyType ?? "unknown"})`);
  }
  return Object.freeze({
    keyId: computeKeyId(publicKey),
    publicKey,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  });
}

type PublicKeyInput = KeyObject | string | PublicVerificationKey | SigningKey;

function toPublicKey(input: PublicKeyInput): KeyObject | null {
  try {
    if (typeof input === "string") return loadPublicKey(input).publicKey;
    if ("publicKey" in input) return input.publicKey;
    const key = input.type === "private" ? createPublicKey(input) : input;
    return key.type === "public" && isEd25519(key) ? key : null;
  } catch {
    return null;
  }
}

function decodeSignature(signature: unknown): Buffer | null {
  if (typeof signature !== "string" || !SIGNATURE_PATTERN.test(signature)) return null;
  const bytes = Buffer.from(signature, "base64url");
  // Reject non-canonical encodings so one signature has exactly one string form.
  if (bytes.length !== 64 || bytes.toString("base64url") !== signature) return null;
  return bytes;
}

// ---------------------------------------------------------------------------
// Entry signatures
// ---------------------------------------------------------------------------

/** Sign an audit `entryHash` (64 lowercase hex). Returns a base64url signature. Throws on invalid input. */
export function signHash(entryHashHex: string, privateKey: KeyObject | SigningKey): string {
  if (!HASH_PATTERN.test(entryHashHex)) throw new Error("entryHash must be 64 lowercase hex characters");
  const key = "privateKey" in privateKey ? privateKey.privateKey : privateKey;
  if (key.type !== "private" || !isEd25519(key)) throw new Error("signing requires an Ed25519 private key");
  return sign(null, Buffer.from(ENTRY_DOMAIN + entryHashHex, "utf8"), key).toString("base64url");
}

/** Verify an entry signature. Never throws: anything malformed is `false`. */
export function verifyHashSignature(entryHashHex: unknown, signatureB64Url: unknown, publicKey: PublicKeyInput): boolean {
  try {
    if (typeof entryHashHex !== "string" || !HASH_PATTERN.test(entryHashHex)) return false;
    const signature = decodeSignature(signatureB64Url);
    const key = toPublicKey(publicKey);
    if (signature === null || key === null) return false;
    return verify(null, Buffer.from(ENTRY_DOMAIN + entryHashHex, "utf8"), key, signature);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Signed checkpoints
// ---------------------------------------------------------------------------

export const SignedCheckpointSchema = z.strictObject({
  checkpointVersion: z.literal(1),
  /** Sequence number of the last entry covered (0 = empty log). */
  seq: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  /** entryHash of the entry at `seq` (genesis hash when seq is 0). */
  lastHash: z.string().regex(HASH_PATTERN),
  policyHash: z.string().max(128),
  timestamp: z.string().regex(ISO_UTC_PATTERN),
  keyId: z.string().regex(KEY_ID_PATTERN),
  signature: z.string().regex(SIGNATURE_PATTERN),
});

export type SignedCheckpoint = z.infer<typeof SignedCheckpointSchema>;

export interface CheckpointInput {
  readonly seq: number;
  readonly lastHash: string;
  readonly policyHash: string;
  readonly timestamp: Date | string;
}

const checkpointMessage = (body: Omit<SignedCheckpoint, "signature">): Buffer =>
  Buffer.from(CHECKPOINT_DOMAIN + canonicalJson(body), "utf8");

/**
 * Sign the head of an audit log. Store the result OUTSIDE the log (another
 * host, object storage with retention, a ticket...): it later proves how far
 * the log had grown, so deleting the newest entries or rewriting the file is
 * detected. Throws on invalid input.
 */
export function createSignedCheckpoint(input: CheckpointInput, signer: SigningKey): SignedCheckpoint {
  const timestamp = input.timestamp instanceof Date ? input.timestamp.toISOString() : input.timestamp;
  const body = {
    checkpointVersion: 1 as const,
    seq: input.seq,
    lastHash: input.lastHash,
    policyHash: input.policyHash,
    timestamp,
    keyId: signer.keyId,
  };
  const valid = SignedCheckpointSchema.omit({ signature: true }).parse(body);
  const signature = sign(null, checkpointMessage(valid), signer.privateKey).toString("base64url");
  return Object.freeze({ ...valid, signature });
}

export type CheckpointVerifyResult =
  | { readonly valid: true; readonly checkpoint: SignedCheckpoint }
  | { readonly valid: false; readonly reason: string };

/** Verify a checkpoint (any JSON value) against a public key. Never throws. */
export function verifySignedCheckpoint(checkpoint: unknown, publicKey: PublicKeyInput): CheckpointVerifyResult {
  try {
    const parsed = SignedCheckpointSchema.safeParse(checkpoint);
    if (!parsed.success) return { valid: false, reason: "Checkpoint does not match the checkpoint schema" };
    const key = toPublicKey(publicKey);
    if (key === null) return { valid: false, reason: "Invalid Ed25519 public key" };
    const { signature, ...body } = parsed.data;
    if (body.keyId !== computeKeyId(key)) {
      return { valid: false, reason: `Checkpoint was signed by key ${body.keyId}, not by the given public key (${computeKeyId(key)})` };
    }
    const bytes = decodeSignature(signature);
    if (bytes === null || !verify(null, checkpointMessage(body), key, bytes)) {
      return { valid: false, reason: "Checkpoint signature is invalid" };
    }
    return { valid: true, checkpoint: parsed.data };
  } catch {
    return { valid: false, reason: "Checkpoint could not be verified" };
  }
}
