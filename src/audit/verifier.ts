/**
 * Offline audit-chain verifier. Streams the JSONL file and checks, for every
 * line: valid UTF-8 + JSON, schema, canonical byte form, recomputed entryHash,
 * `seq` = previous + 1 (starting at 1) and `prevHash` = previous entryHash.
 *
 * A hash chain alone cannot detect a full rewrite of the file or the
 * deletion of the newest entries. Two v0.2 additions close those gaps:
 * - `publicKeyPem` / `requireSignatures`: every entry must carry a valid
 *   Ed25519 signature from that key, so the chain cannot be rebuilt without
 *   the private key.
 * - `checkpoint`: a signed checkpoint stored elsewhere proves how far the
 *   log had grown; fewer entries, or a different hash at that seq, fails.
 *
 * `failedLine` is 1-based. 0 means the options themselves were unusable
 * (bad public key, invalid checkpoint...) and no line was checked.
 */
import { createReadStream } from "node:fs";
import { GENESIS_HASH, checkEntryLine } from "./entry.js";
import { loadPublicKey, verifyHashSignature, verifySignedCheckpoint, type PublicVerificationKey, type SignedCheckpoint } from "./signing.js";

/**
 * - verified:   a public key was given and every entry's signature checked out.
 * - unverified: some entries are signed but no public key was given.
 * - unsigned:   no entry is signed (v0.1 log) and no key was given.
 */
export type SignatureStatus = "verified" | "unverified" | "unsigned";

export type VerifyResult =
  | {
      readonly valid: true;
      readonly entryCount: number;
      readonly lastHash: string;
      readonly signatureStatus: SignatureStatus;
      /** keyId of the verifying public key (null without one). */
      readonly keyId: string | null;
      /** seq of the verified checkpoint, if one was given. */
      readonly checkpointSeq: number | null;
    }
  | { readonly valid: false; readonly failedLine: number; readonly reason: string };

export interface VerifyOptions {
  /** If given, the last entry's hash must equal this value. */
  readonly expectedLastHash?: string;
  /** Ed25519 public key (SPKI PEM). When given, every entry must be signed by it. */
  readonly publicKeyPem?: string;
  /** Reject unsigned entries. Requires `publicKeyPem` (fail-closed without it). */
  readonly requireSignatures?: boolean;
  /** A signed checkpoint (as parsed JSON). Requires `publicKeyPem`. */
  readonly checkpoint?: unknown;
}

export interface VerifyContext {
  readonly key: PublicVerificationKey | null;
  readonly checkpoint: SignedCheckpoint | null;
  readonly expectedLastHash: string | undefined;
}

export type PrepareResult = { readonly ok: true; readonly context: VerifyContext } | { readonly ok: false; readonly reason: string };

/** Validate the options once, before any line is read. */
export function prepareVerification(options: VerifyOptions = {}): PrepareResult {
  let key: PublicVerificationKey | null = null;
  if (options.publicKeyPem !== undefined) {
    try {
      key = loadPublicKey(options.publicKeyPem);
    } catch (err: unknown) {
      return { ok: false, reason: `Invalid public key: ${err instanceof Error ? err.message : "unreadable"}` };
    }
  }
  if (options.requireSignatures === true && key === null) {
    return { ok: false, reason: "requireSignatures needs a public key to verify signatures against" };
  }
  let checkpoint: SignedCheckpoint | null = null;
  if (options.checkpoint !== undefined) {
    if (key === null) return { ok: false, reason: "A signed checkpoint can only be verified with a public key" };
    const result = verifySignedCheckpoint(options.checkpoint, key);
    if (!result.valid) return { ok: false, reason: `Checkpoint rejected: ${result.reason}` };
    checkpoint = result.checkpoint;
    if (checkpoint.seq === 0 && checkpoint.lastHash !== GENESIS_HASH) {
      return { ok: false, reason: "Checkpoint rejected: a seq-0 checkpoint must carry the genesis hash" };
    }
  }
  return { ok: true, context: { key, checkpoint, expectedLastHash: options.expectedLastHash } };
}

const NO_CONTEXT: VerifyContext = { key: null, checkpoint: null, expectedLastHash: undefined };

const MAX_LINE_BYTES = 16 * 1024 * 1024;

interface RawLine {
  readonly bytes: Buffer;
  readonly terminated: boolean;
}

class LineTooLongError extends Error {}

/**
 * Incremental chain checker shared by the file verifier and in-memory checks.
 * Feed lines in order; the first failure is reported with its 1-based line.
 */
export class ChainVerifier {
  readonly #ctx: VerifyContext;
  #lineNo = 0;
  #prevSeq = 0;
  #prevHash = GENESIS_HASH;
  #signedCount = 0;

  /** Pass a context from `prepareVerification`; without one only the hash chain is checked. */
  constructor(context: VerifyContext = NO_CONTEXT) {
    this.#ctx = context;
  }

  /** Returns a failure reason, or null if the line extends the chain. */
  push(line: string): string | null {
    this.#lineNo++;
    const check = checkEntryLine(line);
    if (!check.ok) return check.reason;
    const { entry } = check;
    if (entry.seq !== this.#prevSeq + 1) return `Expected seq ${this.#prevSeq + 1}, found ${entry.seq}`;
    if (entry.prevHash !== this.#prevHash) return "prevHash does not match the previous entry's entryHash";

    const { key, checkpoint } = this.#ctx;
    if (entry.signature !== undefined) this.#signedCount++;
    if (key !== null) {
      if (entry.keyId === undefined || entry.signature === undefined) return "Entry is not signed (signatures are required)";
      if (entry.keyId !== key.keyId) return `Entry is signed by key ${entry.keyId}, expected ${key.keyId}`;
      if (!verifyHashSignature(entry.entryHash, entry.signature, key)) return "Invalid Ed25519 signature";
    }
    if (checkpoint !== null && entry.seq === checkpoint.seq && entry.entryHash !== checkpoint.lastHash) {
      return `Entry ${entry.seq} does not match the signed checkpoint (log was rewritten)`;
    }

    this.#prevSeq = entry.seq;
    this.#prevHash = entry.entryHash;
    return null;
  }

  get lineCount(): number {
    return this.#lineNo;
  }

  get lastHash(): string {
    return this.#prevHash;
  }

  finish(options: Pick<VerifyOptions, "expectedLastHash"> = {}): VerifyResult {
    const expectedLastHash = options.expectedLastHash ?? this.#ctx.expectedLastHash;
    const { checkpoint, key } = this.#ctx;
    if (checkpoint !== null && this.#prevSeq < checkpoint.seq) {
      return {
        valid: false,
        failedLine: this.#lineNo + 1,
        reason: `Log ends at seq ${this.#prevSeq} but the signed checkpoint covers seq ${checkpoint.seq} (newest entries were removed)`,
      };
    }
    if (expectedLastHash !== undefined && expectedLastHash !== this.#prevHash) {
      return {
        valid: false,
        failedLine: this.#lineNo,
        reason: "Last entry hash does not match expectedLastHash (log truncated or replaced)",
      };
    }
    const signatureStatus: SignatureStatus = key !== null ? "verified" : this.#signedCount > 0 ? "unverified" : "unsigned";
    return {
      valid: true,
      entryCount: this.#lineNo,
      lastHash: this.#prevHash,
      signatureStatus,
      keyId: key?.keyId ?? null,
      checkpointSeq: checkpoint?.seq ?? null,
    };
  }
}

/** Verify already-split lines (without their trailing newlines). */
export function verifyAuditLines(lines: Iterable<string>, options: VerifyOptions = {}): VerifyResult {
  const prepared = prepareVerification(options);
  if (!prepared.ok) return { valid: false, failedLine: 0, reason: prepared.reason };
  const chain = new ChainVerifier(prepared.context);
  for (const line of lines) {
    const reason = chain.push(line);
    if (reason !== null) return { valid: false, failedLine: chain.lineCount, reason };
  }
  return chain.finish();
}

async function* readRawLines(path: string): AsyncGenerator<RawLine> {
  let pending: Buffer[] = [];
  let pendingBytes = 0;
  for await (const chunk of createReadStream(path) as AsyncIterable<Buffer>) {
    let start = 0;
    let newline = chunk.indexOf(0x0a, start);
    while (newline !== -1) {
      pending.push(chunk.subarray(start, newline));
      yield { bytes: Buffer.concat(pending), terminated: true };
      pending = [];
      pendingBytes = 0;
      start = newline + 1;
      newline = chunk.indexOf(0x0a, start);
    }
    if (start < chunk.length) {
      pending.push(chunk.subarray(start));
      pendingBytes += chunk.length - start;
      if (pendingBytes > MAX_LINE_BYTES) throw new LineTooLongError();
    }
  }
  if (pending.length > 0) yield { bytes: Buffer.concat(pending), terminated: false };
}

export async function verifyAuditLog(filePath: string, options: VerifyOptions = {}): Promise<VerifyResult> {
  const prepared = prepareVerification(options);
  if (!prepared.ok) return { valid: false, failedLine: 0, reason: prepared.reason };
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const chain = new ChainVerifier(prepared.context);
  let lineNo = 0;

  try {
    for await (const raw of readRawLines(filePath)) {
      lineNo++;
      const fail = (reason: string): VerifyResult => ({ valid: false, failedLine: lineNo, reason });

      if (!raw.terminated) return fail("Last line is not newline-terminated (incomplete or truncated entry)");

      let text: string;
      try {
        text = decoder.decode(raw.bytes);
      } catch {
        return fail("Line is not valid UTF-8");
      }

      const reason = chain.push(text);
      if (reason !== null) return fail(reason);
    }
  } catch (err: unknown) {
    if (err instanceof LineTooLongError) {
      return { valid: false, failedLine: lineNo + 1, reason: `Line exceeds ${MAX_LINE_BYTES} bytes` };
    }
    const message = err instanceof Error ? err.message : String(err);
    return { valid: false, failedLine: lineNo, reason: `Cannot read audit log: ${message}` };
  }

  return chain.finish();
}
