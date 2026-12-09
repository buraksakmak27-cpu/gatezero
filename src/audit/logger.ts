/**
 * Append-only, hash-chained JSONL audit logger.
 *
 * - Every `log()` call is queued and executed strictly one at a time, so
 *   concurrent tool calls can never interleave and fork the hash chain.
 * - Arguments (and the free-text reason) are redacted BEFORE hashing/writing.
 * - On open, the last existing entry is validated and the chain resumed from
 *   it; a corrupted or truncated file makes `open()` throw `AuditChainError`.
 * - Any failure to build or write an entry rejects with `AuditWriteError`.
 *   After a failed write the logger stays failed (the file may hold a partial
 *   line), so every later `log()` also rejects until the process restarts and
 *   re-validates the file.
 * - With a `signer` (v0.2), every entry's entryHash is signed with Ed25519
 *   (`keyId` + `signature` on the entry). A log is either signed by one key
 *   or unsigned: opening a signed log without its key, an unsigned log with a
 *   key, or a log signed by another key fails (no silent downgrade, no mixed
 *   logs; rotate keys by starting a new audit file).
 */
import { mkdir, open, stat } from "node:fs/promises";
import { dirname } from "node:path";
import { canonicalJson } from "../utils/canonical.js";
import {
  AuditEventSchema,
  GENESIS_HASH,
  checkEntryLine,
  computeEntryHash,
  type AuditEntry,
  type AuditEvent,
  type UnhashedAuditEntry,
} from "./entry.js";
import { AuditChainError, AuditWriteError } from "./errors.js";
import { createRedactor, redactText, type RedactionConfig } from "./redactor.js";
import { createSignedCheckpoint, signHash, verifyHashSignature, type SignedCheckpoint, type SigningKey } from "./signing.js";
import { verifyAuditLog } from "./verifier.js";

export interface AuditLoggerOptions {
  /** JSONL file path; parent directories are created if missing. */
  readonly path: string;
  readonly redaction: RedactionConfig;
  /** Clock injection for tests. Defaults to `() => new Date()`. */
  readonly now?: () => Date;
  /** fsync after every entry (default true). */
  readonly fsync?: boolean;
  /** Verify the whole chain on open instead of only the last entry (default false). */
  readonly verifyOnOpen?: boolean;
  /** Ed25519 key: sign every entry (see `loadSigningKey`). */
  readonly signer?: SigningKey;
}

/** Size of the chunks read backwards from the end of the file when resuming. */
const TAIL_CHUNK_BYTES = 64 * 1024;
/** Refuse to resume from a last line larger than this. */
const MAX_LINE_BYTES = 16 * 1024 * 1024;

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err));

/** Read the last line of a non-empty file that must end with "\n". */
async function readLastLine(path: string, size: number): Promise<string> {
  const handle = await open(path, "r");
  try {
    const lastByte = Buffer.alloc(1);
    await handle.read(lastByte, 0, 1, size - 1);
    if (lastByte[0] !== 0x0a) {
      throw new AuditChainError(`Audit log ${path} does not end with a newline (incomplete or truncated last entry)`);
    }

    const end = size - 1; // exclusive end of the last line (drop the trailing "\n")
    let start = end;
    const chunks: Buffer[] = [];
    while (start > 0) {
      const length = Math.min(TAIL_CHUNK_BYTES, start);
      const chunk = Buffer.alloc(length);
      await handle.read(chunk, 0, length, start - length);
      const newline = chunk.lastIndexOf(0x0a);
      if (newline !== -1) {
        chunks.unshift(chunk.subarray(newline + 1));
        start -= length - newline - 1;
        break;
      }
      chunks.unshift(chunk);
      start -= length;
      if (end - start > MAX_LINE_BYTES) {
        throw new AuditChainError(`Last entry of audit log ${path} exceeds ${MAX_LINE_BYTES} bytes`);
      }
    }
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
    } catch {
      throw new AuditChainError(`Last entry of audit log ${path} is not valid UTF-8`);
    }
  } finally {
    await handle.close();
  }
}

export class AuditLogger {
  readonly path: string;
  readonly #redact: (value: unknown) => unknown;
  readonly #redaction: RedactionConfig;
  readonly #now: () => Date;
  readonly #fsync: boolean;
  readonly #signer: SigningKey | undefined;
  #seq: number;
  #lastHash: string;
  #queue: Promise<unknown> = Promise.resolve();
  #failure: unknown = undefined;

  private constructor(options: AuditLoggerOptions, seq: number, lastHash: string) {
    this.path = options.path;
    this.#redaction = options.redaction;
    this.#redact = createRedactor(options.redaction);
    this.#now = options.now ?? (() => new Date());
    this.#fsync = options.fsync ?? true;
    this.#signer = options.signer;
    this.#seq = seq;
    this.#lastHash = lastHash;
  }

  /**
   * Open (or create) an audit log and resume its chain.
   * @throws AuditWriteError if the directory cannot be created / file not inspected.
   * @throws AuditChainError if the existing file is corrupted.
   */
  static async open(options: AuditLoggerOptions): Promise<AuditLogger> {
    try {
      await mkdir(dirname(options.path), { recursive: true });
    } catch (err: unknown) {
      throw new AuditWriteError(`Cannot create audit log directory: ${errorMessage(err)}`, { cause: err });
    }

    let size: number;
    try {
      const info = await stat(options.path);
      if (!info.isFile()) throw new AuditWriteError(`Audit log path ${options.path} is not a regular file`);
      size = info.size;
    } catch (err: unknown) {
      if (err instanceof AuditWriteError) throw err;
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new AuditWriteError(`Cannot inspect audit log: ${errorMessage(err)}`, { cause: err });
      }
      size = 0;
    }

    if (size === 0) return new AuditLogger(options, 0, GENESIS_HASH);

    const signer = options.signer;
    if (options.verifyOnOpen === true) {
      const result = await verifyAuditLog(
        options.path,
        signer !== undefined ? { publicKeyPem: signer.publicKeyPem, requireSignatures: true } : {},
      );
      if (!result.valid) {
        throw new AuditChainError(`Audit log ${options.path} failed verification at line ${result.failedLine}: ${result.reason}`);
      }
    }

    let line: string;
    try {
      line = await readLastLine(options.path, size);
    } catch (err: unknown) {
      if (err instanceof AuditChainError) throw err;
      throw new AuditChainError(`Cannot read audit log ${options.path}: ${errorMessage(err)}`, { cause: err });
    }
    const check = checkEntryLine(line);
    if (!check.ok) throw new AuditChainError(`Last entry of audit log ${options.path} is invalid: ${check.reason}`);
    const last = check.entry;
    if (signer === undefined && last.keyId !== undefined) {
      throw new AuditChainError(
        `Audit log ${options.path} is signed (keyId ${last.keyId}) but no signing key is configured; refusing to append unsigned entries`,
      );
    }
    if (signer !== undefined) {
      if (last.keyId === undefined) {
        throw new AuditChainError(
          `Audit log ${options.path} has unsigned entries; signing cannot be enabled on an unsigned log (start a new audit file)`,
        );
      }
      if (last.keyId !== signer.keyId) {
        throw new AuditChainError(
          `Audit log ${options.path} is signed by key ${last.keyId}, not the configured key ${signer.keyId} (start a new audit file when rotating keys)`,
        );
      }
      if (!verifyHashSignature(last.entryHash, last.signature, signer)) {
        throw new AuditChainError(`Last entry of audit log ${options.path} has an invalid signature`);
      }
    }
    return new AuditLogger(options, last.seq, last.entryHash);
  }

  /** Sequence number of the last written entry (0 if none). */
  get seq(): number {
    return this.#seq;
  }

  /** entryHash of the last written entry (genesis hash if none). */
  get lastHash(): string {
    return this.#lastHash;
  }

  /**
   * Redact, hash-chain and append one event. Resolves with the exact entry
   * written; rejects with `AuditWriteError` (caller must then deny).
   */
  log(event: AuditEvent): Promise<AuditEntry> {
    const task = this.#queue.then(() => this.#append(event));
    // Keep the queue alive regardless of this task's outcome.
    this.#queue = task.catch(() => undefined);
    return task;
  }

  /** The Ed25519 signing key (also used for action receipts), if configured. */
  get signer(): SigningKey | undefined {
    return this.#signer;
  }

  /** keyId of the signing key, or null for an unsigned log. */
  get keyId(): string | null {
    return this.#signer?.keyId ?? null;
  }

  /**
   * Sign the current head of the log (after every queued write). Store the
   * result outside the log to detect later truncation or rewriting.
   * Requires a signer.
   */
  checkpoint(policyHash: string): Promise<SignedCheckpoint> {
    const signer = this.#signer;
    if (signer === undefined) return Promise.reject(new Error("Checkpoints require a signing key"));
    const task = this.#queue.then(() => {
      if (this.#failure !== undefined) throw new AuditWriteError("Audit logger is in a failed state", { cause: this.#failure });
      return createSignedCheckpoint({ seq: this.#seq, lastHash: this.#lastHash, policyHash, timestamp: this.#now() }, signer);
    });
    this.#queue = task.catch(() => undefined);
    return task;
  }

  /** Resolves once every queued write has settled. */
  async flush(): Promise<void> {
    await this.#queue;
  }

  #build(event: AuditEvent): { entry: AuditEntry; line: string } {
    const valid = AuditEventSchema.parse(event);
    const unhashed: UnhashedAuditEntry = {
      ...valid,
      reason: redactText(valid.reason, this.#redaction),
      arguments: this.#redact(valid.arguments ?? {}),
      ...(valid.delegation !== undefined
        ? {
            delegation: {
              rootPrincipal: redactText(valid.delegation.rootPrincipal, this.#redaction),
              depth: valid.delegation.depth,
              chainPath: valid.delegation.chainPath.map((p) => redactText(p, this.#redaction)),
            },
          }
        : {}),
      ...(valid.accountability !== undefined
        ? { accountability: { ...valid.accountability, owner: redactText(valid.accountability.owner, this.#redaction) } }
        : {}),
      seq: this.#seq + 1,
      timestamp: this.#now().toISOString(),
      prevHash: this.#lastHash,
    };
    const entryHash = computeEntryHash(unhashed);
    const entry: AuditEntry =
      this.#signer === undefined
        ? { ...unhashed, entryHash }
        : { ...unhashed, entryHash, keyId: this.#signer.keyId, signature: signHash(entryHash, this.#signer) };
    return { entry, line: canonicalJson(entry) };
  }

  async #append(event: AuditEvent): Promise<AuditEntry> {
    if (this.#failure !== undefined) {
      throw new AuditWriteError("Audit logger is in a failed state after an earlier write error", {
        cause: this.#failure,
      });
    }

    let built: { entry: AuditEntry; line: string };
    try {
      built = this.#build(event);
    } catch (err: unknown) {
      // Nothing was written, so the chain is intact; only this event fails.
      throw new AuditWriteError(`Cannot build audit entry: ${errorMessage(err)}`, { cause: err });
    }

    try {
      const handle = await open(this.path, "a");
      try {
        await handle.writeFile(`${built.line}\n`, "utf8");
        if (this.#fsync) await handle.sync();
      } finally {
        await handle.close();
      }
    } catch (err: unknown) {
      this.#failure = err;
      throw new AuditWriteError(`Cannot write audit entry: ${errorMessage(err)}`, { cause: err });
    }

    this.#seq = built.entry.seq;
    this.#lastHash = built.entry.entryHash;
    return built.entry;
  }
}
