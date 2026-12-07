/**
 * Offline audit-chain verifier. Streams the JSONL file and checks, for every
 * line: valid UTF-8 + JSON, schema, canonical byte form, recomputed entryHash,
 * `seq` = previous + 1 (starting at 1) and `prevHash` = previous entryHash.
 *
 * Limitation: a hash chain alone cannot detect truncation of the newest
 * entries or a full rewrite of the file. Pass `expectedLastHash` (stored
 * elsewhere, e.g. a checkpoint) to detect truncation.
 */
import { createReadStream } from "node:fs";
import { GENESIS_HASH, checkEntryLine } from "./entry.js";

export type VerifyResult =
  | { readonly valid: true; readonly entryCount: number; readonly lastHash: string }
  | { readonly valid: false; readonly failedLine: number; readonly reason: string };

export interface VerifyOptions {
  /** If given, the last entry's hash must equal this value. */
  readonly expectedLastHash?: string;
}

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
  #lineNo = 0;
  #prevSeq = 0;
  #prevHash = GENESIS_HASH;

  /** Returns a failure reason, or null if the line extends the chain. */
  push(line: string): string | null {
    this.#lineNo++;
    const check = checkEntryLine(line);
    if (!check.ok) return check.reason;
    const { entry } = check;
    if (entry.seq !== this.#prevSeq + 1) return `Expected seq ${this.#prevSeq + 1}, found ${entry.seq}`;
    if (entry.prevHash !== this.#prevHash) return "prevHash does not match the previous entry's entryHash";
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

  finish(options: VerifyOptions = {}): VerifyResult {
    if (options.expectedLastHash !== undefined && options.expectedLastHash !== this.#prevHash) {
      return {
        valid: false,
        failedLine: this.#lineNo,
        reason: "Last entry hash does not match expectedLastHash (log truncated or replaced)",
      };
    }
    return { valid: true, entryCount: this.#lineNo, lastHash: this.#prevHash };
  }
}

/** Verify already-split lines (without their trailing newlines). */
export function verifyAuditLines(lines: Iterable<string>, options: VerifyOptions = {}): VerifyResult {
  const chain = new ChainVerifier();
  for (const line of lines) {
    const reason = chain.push(line);
    if (reason !== null) return { valid: false, failedLine: chain.lineCount, reason };
  }
  return chain.finish(options);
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
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const chain = new ChainVerifier();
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

  return chain.finish(options);
}
