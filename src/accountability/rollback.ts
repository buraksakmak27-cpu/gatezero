/**
 * Compensating rollback.
 *
 *   executeRollback(original receipt)
 *     1. verify the receipt's Ed25519 signature                       INVALID_RECEIPT
 *     2. (optional) verify the audit chain and the receipt's link
 *        to its execution_result entry                                AUDIT_CHAIN_INVALID
 *     3. it must carry a sealed compensation plan                     NOT_COMPENSABLE
 *        for the executor's server                                    SERVER_MISMATCH
 *     4. the plan must not have expired                               COMPENSATION_WINDOW_EXPIRED
 *     5. claim the receipt in the reversal ledger (atomic)            ALREADY_REVERSED / REVERSAL_ATTEMPTED
 *     6. run EXACTLY the sealed tool + arguments
 *     7. seal a ReversalReceipt (compensated | failed)                COMPENSATION_FAILED on failure
 *
 * Exactly-once: the ledger claim happens BEFORE the compensating call, and a
 * receipt that was ever claimed can never be compensated again, even if the
 * attempt failed or crashed half-way (a failed refund may still have gone
 * through). Those cases go to a human, with a RemediationClaim as evidence.
 */
import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { checkEntryLine } from "../audit/entry.js";
import type { SigningKey } from "../audit/signing.js";
import { verifyAuditLog } from "../audit/verifier.js";
import { receiptHash, resultForReceipt, verifyActionReceipt, type ActionReceipt } from "../receipts/receipt.js";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { hexEqual, originalReceiptHash, ReversalReceiptSchema, sealReversalReceipt, type KeyInput, type ReversalReceipt } from "./records.js";

// ---------------------------------------------------------------------------
// Reversal ledger
// ---------------------------------------------------------------------------

export type LedgerStatus = "pending" | "reversed" | "failed";

export interface LedgerRecord {
  readonly originalReceiptId: string;
  readonly originalReceiptHash: string;
  readonly status: LedgerStatus;
  readonly actor: string;
  readonly startedAt: string;
  readonly reversal?: ReversalReceipt;
}

export type LedgerClaim = { readonly ok: true } | { readonly ok: false; readonly existing: LedgerRecord };

/** Remembers which receipts have been (or are being) compensated. `claim` must be atomic. */
export interface ReversalLedger {
  claim(record: Omit<LedgerRecord, "status" | "reversal">): Promise<LedgerClaim>;
  finish(originalReceiptId: string, reversal: ReversalReceipt): Promise<void>;
  get(originalReceiptId: string): Promise<LedgerRecord | undefined>;
}

const finalStatus = (reversal: ReversalReceipt): LedgerStatus => (reversal.outcome === "compensated" ? "reversed" : "failed");

/** In-process ledger (tests, embedded use). Check-and-set is synchronous. */
export class MemoryReversalLedger implements ReversalLedger {
  readonly #records = new Map<string, LedgerRecord>();

  claim(record: Omit<LedgerRecord, "status" | "reversal">): Promise<LedgerClaim> {
    const existing = this.#records.get(record.originalReceiptId);
    if (existing !== undefined) return Promise.resolve({ ok: false, existing });
    this.#records.set(record.originalReceiptId, Object.freeze({ ...record, status: "pending" }));
    return Promise.resolve({ ok: true });
  }

  finish(originalReceiptId: string, reversal: ReversalReceipt): Promise<void> {
    const existing = this.#records.get(originalReceiptId);
    if (existing === undefined) return Promise.reject(new Error(`no ledger claim for ${originalReceiptId}`));
    this.#records.set(originalReceiptId, Object.freeze({ ...existing, status: finalStatus(reversal), reversal }));
    return Promise.resolve();
  }

  get(originalReceiptId: string): Promise<LedgerRecord | undefined> {
    return Promise.resolve(this.#records.get(originalReceiptId));
  }
}

const RECEIPT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Durable ledger: one file per original receipt in `dir`, created with
 * O_CREAT|O_EXCL (`wx`), so two processes can never both claim a receipt.
 */
export class FileReversalLedger implements ReversalLedger {
  readonly #dir: string;

  constructor(dir: string) {
    this.#dir = dir;
  }

  #path(originalReceiptId: string): string {
    if (!RECEIPT_ID.test(originalReceiptId)) throw new Error("invalid receipt id");
    return join(this.#dir, `${originalReceiptId}.json`);
  }

  async claim(record: Omit<LedgerRecord, "status" | "reversal">): Promise<LedgerClaim> {
    await mkdir(this.#dir, { recursive: true });
    const path = this.#path(record.originalReceiptId);
    let handle;
    try {
      handle = await open(path, "wx", 0o600);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      const existing = await this.get(record.originalReceiptId);
      // Unreadable or half-written: still claimed (fail-closed).
      return { ok: false, existing: existing ?? { ...record, status: "pending" } };
    }
    try {
      await handle.writeFile(`${canonicalJson({ ...record, status: "pending" })}\n`);
      await handle.sync();
    } finally {
      await handle.close();
    }
    return { ok: true };
  }

  async finish(originalReceiptId: string, reversal: ReversalReceipt): Promise<void> {
    const existing = await this.get(originalReceiptId);
    if (existing === undefined) throw new Error(`no ledger claim for ${originalReceiptId}`);
    await writeFile(this.#path(originalReceiptId), `${canonicalJson({ ...existing, status: finalStatus(reversal), reversal })}\n`, { mode: 0o600 });
  }

  async get(originalReceiptId: string): Promise<LedgerRecord | undefined> {
    let text: string;
    try {
      text = await readFile(this.#path(originalReceiptId), "utf8");
    } catch {
      return undefined;
    }
    try {
      const raw = JSON.parse(text) as LedgerRecord;
      const reversal = raw.reversal !== undefined ? ReversalReceiptSchema.parse(raw.reversal) : undefined;
      return { ...raw, ...(reversal !== undefined ? { reversal } : {}) };
    } catch {
      return undefined;
    }
  }
}

// ---------------------------------------------------------------------------
// Audit chain link
// ---------------------------------------------------------------------------

export type AuditLinkResult = { readonly ok: true } | { readonly ok: false; readonly reason: string };

/**
 * The audit log verifies end to end (hash chain, and signatures if a key is
 * given), and the receipt points at a real `execution_result` entry of the
 * same request and policy.
 */
export async function verifyReceiptAuditLink(receipt: ActionReceipt, auditPath: string, publicKeyPem?: string): Promise<AuditLinkResult> {
  const chain = await verifyAuditLog(auditPath, publicKeyPem !== undefined ? { publicKeyPem } : {});
  if (!chain.valid) return { ok: false, reason: `audit log invalid at line ${chain.failedLine}: ${chain.reason}` };
  const lines = (await readFile(auditPath, "utf8")).split("\n");
  const line = lines[receipt.auditSeq - 1];
  if (line === undefined) return { ok: false, reason: `audit log has no entry ${receipt.auditSeq}` };
  const checked = checkEntryLine(line);
  if (!checked.ok) return { ok: false, reason: checked.reason };
  const e = checked.entry;
  if (e.seq !== receipt.auditSeq || !hexEqual(e.entryHash, receipt.auditEntryHash)) return { ok: false, reason: "the receipt's audit link does not match the log" };
  if (e.eventType !== "execution_result" || e.requestId !== receipt.requestId || e.policyHash !== receipt.policyHash) {
    return { ok: false, reason: "the linked audit entry is not this call's execution_result under the same policy" };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// executeRollback
// ---------------------------------------------------------------------------

/** Runs the compensating tool call (an MCP client, a DownstreamConnection, ...). */
export type CompensationExecutor = (tool: string, args: Record<string, unknown>) => Promise<unknown>;

export type RollbackFailureCode =
  | "INVALID_INPUT"
  | "INVALID_RECEIPT"
  | "AUDIT_CHAIN_INVALID"
  | "NOT_COMPENSABLE"
  | "SERVER_MISMATCH"
  | "COMPENSATION_WINDOW_EXPIRED"
  | "ALREADY_REVERSED"
  | "REVERSAL_ATTEMPTED"
  | "COMPENSATION_FAILED";

export type RollbackResult =
  | { readonly ok: true; readonly reversal: ReversalReceipt; readonly result: unknown }
  | {
      readonly ok: false;
      readonly code: RollbackFailureCode;
      readonly reason: string;
      /** COMPENSATION_FAILED: the signed record of the failed attempt; ALREADY_REVERSED: the earlier reversal. */
      readonly reversal?: ReversalReceipt;
      readonly result?: unknown;
    };

export interface ExecuteRollbackOptions {
  /** The original ActionReceipt (as returned in `_meta.gatezero.receipt`). */
  readonly receipt: unknown;
  /** The gateway's receipt key. */
  readonly publicKeyPem: KeyInput;
  /** Signs the ReversalReceipt. */
  readonly signer: SigningKey;
  readonly executor: CompensationExecutor;
  readonly ledger: ReversalLedger;
  readonly actor: string;
  readonly reason: string;
  /** Server id the executor talks to: must equal the plan's server. */
  readonly server?: string;
  /** Also verify the audit chain and the receipt's link into it. */
  readonly auditLog?: { readonly path: string; readonly publicKeyPem?: string };
  readonly now?: () => Date;
}

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err));

function isErrorResult(result: unknown): boolean {
  return typeof result !== "object" || result === null || (result as { isError?: unknown }).isError === true;
}

/** Compensate one action, exactly once. Never throws. */
export async function executeRollback(options: ExecuteRollbackOptions): Promise<RollbackResult> {
  const now = options.now ?? (() => new Date());
  if (typeof options.actor !== "string" || options.actor.length === 0 || options.actor.length > 128) return { ok: false, code: "INVALID_INPUT", reason: "actor must be 1-128 characters" };
  if (typeof options.reason !== "string" || options.reason.length === 0 || options.reason.length > 1000) return { ok: false, code: "INVALID_INPUT", reason: "reason must be 1-1000 characters" };

  // 1. Signature first: nothing else is trusted before it.
  const verified = verifyActionReceipt(options.receipt, { publicKeyPem: options.publicKeyPem });
  if (!verified.ok) return { ok: false, code: "INVALID_RECEIPT", reason: `${verified.code}: ${verified.reason}` };
  const receipt = verified.receipt;

  // 2. Chain validity.
  if (options.auditLog !== undefined) {
    try {
      const link = await verifyReceiptAuditLink(receipt, options.auditLog.path, options.auditLog.publicKeyPem);
      if (!link.ok) return { ok: false, code: "AUDIT_CHAIN_INVALID", reason: link.reason };
    } catch (err: unknown) {
      return { ok: false, code: "AUDIT_CHAIN_INVALID", reason: `audit log could not be read: ${errorMessage(err)}` };
    }
  }

  // 3. Something to run, on the right server.
  const plan = receipt.compensationPlan;
  if (plan === undefined || receipt.reversibility !== "compensable") {
    return { ok: false, code: "NOT_COMPENSABLE", reason: `the action is ${receipt.reversibility ?? "of unknown reversibility"} and carries no sealed compensation plan` };
  }
  if (options.server !== undefined && options.server !== plan.server) {
    return { ok: false, code: "SERVER_MISMATCH", reason: `the plan runs on "${plan.server}", the executor is connected to "${options.server}"` };
  }
  if (!hexEqual(sha256Hex(canonicalJson(plan.arguments)), plan.argumentsHash)) return { ok: false, code: "INVALID_RECEIPT", reason: "plan arguments do not match argumentsHash" };

  // 4. Window.
  const startedAt = now();
  if (!(startedAt.getTime() <= Date.parse(plan.expiresAt))) {
    return { ok: false, code: "COMPENSATION_WINDOW_EXPIRED", reason: `the compensation window closed at ${plan.expiresAt}` };
  }

  // 5. Exactly once.
  const originalHash = originalReceiptHash(receipt);
  let claim;
  try {
    claim = await options.ledger.claim({ originalReceiptId: receipt.receiptId, originalReceiptHash: originalHash, actor: options.actor, startedAt: startedAt.toISOString() });
  } catch (err: unknown) {
    return { ok: false, code: "REVERSAL_ATTEMPTED", reason: `reversal ledger unavailable (fail-closed): ${errorMessage(err)}` };
  }
  if (!claim.ok) {
    const e = claim.existing;
    return e.status === "reversed"
      ? { ok: false, code: "ALREADY_REVERSED", reason: `receipt ${receipt.receiptId} was already reversed by ${e.actor} at ${e.startedAt}`, ...(e.reversal !== undefined ? { reversal: e.reversal } : {}) }
      : {
          ok: false,
          code: "REVERSAL_ATTEMPTED",
          reason: `a reversal of receipt ${receipt.receiptId} was already attempted (${e.status}); it will not be retried automatically. File a remediation claim.`,
          ...(e.reversal !== undefined ? { reversal: e.reversal } : {}),
        };
  }

  // 6. Exactly the sealed call.
  let result: unknown;
  try {
    result = await options.executor(plan.tool, { ...plan.arguments });
  } catch (err: unknown) {
    result = { content: [{ type: "text", text: `Compensation call failed: ${errorMessage(err).slice(0, 500)}` }], isError: true };
  }
  const failed = isErrorResult(result);

  // 7. Seal + record.
  let reversal: ReversalReceipt;
  try {
    reversal = sealReversalReceipt(
      {
        reversalId: randomUUID(),
        issuedAt: now().toISOString(),
        originalReceiptId: receipt.receiptId,
        originalReceiptHash: originalHash,
        originalKeyId: receipt.keyId,
        policyHash: receipt.policyHash,
        server: plan.server,
        tool: plan.tool,
        argumentsHash: plan.argumentsHash,
        outcome: failed ? "failed" : "compensated",
        compensationResult: { isError: failed, resultHash: receiptHash(resultForReceipt(result ?? null)) },
        actor: options.actor,
        reason: options.reason,
      },
      options.signer,
    );
    await options.ledger.finish(receipt.receiptId, reversal);
  } catch (err: unknown) {
    // The compensating call ran but could not be sealed: the ledger stays "pending" (never retried).
    return { ok: false, code: "COMPENSATION_FAILED", reason: `compensation ran (${failed ? "error" : "ok"}) but could not be sealed: ${errorMessage(err)}`, result };
  }
  if (failed) return { ok: false, code: "COMPENSATION_FAILED", reason: "the compensating tool returned an error", reversal, result };
  return { ok: true, reversal, result };
}
