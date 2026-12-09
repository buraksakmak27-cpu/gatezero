/**
 * Deterministic Information Flow Control (IFC): the per-session taint state
 * machine.
 *
 *   trusted ──(an `untrusted_source` tool ran and its output went to the agent)──> untrusted
 *
 * The transition is one-way: nothing (not even a human declassification,
 * which authorizes exactly ONE call) brings a session back to `trusted`. Only
 * a new session starts clean.
 *
 * The state is a plain value consulted by the gateway before every policy
 * evaluation (`integrity` goes into the evaluation context, so the evaluator
 * stays a pure function) and copied into audit entries and action receipts
 * as provenance: which tool, on which server, in which request, with which
 * labels, at what time, made the session untrusted.
 */
import { z } from "zod";

export const SESSION_INTEGRITY = ["trusted", "untrusted"] as const;
export type SessionIntegrity = (typeof SESSION_INTEGRITY)[number];
export const SessionIntegritySchema = z.enum(SESSION_INTEGRITY);

/** Upper bound on recorded provenance per session (the first sources are kept; the session is untrusted either way). */
export const MAX_TAINT_SOURCES = 32;

export const TaintLabelSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/, "Taint labels may contain only letters, digits, '_', '.', ':' and '-'");

/** One taint provenance record. Contains names and ids only, never argument or result values. */
export const TaintSourceSchema = z.strictObject({
  tool: z.string().min(1).max(256),
  server: z.string().min(1).max(256),
  requestId: z.string().min(1).max(256),
  labels: z.array(TaintLabelSchema).max(16),
  timestamp: z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, "ISO-8601 UTC timestamp"),
});

export const TaintSourcesSchema = z.array(TaintSourceSchema).max(MAX_TAINT_SOURCES);

export type TaintSource = z.infer<typeof TaintSourceSchema>;

export interface IntegritySnapshot {
  readonly integrity: SessionIntegrity;
  readonly taintSources: readonly TaintSource[];
}

const TRUSTED: IntegritySnapshot = Object.freeze({ integrity: "trusted", taintSources: Object.freeze([]) });

/**
 * Taint state of one agent session. Every session starts `trusted` with no
 * taint sources. All methods are synchronous, so a taint recorded before an
 * `await` is visible to every decision made after it.
 */
export class SessionTaint {
  #snapshot: IntegritySnapshot = TRUSTED;
  #dropped = 0;

  get integrity(): SessionIntegrity {
    return this.#snapshot.integrity;
  }

  /** Immutable view of the current state (safe to embed in audit entries and receipts). */
  snapshot(): IntegritySnapshot {
    return this.#snapshot;
  }

  /** Number of taint sources not recorded because the provenance list was full. */
  get droppedSources(): number {
    return this.#dropped;
  }

  /**
   * Mark the session untrusted and record where the untrusted data came from.
   * Idempotent in effect: once untrusted, the session stays untrusted. An
   * invalid provenance record still taints the session (fail-closed); it is
   * just not recorded verbatim.
   */
  taint(source: TaintSource): void {
    const parsed = TaintSourceSchema.safeParse({ ...source, labels: [...new Set(source.labels)].sort() });
    const sources = this.#snapshot.taintSources;
    if (!parsed.success || sources.length >= MAX_TAINT_SOURCES) {
      this.#dropped++;
      if (this.#snapshot.integrity === "untrusted") return;
      // Unrecordable first source: still untrusted, with a placeholder so the provenance is never empty.
      this.#snapshot = freeze([{ tool: "unknown", server: "unknown", requestId: "unknown", labels: [], timestamp: new Date(0).toISOString() }]);
      return;
    }
    this.#snapshot = freeze([...sources, parsed.data]);
  }
}

function freeze(taintSources: readonly TaintSource[]): IntegritySnapshot {
  return Object.freeze({
    integrity: "untrusted",
    taintSources: Object.freeze(taintSources.map((s) => Object.freeze({ ...s, labels: Object.freeze([...s.labels]) as string[] }))),
  });
}
