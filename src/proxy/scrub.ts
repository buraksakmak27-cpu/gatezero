/**
 * Response scrubber: everything returned to the agent (tool results, error
 * messages, tool listings) passes through here.
 *
 * 1. Every resolved credential value is replaced, including its common
 *    encodings (JSON-escaped, URL-encoded, base64, base64url), using plain
 *    substring replacement (no regex built from secrets).
 * 2. The enabled built-in detectors run on every string.
 * Object keys are scrubbed too. Cycles, excessive depth, oversized strings
 * and non-JSON values are replaced by markers (fail-closed).
 */
import { applyDetectors, type DetectorName } from "../audit/detectors.js";
import type { ResolvedSecrets } from "../config/secrets.js";

export const CREDENTIAL_MARKER = "[REDACTED:credential]";
const MAX_DEPTH = 64;
/** Strings above this size (UTF-16 units) are withheld rather than scanned. */
export const MAX_SCRUB_STRING_LENGTH = 4 * 1024 * 1024;

function variantsOf(secret: string): string[] {
  const variants = new Set<string>([
    secret,
    JSON.stringify(secret).slice(1, -1),
    encodeURIComponent(secret),
    Buffer.from(secret, "utf8").toString("base64"),
    Buffer.from(secret, "utf8").toString("base64").replace(/=+$/, ""),
    Buffer.from(secret, "utf8").toString("base64url"),
  ]);
  return [...variants].filter((v) => v.length > 0);
}

export const BROKER_TOKEN_MARKER = "[REDACTED:broker_token]";

/** Bound on remembered dynamic secrets (oldest are forgotten first). */
export const MAX_DYNAMIC_SECRETS = 4096;

/**
 * Secrets that only exist at runtime (tokens minted by the credential broker).
 * They are registered BEFORE the call that uses them goes out, so an echo of
 * the token in the downstream response is already redacted. Shared by the
 * response scrubber and the gateway's audit path.
 */
export class DynamicSecrets {
  readonly #secrets = new Map<string, string[]>();
  #needles: string[] = [];

  /** Register a secret (and its common encodings). Values shorter than 8 characters are refused. */
  add(secret: string): void {
    if (secret.length < 8 || this.#secrets.has(secret)) return;
    if (this.#secrets.size >= MAX_DYNAMIC_SECRETS) {
      const oldest = this.#secrets.keys().next().value;
      if (oldest !== undefined) this.#secrets.delete(oldest);
    }
    this.#secrets.set(secret, variantsOf(secret));
    this.#needles = [...new Set([...this.#secrets.values()].flat())].sort((a, b) => b.length - a.length);
  }

  get size(): number {
    return this.#secrets.size;
  }

  /** Replace every registered secret in a string. */
  text(input: string): string {
    let out = input;
    for (const needle of this.#needles) {
      if (out.includes(needle)) out = out.split(needle).join(BROKER_TOKEN_MARKER);
    }
    return out;
  }

  /** Deep copy of a JSON-like value with every string (and key) passed through `text`. */
  deep<T>(value: T): T {
    if (this.#needles.length === 0) return value;
    const walk = (v: unknown, depth: number): unknown => {
      if (typeof v === "string") return this.text(v);
      if (typeof v !== "object" || v === null || depth > MAX_DEPTH) return v;
      if (Array.isArray(v)) return v.map((item) => walk(item, depth + 1));
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(v)) {
        Object.defineProperty(out, this.text(key), { value: walk((v as Record<string, unknown>)[key], depth + 1), enumerable: true, writable: true, configurable: true });
      }
      return out;
    };
    return walk(value, 0) as T;
  }
}

export type Scrubber = {
  (value: unknown): unknown;
  text(value: string): string;
};

export function createResponseScrubber(secrets: ResolvedSecrets, detectors: readonly DetectorName[], dynamic?: DynamicSecrets): Scrubber {
  // Longest first, so a secret that contains another secret is fully replaced.
  const needles = [...new Set(Object.values(secrets).flatMap(variantsOf))].sort((a, b) => b.length - a.length);
  const enabled = new Set(detectors);

  const text = (input: string): string => {
    if (input.length > MAX_SCRUB_STRING_LENGTH) return "[REDACTED:too_long]";
    // Broker tokens first: they are the most specific (and may embed a static secret prefix).
    let out = dynamic !== undefined ? dynamic.text(input) : input;
    for (const needle of needles) {
      if (out.includes(needle)) out = out.split(needle).join(CREDENTIAL_MARKER);
    }
    return enabled.size === 0 ? out : applyDetectors(out, enabled);
  };

  const walk = (value: unknown, depth: number, ancestors: Set<object>): unknown => {
    switch (typeof value) {
      case "string":
        return text(value);
      case "number":
      case "boolean":
      case "undefined":
        return value;
      case "object":
        break;
      default:
        return "[REDACTED:unsupported_type]";
    }
    if (value === null) return null;
    if (ancestors.has(value)) return "[REDACTED:circular]";
    if (depth >= MAX_DEPTH) return "[REDACTED:max_depth]";
    ancestors.add(value);
    try {
      if (Array.isArray(value)) return value.map((item) => walk(item, depth + 1, ancestors));
      const out: Record<string, unknown> = {};
      for (const key of Object.keys(value)) {
        Object.defineProperty(out, text(key), {
          value: walk((value as Record<string, unknown>)[key], depth + 1, ancestors),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    } finally {
      ancestors.delete(value);
    }
  };

  const scrub = ((value: unknown) => walk(value, 0, new Set())) as Scrubber;
  scrub.text = text;
  return scrub;
}
