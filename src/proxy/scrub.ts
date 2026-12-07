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

export type Scrubber = {
  (value: unknown): unknown;
  text(value: string): string;
};

export function createResponseScrubber(secrets: ResolvedSecrets, detectors: readonly DetectorName[]): Scrubber {
  // Longest first, so a secret that contains another secret is fully replaced.
  const needles = [...new Set(Object.values(secrets).flatMap(variantsOf))].sort((a, b) => b.length - a.length);
  const enabled = new Set(detectors);

  const text = (input: string): string => {
    if (input.length > MAX_SCRUB_STRING_LENGTH) return "[REDACTED:too_long]";
    let out = input;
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
