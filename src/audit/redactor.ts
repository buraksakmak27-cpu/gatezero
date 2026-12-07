/**
 * Secret & PII redactor. Pure: never mutates its input, always returns a new
 * value that is safe to pass to `canonicalJson` (no cycles, no non-JSON values).
 *
 * Fail-closed choices: anything the redactor cannot safely inspect (cycles,
 * excessive depth, oversized strings, non-JSON values) is replaced by a marker
 * rather than copied through unscanned.
 */
import { applyDetectors, type DetectorName } from "./detectors.js";

export const REDACTED = "[REDACTED]";
export const REDACTED_CIRCULAR = "[REDACTED:circular]";
export const REDACTED_MAX_DEPTH = "[REDACTED:max_depth]";
export const REDACTED_TOO_LONG = "[REDACTED:too_long]";
export const REDACTED_UNSUPPORTED = "[REDACTED:unsupported_type]";

export const DEFAULT_MAX_DEPTH = 32;
/** Strings longer than this (UTF-16 code units) are not scanned; they are replaced. */
export const DEFAULT_MAX_STRING_LENGTH = 64 * 1024;

export interface RedactionConfig {
  /**
   * Sensitive key names. Matching is case-insensitive and ignores
   * non-alphanumerics, and is a substring match: `api_key` matches `apiKey`,
   * `X-Api-Key` and `openai_api_key`.
   */
  readonly keys: readonly string[];
  readonly detectors: readonly DetectorName[];
  readonly maxDepth?: number;
  readonly maxStringLength?: number;
}

interface CompiledRedactor {
  readonly keyNeedles: readonly string[];
  readonly detectors: ReadonlySet<DetectorName>;
  readonly maxDepth: number;
  readonly maxStringLength: number;
}

const normalizeKey = (key: string): string => key.toLowerCase().replace(/[^a-z0-9]/g, "");

function compile(config: RedactionConfig): CompiledRedactor {
  return {
    keyNeedles: config.keys.map(normalizeKey).filter((k) => k.length > 0),
    detectors: new Set(config.detectors),
    maxDepth: config.maxDepth ?? DEFAULT_MAX_DEPTH,
    maxStringLength: config.maxStringLength ?? DEFAULT_MAX_STRING_LENGTH,
  };
}

function isSensitiveKey(key: string, r: CompiledRedactor): boolean {
  if (r.keyNeedles.length === 0) return false;
  const normalized = normalizeKey(key);
  return r.keyNeedles.some((needle) => normalized.includes(needle));
}

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function redactString(text: string, r: CompiledRedactor): string {
  if (text.length > r.maxStringLength) return REDACTED_TOO_LONG;
  return r.detectors.size === 0 ? text : applyDetectors(text, r.detectors);
}

function walk(value: unknown, r: CompiledRedactor, depth: number, ancestors: Set<object>): unknown {
  switch (typeof value) {
    case "string":
      return redactString(value, r);
    case "number":
      return Number.isFinite(value) ? value : REDACTED_UNSUPPORTED;
    case "boolean":
    case "undefined":
      return value;
    case "object":
      break;
    default:
      return REDACTED_UNSUPPORTED; // bigint, function, symbol
  }
  if (value === null) return null;
  if (ancestors.has(value)) return REDACTED_CIRCULAR;
  if (depth >= r.maxDepth) return REDACTED_MAX_DEPTH;

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      const out: unknown[] = [];
      for (let i = 0; i < value.length; i++) out.push(walk(value[i], r, depth + 1, ancestors));
      return out;
    }
    if (!isPlainObject(value)) return REDACTED_UNSUPPORTED;

    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      const redactedValue = isSensitiveKey(key, r) ? REDACTED : walk(value[key], r, depth + 1, ancestors);
      // Keys can carry PII too (e.g. maps keyed by email). defineProperty keeps
      // a literal "__proto__" key as plain data instead of changing the prototype.
      Object.defineProperty(out, redactString(key, r), {
        value: redactedValue,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  } finally {
    ancestors.delete(value);
  }
}

/** Return a redacted deep copy of `value`. Never throws on cycles or depth. */
export function redactValue(value: unknown, config: RedactionConfig): unknown {
  return walk(value, compile(config), 0, new Set());
}

/** Build a reusable redactor (compiles the config once). */
export function createRedactor(config: RedactionConfig): (value: unknown) => unknown {
  const compiled = compile(config);
  return (value) => walk(value, compiled, 0, new Set());
}

/** Apply only string-level redaction (detectors + length cap) to free text. */
export function redactText(text: string, config: RedactionConfig): string {
  return redactString(text, compile(config));
}
