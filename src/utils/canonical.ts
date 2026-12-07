/**
 * Canonical JSON serialization + SHA-256 helpers.
 *
 * Shared by the audit log (entry hashing) and approval binding (argument
 * hashing), so both sides always agree on the exact bytes that were hashed.
 *
 * Output rules (RFC 8785 / JCS-compatible for the supported value space):
 * - Object keys sorted by UTF-16 code units, recursively.
 * - No insignificant whitespace.
 * - Strings and numbers serialized exactly as `JSON.stringify` does
 *   (so `-0` becomes `0`, lone surrogates are escaped).
 * - `undefined` object properties are omitted; `undefined` array slots and
 *   holes become `null` — both exactly like `JSON.stringify`, i.e. the
 *   canonical form matches what actually goes over the wire.
 *
 * Rejected with `CanonicalizationError` (never silently changed):
 * - circular references,
 * - `NaN`, `Infinity`, `-Infinity`,
 * - `bigint`, functions, symbols, top-level `undefined`,
 * - non-plain objects (Date, Map, Set, Buffer, class instances, ...),
 * - nesting deeper than `MAX_CANONICAL_DEPTH`.
 */
import { createHash } from "node:crypto";

export const MAX_CANONICAL_DEPTH = 256;

export type CanonicalizationErrorCode = "CIRCULAR" | "NON_FINITE_NUMBER" | "UNSUPPORTED_TYPE" | "MAX_DEPTH";

export class CanonicalizationError extends Error {
  override readonly name = "CanonicalizationError";
  readonly code: CanonicalizationErrorCode;
  /** JSONPath-like location of the offending value, e.g. `$.a[2].b`. */
  readonly path: string;

  constructor(code: CanonicalizationErrorCode, path: string, message: string) {
    super(`${message} at ${path}`);
    this.code = code;
    this.path = path;
  }
}

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function serialize(value: unknown, out: string[], ancestors: Set<object>, depth: number, path: string): void {
  switch (typeof value) {
    case "string":
      out.push(JSON.stringify(value));
      return;
    case "boolean":
      out.push(value ? "true" : "false");
      return;
    case "number":
      if (!Number.isFinite(value)) {
        throw new CanonicalizationError("NON_FINITE_NUMBER", path, `Non-finite number (${String(value)}) is not allowed`);
      }
      out.push(JSON.stringify(value));
      return;
    case "object":
      break;
    default:
      throw new CanonicalizationError("UNSUPPORTED_TYPE", path, `Unsupported type "${typeof value}"`);
  }

  if (value === null) {
    out.push("null");
    return;
  }
  if (depth >= MAX_CANONICAL_DEPTH) {
    throw new CanonicalizationError("MAX_DEPTH", path, `Nesting exceeds ${MAX_CANONICAL_DEPTH} levels`);
  }
  if (ancestors.has(value)) {
    throw new CanonicalizationError("CIRCULAR", path, "Circular reference");
  }

  ancestors.add(value);
  if (Array.isArray(value)) {
    out.push("[");
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out.push(",");
      const item: unknown = value[i];
      if (item === undefined) out.push("null");
      else serialize(item, out, ancestors, depth + 1, `${path}[${i}]`);
    }
    out.push("]");
  } else if (isPlainObject(value)) {
    out.push("{");
    let first = true;
    for (const key of Object.keys(value).sort()) {
      const item = value[key];
      if (item === undefined) continue;
      if (!first) out.push(",");
      first = false;
      out.push(JSON.stringify(key), ":");
      serialize(item, out, ancestors, depth + 1, `${path}.${key}`);
    }
    out.push("}");
  } else {
    const ctorName = (value as { constructor?: { name?: unknown } }).constructor?.name;
    throw new CanonicalizationError(
      "UNSUPPORTED_TYPE",
      path,
      `Non-plain object${typeof ctorName === "string" ? ` (${ctorName})` : ""} is not allowed`,
    );
  }
  ancestors.delete(value);
}

/** Deterministic JSON string for `value`. Throws `CanonicalizationError`. */
export function canonicalJson(value: unknown): string {
  if (value === undefined) {
    throw new CanonicalizationError("UNSUPPORTED_TYPE", "$", "Top-level undefined is not allowed");
  }
  const out: string[] = [];
  serialize(value, out, new Set(), 0, "$");
  return out.join("");
}

/** Lowercase hex SHA-256 of a UTF-8 string or raw bytes. */
export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

/** SHA-256 of the canonical JSON form of `value`. */
export function canonicalHash(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}
