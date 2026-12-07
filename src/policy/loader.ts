/**
 * Policy loader: raw bytes -> YAML -> strict schema -> frozen, hashed policy.
 *
 * Never returns a partial policy: either the whole document is valid and a
 * `LoadedPolicy` is returned, or a typed `PolicyLoadError` describes why not.
 */
import { readFile } from "node:fs/promises";
import { parseDocument } from "yaml";
import { sha256Hex } from "../utils/canonical.js";
import { FORBIDDEN_KEYS, PolicySchema, type Policy } from "./schema.js";

/** Policy files larger than this are rejected before parsing. */
export const MAX_POLICY_BYTES = 1024 * 1024;

export type PolicyLoadErrorCode =
  | "READ_ERROR"
  | "TOO_LARGE"
  | "ENCODING_ERROR"
  | "YAML_ERROR"
  | "SCHEMA_ERROR";

export interface PolicyIssue {
  /** Location in the document, e.g. `rules.2.conditions.0`; empty for the root. */
  readonly path: string;
  readonly message: string;
}

export class PolicyLoadError extends Error {
  override readonly name = "PolicyLoadError";
  readonly code: PolicyLoadErrorCode;
  readonly issues: readonly PolicyIssue[];

  constructor(code: PolicyLoadErrorCode, message: string, issues: readonly PolicyIssue[] = []) {
    super(message);
    this.code = code;
    this.issues = issues;
  }
}

export interface LoadedPolicy {
  readonly policy: Policy;
  /** Lowercase hex SHA-256 of the exact raw policy bytes. */
  readonly policyHash: string;
}

export type PolicyLoadResult =
  | { readonly ok: true; readonly value: LoadedPolicy }
  | { readonly ok: false; readonly error: PolicyLoadError };

const fail = (error: PolicyLoadError): PolicyLoadResult => ({ ok: false, error });

export { sha256Hex };

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Reflect.ownKeys(value)) {
      deepFreeze((value as Record<PropertyKey, unknown>)[key]);
    }
  }
  return value;
}

const MAX_POLICY_DEPTH = 32;

function findReservedKey(value: unknown, path: readonly string[]): PolicyIssue | null {
  if (typeof value !== "object" || value === null) return null;
  if (path.length > MAX_POLICY_DEPTH) {
    return { path: path.join("."), message: `Policy nesting exceeds ${MAX_POLICY_DEPTH} levels` };
  }
  for (const key of Reflect.ownKeys(value)) {
    const name = String(key);
    if (FORBIDDEN_KEYS.has(name)) {
      return { path: [...path, name].join("."), message: `Reserved key "${name}" is not allowed` };
    }
    const found = findReservedKey((value as Record<PropertyKey, unknown>)[key], [...path, name]);
    if (found !== null) return found;
  }
  return null;
}

/** Parse a policy from raw bytes. The hash covers exactly these bytes. */
export function parsePolicyBytes(raw: Uint8Array): PolicyLoadResult {
  if (raw.byteLength > MAX_POLICY_BYTES) {
    return fail(new PolicyLoadError("TOO_LARGE", `Policy exceeds ${MAX_POLICY_BYTES} bytes`));
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
  } catch {
    return fail(new PolicyLoadError("ENCODING_ERROR", "Policy is not valid UTF-8"));
  }

  let data: unknown;
  try {
    const doc = parseDocument(text, {
      version: "1.2",
      schema: "core",
      uniqueKeys: true,
      merge: false,
      prettyErrors: true,
    });
    const problems = [...doc.errors, ...doc.warnings];
    if (problems.length > 0) {
      return fail(
        new PolicyLoadError(
          "YAML_ERROR",
          "Policy is not valid YAML",
          problems.map((p) => ({ path: "", message: p.message })),
        ),
      );
    }
    data = doc.toJS({ maxAliasCount: 50 });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return fail(new PolicyLoadError("YAML_ERROR", "Policy is not valid YAML", [{ path: "", message }]));
  }

  // Zod's z.record() silently drops a `__proto__` key instead of validating it,
  // so reserved keys are rejected anywhere in the document before schema parsing.
  const reserved = findReservedKey(data, []);
  if (reserved !== null) {
    return fail(
      new PolicyLoadError("SCHEMA_ERROR", `Policy failed validation: ${reserved.path}: ${reserved.message}`, [reserved]),
    );
  }

  const parsed = PolicySchema.safeParse(data);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((issue) => ({
      path: issue.path.map(String).join("."),
      message: issue.message,
    }));
    const summary = issues.map((i) => (i.path ? `${i.path}: ${i.message}` : i.message)).join("; ");
    return fail(new PolicyLoadError("SCHEMA_ERROR", `Policy failed validation: ${summary}`, issues));
  }

  return {
    ok: true,
    value: deepFreeze({ policy: parsed.data, policyHash: sha256Hex(raw) }),
  };
}

/** Parse a policy from a YAML string (hashed as its UTF-8 encoding). */
export function parsePolicy(yamlSource: string): PolicyLoadResult {
  return parsePolicyBytes(new TextEncoder().encode(yamlSource));
}

/** Read and parse a policy file. Never throws; errors come back as a result. */
export async function loadPolicyFromFile(path: string): Promise<PolicyLoadResult> {
  let raw: Uint8Array;
  try {
    raw = await readFile(path);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return fail(new PolicyLoadError("READ_ERROR", `Cannot read policy file: ${message}`));
  }
  return parsePolicyBytes(raw);
}

/** Convenience for startup code: returns the policy or throws `PolicyLoadError`. */
export function unwrapPolicy(result: PolicyLoadResult): LoadedPolicy {
  if (!result.ok) throw result.error;
  return result.value;
}
