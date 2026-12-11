/**
 * Zero-bypass secret resolver.
 *
 * Resolves the `credentials` block of a policy server into the env-var map
 * used ONLY to spawn / call that downstream MCP server. Secrets never reach
 * the agent, approval views or the audit log.
 *
 * Fail-closed: if any credential cannot be resolved, nothing is returned and
 * a `SecretResolutionError` is thrown. Error messages name the credential and
 * its source (env var name / file path) but never contain secret values,
 * file contents, or any other environment variable.
 */
import { readFile, stat } from "node:fs/promises";
import { isAbsolute, resolve } from "node:path";
import { inspect } from "node:util";
import type { z } from "zod";
import type { CredentialSourceSchema, HttpServerConfig, Policy, ServerConfig } from "../policy/schema.js";

export type CredentialSource = z.infer<typeof CredentialSourceSchema>;

/** Secret files larger than this are refused (a secret is never this big). */
export const MAX_SECRET_FILE_BYTES = 64 * 1024;

export type SecretIssueCode =
  | "UNKNOWN_SERVER"
  | "ENV_MISSING"
  | "ENV_EMPTY"
  | "FILE_UNREADABLE"
  | "FILE_NOT_REGULAR"
  | "FILE_TOO_LARGE"
  | "FILE_EMPTY"
  | "HEADER_UNSAFE"
  | "VAULT_UNAVAILABLE"
  | "VAULT_MISSING"
  | "BROKER_UNAVAILABLE";

export interface SecretIssue {
  /** Downstream env var the secret was meant for, e.g. GITHUB_PERSONAL_ACCESS_TOKEN. */
  readonly credential: string;
  readonly code: SecretIssueCode;
  /** Human-readable, value-free description. */
  readonly message: string;
}

export class SecretResolutionError extends Error {
  override readonly name = "SecretResolutionError";
  readonly issues: readonly SecretIssue[];

  constructor(issues: readonly SecretIssue[]) {
    super(`Cannot resolve credentials: ${issues.map((i) => `${i.credential}: ${i.message}`).join("; ")}`);
    this.issues = issues;
  }
}

export interface SecretResolverOptions {
  /** Environment to read `from: env` secrets from. Defaults to `process.env`. */
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** Opened GateZero vault for `from: vault` (absent: such credentials fail closed). */
  readonly vault?: { get(name: string): string | undefined } | undefined;
  /** Ephemeral-secret broker for `from: broker` (absent: such credentials fail closed). */
  readonly broker?: { ephemeralSecret(provider: string): string | undefined } | undefined;
  /** Base directory for relative `from: file` paths. Defaults to `process.cwd()`. */
  readonly baseDir?: string;
}

/** A resolved secret map. Spreadable into a child env, but never printable. */
export type ResolvedSecrets = Readonly<Record<string, string>>;

const SAFE_PLACEHOLDER = "[ResolvedSecrets: REDACTED]";

/**
 * Freeze the map and make accidental serialization harmless:
 * `JSON.stringify` and `console.log`/`util.inspect` print a placeholder.
 * The helpers are non-enumerable, so `{ ...process.env, ...secrets }` and
 * `Object.entries(secrets)` still see only the real entries.
 */
function seal(values: Record<string, string>): ResolvedSecrets {
  Object.defineProperty(values, "toJSON", { value: () => SAFE_PLACEHOLDER, enumerable: false });
  Object.defineProperty(values, inspect.custom, { value: () => SAFE_PLACEHOLDER, enumerable: false });
  return Object.freeze(values);
}

const errnoCode = (err: unknown): string =>
  typeof err === "object" && err !== null && typeof (err as { code?: unknown }).code === "string"
    ? (err as { code: string }).code
    : "UNKNOWN";

/** Strip trailing line breaks (secret files usually end with "\n"). */
const stripTrailingNewlines = (text: string): string => text.replace(/[\r\n]+$/, "");

async function resolveOne(
  credential: string,
  source: CredentialSource,
  options: SecretResolverOptions,
): Promise<{ ok: true; value: string } | { ok: false; issue: SecretIssue }> {
  const fail = (code: SecretIssueCode, message: string): { ok: false; issue: SecretIssue } => ({
    ok: false,
    issue: { credential, code, message },
  });

  if (source.from === "env") {
    const env = options.env ?? process.env;
    if (!Object.hasOwn(env, source.key) || env[source.key] === undefined) {
      return fail("ENV_MISSING", `environment variable ${source.key} is not set`);
    }
    const value = env[source.key] ?? "";
    if (value.trim().length === 0) return fail("ENV_EMPTY", `environment variable ${source.key} is empty`);
    return { ok: true, value };
  }

  if (source.from === "vault") {
    if (options.vault === undefined) return fail("VAULT_UNAVAILABLE", `vault secret ${source.name} needs the GateZero vault (set GATEZERO_VAULT_PASSPHRASE)`);
    const value = options.vault.get(source.name);
    if (value === undefined || value.trim().length === 0) return fail("VAULT_MISSING", `vault secret ${source.name} is not in the vault`);
    return { ok: true, value };
  }

  if (source.from === "broker") {
    const value = options.broker?.ephemeralSecret(source.provider);
    if (value === undefined || value.trim().length === 0) return fail("BROKER_UNAVAILABLE", `broker provider ${source.provider} has no ephemeral secret`);
    return { ok: true, value };
  }

  const path = isAbsolute(source.path) ? source.path : resolve(options.baseDir ?? process.cwd(), source.path);
  try {
    const info = await stat(path);
    if (!info.isFile()) return fail("FILE_NOT_REGULAR", `secret file ${path} is not a regular file`);
    if (info.size > MAX_SECRET_FILE_BYTES) {
      return fail("FILE_TOO_LARGE", `secret file ${path} exceeds ${MAX_SECRET_FILE_BYTES} bytes`);
    }
    const value = stripTrailingNewlines(await readFile(path, "utf8"));
    if (value.trim().length === 0) return fail("FILE_EMPTY", `secret file ${path} is empty`);
    return { ok: true, value };
  } catch (err: unknown) {
    // Only the errno code is reported: never the raw error (which could carry content).
    return fail("FILE_UNREADABLE", `secret file ${path} cannot be read (${errnoCode(err)})`);
  }
}

/**
 * Resolve a credentials block. All credentials are attempted so the error
 * lists every problem at once; if any fails, nothing is returned.
 */
export async function resolveCredentials(
  credentials: Readonly<Record<string, CredentialSource>>,
  options: SecretResolverOptions = {},
): Promise<ResolvedSecrets> {
  const names = Object.keys(credentials).sort();
  const results = await Promise.all(
    names.map(async (name) => {
      const source = credentials[name];
      if (source === undefined) throw new Error("unreachable");
      return { name, result: await resolveOne(name, source, options) };
    }),
  );

  const issues = results.flatMap(({ result }) => (result.ok ? [] : [result.issue]));
  if (issues.length > 0) throw new SecretResolutionError(issues);

  const values: Record<string, string> = {};
  for (const { name, result } of results) {
    if (result.ok) values[name] = result.value;
  }
  return seal(values);
}

/** Prefix of the secret-map keys used for HTTP header secrets. */
export const HEADER_SECRET_PREFIX = "header:";

/** Characters allowed in an HTTP header value (no CR/LF/NUL: header injection). */
const SAFE_HEADER_VALUE = /^[	 -~]*$/;

/**
 * Resolve the secrets of one server config:
 * - stdio: its `credentials` (keyed by downstream env var name);
 * - http: the secret header references (keyed `header:<Header-Name>`).
 * Values are scrubbed from every response either way.
 */
export async function resolveServerSecrets(server: ServerConfig, options: SecretResolverOptions = {}): Promise<ResolvedSecrets> {
  if (server.transport === "stdio") return resolveCredentials(server.credentials, options);
  const refs: Record<string, CredentialSource> = {};
  for (const [name, value] of Object.entries(server.headers)) {
    if (typeof value === "string") continue;
    refs[`${HEADER_SECRET_PREFIX}${name}`] = value.from === "env" ? { from: "env", key: value.key } : { from: "file", path: value.path };
  }
  const secrets = await resolveCredentials(refs, options);
  const unsafe = Object.keys(secrets).filter((name) => !SAFE_HEADER_VALUE.test(secrets[name] ?? ""));
  if (unsafe.length > 0) {
    throw new SecretResolutionError(
      unsafe.map((credential) => ({
        credential,
        code: "HEADER_UNSAFE" as const,
        message: "secret contains characters not allowed in an HTTP header (line breaks or non-ASCII)",
      })),
    );
  }
  return secrets;
}

/** Build the outbound headers of an HTTP server from its config and resolved secrets. */
export function buildHttpHeaders(server: HttpServerConfig, secrets: ResolvedSecrets): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(server.headers)) {
    if (typeof value === "string") {
      headers[name] = value;
      continue;
    }
    const secret = secrets[`${HEADER_SECRET_PREFIX}${name}`];
    if (secret === undefined) throw new SecretResolutionError([{ credential: `${HEADER_SECRET_PREFIX}${name}`, code: "ENV_MISSING", message: "secret header was not resolved" }]);
    headers[name] = `${value.prefix ?? ""}${secret}`;
  }
  return headers;
}

/** Resolve the credentials of one server declared in a policy. */
export async function resolveServerCredentials(
  policy: Policy,
  serverId: string,
  options: SecretResolverOptions = {},
): Promise<ResolvedSecrets> {
  if (!Object.hasOwn(policy.servers, serverId)) {
    throw new SecretResolutionError([
      { credential: "*", code: "UNKNOWN_SERVER", message: `server ${serverId} is not defined in the policy` },
    ]);
  }
  const server = policy.servers[serverId];
  if (server === undefined) throw new Error("unreachable");
  return resolveServerSecrets(server, options);
}
