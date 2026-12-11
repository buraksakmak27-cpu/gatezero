/**
 * Zero-bypass environment for the downstream MCP server.
 *
 * The downstream process never inherits GateZero's full environment (which
 * may hold GATEZERO_APPROVAL_TOKEN, source secrets or unrelated credentials).
 * It gets a small allowlist of OS plumbing variables plus ONLY the resolved
 * credentials declared for its server in the policy. `GATEZERO_*` variables
 * (e.g. GATEZERO_SECRET_<NAME>, GATEZERO_VAULT_PASSPHRASE) are always stripped.
 *
 * Note: the MCP SDK's StdioClientTransport additionally merges its own
 * `getDefaultEnvironment()` allowlist (e.g. PATH, HOME, USERPROFILE, APPDATA,
 * TEMP); those are non-secret OS variables as well.
 */
import type { ResolvedSecrets } from "../config/secrets.js";

/** OS plumbing variables a typical child process needs. Never secrets. */
export const SAFE_BASE_ENV_VARS: readonly string[] = [
  "PATH",
  "HOME",
  "USERPROFILE",
  "SYSTEMROOT",
  "SYSTEMDRIVE",
  "COMSPEC",
  "PATHEXT",
  "WINDIR",
  "TEMP",
  "TMP",
  "TMPDIR",
  "LANG",
  "NODE_ENV",
];

/**
 * Build the downstream env. Lookup of base vars is case-insensitive (Windows
 * env names are case-insensitive, e.g. `Path`). Credentials win over base vars.
 */
/** GateZero's host-only variables (vault passphrase, GATEZERO_SECRET_*, approval token, ...). */
export const isHostOnlyEnvName = (name: string): boolean => name.toUpperCase().startsWith("GATEZERO_");

export function buildDownstreamEnv(
  secrets: ResolvedSecrets,
  parentEnv: Readonly<Record<string, string | undefined>> = process.env,
): Record<string, string> {
  const env: Record<string, string> = {};
  const wanted = new Set(SAFE_BASE_ENV_VARS.map((name) => name.toUpperCase()));
  for (const [name, value] of Object.entries(parentEnv)) {
    if (value !== undefined && wanted.has(name.toUpperCase())) env[name] = value;
  }
  for (const [name, value] of Object.entries(secrets)) env[name] = value;
  // Explicitly strip host-only variables, whatever their source (the policy schema rejects them too).
  for (const name of Object.keys(env)) if (isHostOnlyEnvName(name)) delete env[name];
  return env;
}
