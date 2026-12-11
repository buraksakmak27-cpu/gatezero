/**
 * Shared types of the `gatezero scan` local security scanner.
 *
 * Invariant: no raw secret value is ever stored in a Finding (or anywhere
 * else in a ScanReport). Detected credentials are reduced to a masked label
 * such as `sk-***` or `[REDACTED]` at the moment they are found.
 */

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM"] as const;
export type Severity = (typeof SEVERITIES)[number];

export type FindingCode =
  | "PLAINTEXT_SECRET_IN_CONFIG"
  | "UNPINNED_SUPPLY_CHAIN"
  | "LETHAL_TAINT_COMBO"
  | "UNBOUNDED_PRIVILEGED_TOOL"
  | "TOOL_POISONING_DETECTED"
  | "INVALID_CONFIG"
  | "PROBE_FAILED";

export interface Finding {
  readonly code: FindingCode;
  readonly severity: Severity;
  /** Config file the finding is about (absolute path). */
  readonly file: string;
  /** Server name(s) involved, if any. */
  readonly servers: readonly string[];
  /** One-line explanation (never contains a raw secret). */
  readonly message: string;
  /** One-line remediation. */
  readonly fix: string;
}

/** An MCP server entry as written in a client config, normalized. */
export interface McpServerEntry {
  readonly name: string;
  /** Where in the file it was found, e.g. `mcpServers` or `projects["/repo"].mcpServers`. */
  readonly scope: string;
  readonly command?: string | undefined;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  readonly url?: string | undefined;
  readonly headers: Readonly<Record<string, string>>;
  /** Declared transport type, if any (`stdio`, `http`, `sse`, ...). */
  readonly type?: string | undefined;
}

export interface DiscoveredConfig {
  /** Absolute path of the config file. */
  readonly path: string;
  /** Which client the file belongs to (e.g. "Claude Desktop", "Cursor (project)"). */
  readonly client: string;
  readonly servers: readonly McpServerEntry[];
  /** Set when the file exists but could not be read or parsed. */
  readonly error?: string | undefined;
}

export interface ProbedTool {
  readonly name: string;
  readonly digest: string;
  readonly poisoning: readonly { readonly code: string; readonly location: string; readonly detail: string }[];
}

export interface ProbeResult {
  readonly file: string;
  readonly server: string;
  readonly ok: boolean;
  readonly error?: string | undefined;
  readonly tools: readonly ProbedTool[];
}

export interface ScanReport {
  readonly version: string;
  readonly configs: readonly { readonly path: string; readonly client: string; readonly servers: readonly string[]; readonly error?: string | undefined }[];
  readonly findings: readonly Finding[];
  readonly summary: Readonly<Record<Severity, number>> & { readonly servers: number; readonly configs: number };
  readonly probes?: readonly ProbeResult[] | undefined;
}
