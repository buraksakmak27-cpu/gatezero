/**
 * `gatezero scan --probe`: connect to discovered stdio servers, read their
 * `tools/list`, run the tool-poisoning detector and compute schema pins.
 *
 * This EXECUTES the configured server commands, so it only ever runs when
 * `--probe` is passed explicitly. Only `initialize` and `tools/list` are sent;
 * no tool is ever called. The child gets a minimal environment (the SDK's
 * safe defaults plus the server's own configured env) and its stderr is
 * discarded. Each probe is time-bounded.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { getDefaultEnvironment, StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { detectToolPoisoning } from "../policy/poisoning.js";
import { toolSchemaDigest } from "../policy/toolpin.js";
import { VERSION } from "../version.js";
import { isGatezeroWrapped } from "./checks.js";
import { detectKnownSecret } from "./secrets.js";
import type { DiscoveredConfig, Finding, McpServerEntry, ProbedTool, ProbeResult } from "./types.js";

export const DEFAULT_PROBE_TIMEOUT_MS = 20_000;
const MAX_PAGES = 50;

/** Never echo a secret from a child's error message. */
function safeError(err: unknown): string {
  const message = (err instanceof Error ? err.message : String(err)).replace(/\s+/g, " ").slice(0, 200);
  return detectKnownSecret(message) !== null ? "server failed (error text withheld: it contained a credential)" : message;
}

export interface ProbeTarget {
  readonly file: string;
  readonly server: McpServerEntry;
}

/** List a server's tools over stdio. Never throws. */
export async function probeServer(target: ProbeTarget, timeoutMs = DEFAULT_PROBE_TIMEOUT_MS): Promise<ProbeResult> {
  const { server, file } = target;
  const base = { file, server: server.name };
  if (server.command === undefined) return { ...base, ok: false, error: "not a stdio server (remote URL servers are not probed)", tools: [] };
  const transport = new StdioClientTransport({
    command: server.command,
    args: [...server.args],
    env: { ...getDefaultEnvironment(), ...server.env },
    stderr: "ignore",
  });
  const client = new Client({ name: "gatezero-scan", version: VERSION }, { capabilities: {} });
  const timer = new AbortController();
  const timeout = setTimeout(() => timer.abort(), timeoutMs);
  try {
    await client.connect(transport, { signal: timer.signal, timeout: timeoutMs });
    const tools: ProbedTool[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_PAGES; page++) {
      const result = await client.listTools(cursor !== undefined ? { cursor } : undefined, { signal: timer.signal, timeout: timeoutMs });
      for (const tool of result.tools) {
        let digest: string;
        try {
          digest = toolSchemaDigest(tool);
        } catch {
          digest = "unhashable";
        }
        tools.push({ name: tool.name, digest, poisoning: detectToolPoisoning(tool) });
      }
      cursor = result.nextCursor;
      if (cursor === undefined) break;
    }
    return { ...base, ok: true, tools };
  } catch (err: unknown) {
    return { ...base, ok: false, error: timer.signal.aborted ? `timed out after ${timeoutMs} ms` : safeError(err), tools: [] };
  } finally {
    clearTimeout(timeout);
    await client.close().catch(() => undefined);
  }
}

/** Probe every stdio server (GateZero-wrapped ones are skipped: their definitions are enforced there). */
export async function probeConfigs(configs: readonly DiscoveredConfig[], timeoutMs = DEFAULT_PROBE_TIMEOUT_MS): Promise<ProbeResult[]> {
  const results: ProbeResult[] = [];
  for (const config of configs) {
    for (const server of config.servers) {
      if (server.command === undefined || isGatezeroWrapped(server)) continue;
      results.push(await probeServer({ file: config.path, server }, timeoutMs));
    }
  }
  return results;
}

/** Findings from probe results: poisoned tools (CRITICAL) and failed probes (MEDIUM). */
export function probeFindings(results: readonly ProbeResult[]): Finding[] {
  const findings: Finding[] = [];
  for (const r of results) {
    if (!r.ok) {
      findings.push({
        code: "PROBE_FAILED",
        severity: "MEDIUM",
        file: r.file,
        servers: [r.server],
        message: `Could not list tools: ${r.error ?? "unknown error"}.`,
        fix: "Check that the server starts with its configured command and environment.",
      });
      continue;
    }
    for (const t of r.tools) {
      if (t.poisoning.length === 0) continue;
      const first = t.poisoning[0];
      findings.push({
        code: "TOOL_POISONING_DETECTED",
        severity: "CRITICAL",
        file: r.file,
        servers: [r.server],
        message: `Tool ${JSON.stringify(t.name.slice(0, 80))} hides instructions for the model: ${first?.code ?? ""} in ${first?.location ?? ""} (${first?.detail ?? ""})${t.poisoning.length > 1 ? ` +${t.poisoning.length - 1} more` : ""}.`,
        fix: "Remove the server, or run it behind GateZero with schema_pinning (enforce) so the tool is blocked.",
      });
    }
  }
  return findings;
}
