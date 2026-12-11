/**
 * `gatezero scan`: zero-config, read-only security scanner for local MCP
 * client configurations (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf).
 */
import { runStaticChecks } from "./checks.js";
import { discoverConfigs, type DiscoverOptions, type DiscoveryEnv } from "./discovery.js";
import { probeConfigs, probeFindings } from "./probe.js";
import { buildReport } from "./report.js";
import type { ScanReport } from "./types.js";

export * from "./types.js";
export * from "./discovery.js";
export * from "./secrets.js";
export * from "./checks.js";
export * from "./report.js";
export * from "./fix.js";
export * from "./probe.js";

export interface ScanOptions extends DiscoverOptions {
  /** Connect to stdio servers and inspect their tools (executes them). Default false. */
  readonly probe?: boolean;
  readonly probeTimeoutMs?: number;
}

export interface ScanResult {
  readonly report: ScanReport;
  readonly configs: Awaited<ReturnType<typeof discoverConfigs>>;
}

export async function runScan(env: DiscoveryEnv, options: ScanOptions = {}): Promise<ScanResult> {
  const configs = await discoverConfigs(env, options);
  const findings = configs.flatMap(runStaticChecks);
  if (options.probe === true) {
    const probes = await probeConfigs(configs, options.probeTimeoutMs);
    return { configs, report: buildReport(configs, [...findings, ...probeFindings(probes)], probes) };
  }
  return { configs, report: buildReport(configs, findings) };
}
