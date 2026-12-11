/**
 * Scan report assembly and rendering (terminal text or JSON).
 */
import { homedir } from "node:os";
import { VERSION } from "../version.js";
import { SEVERITIES, type DiscoveredConfig, type Finding, type ProbeResult, type ScanReport, type Severity } from "./types.js";

const SEVERITY_RANK: Readonly<Record<Severity, number>> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };

export function buildReport(configs: readonly DiscoveredConfig[], findings: readonly Finding[], probes?: readonly ProbeResult[]): ScanReport {
  const sorted = [...findings].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const f of sorted) counts[f.severity]++;
  return {
    version: VERSION,
    configs: configs.map((c) => ({ path: c.path, client: c.client, servers: c.servers.map((s) => s.name), ...(c.error !== undefined ? { error: c.error } : {}) })),
    findings: sorted,
    summary: { ...counts, servers: configs.reduce((n, c) => n + c.servers.length, 0), configs: configs.length },
    ...(probes !== undefined ? { probes } : {}),
  };
}

/** `--strict`: any CRITICAL or HIGH finding fails the run. */
export function hasBlockingFindings(report: ScanReport): boolean {
  return report.summary.CRITICAL > 0 || report.summary.HIGH > 0;
}

export function renderJson(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

interface Style {
  readonly bold: (s: string) => string;
  readonly dim: (s: string) => string;
  readonly sev: (sev: Severity, s: string) => string;
  readonly green: (s: string) => string;
  readonly cyan: (s: string) => string;
}

const ansi = (code: string) => (s: string) => `\u001b[${code}m${s}\u001b[0m`;

function style(color: boolean): Style {
  if (!color) {
    const id = (s: string): string => s;
    return { bold: id, dim: id, sev: (_sev, s) => s, green: id, cyan: id };
  }
  const sevColor: Record<Severity, (s: string) => string> = { CRITICAL: ansi("1;97;41"), HIGH: ansi("1;30;43"), MEDIUM: ansi("1;30;46") };
  return { bold: ansi("1"), dim: ansi("2"), sev: (sev, s) => sevColor[sev](s), green: ansi("32"), cyan: ansi("36") };
}

/** Show paths under the home directory as `~/...`. */
export function displayPath(path: string, home: string = homedir()): string {
  if (home.length > 0 && path.toLowerCase().startsWith(home.toLowerCase())) return `~${path.slice(home.length).replace(/\\/g, "/")}`;
  return path;
}

export interface RenderOptions {
  readonly color?: boolean;
  readonly home?: string;
  /** `--fix` was not requested: show the footer that suggests it. */
  readonly suggestFix?: boolean;
}

export function renderText(report: ScanReport, options: RenderOptions = {}): string {
  const st = style(options.color === true);
  const home = options.home ?? homedir();
  const lines: string[] = [];
  lines.push("");
  lines.push(`${st.bold("GateZero scan")} ${st.dim(`v${report.version} · MCP security scanner · read-only${report.probes !== undefined ? " · --probe" : " · offline"}`)}`);
  lines.push("");

  if (report.configs.length === 0) {
    lines.push("  No MCP client configs found (looked for .mcp.json, .cursor/mcp.json, .vscode/mcp.json,");
    lines.push("  Claude Desktop, Claude Code, Cursor and Windsurf configs). Pass one: gatezero scan --config <file>");
    lines.push("");
    return `${lines.join("\n")}\n`;
  }

  lines.push(st.dim(`  Scanned ${report.summary.configs} config file${report.summary.configs === 1 ? "" : "s"} · ${report.summary.servers} MCP server${report.summary.servers === 1 ? "" : "s"}`));
  for (const c of report.configs) {
    const servers = c.servers.length > 0 ? c.servers.join(", ") : c.error !== undefined ? "unreadable" : "no servers";
    lines.push(st.dim(`    ${displayPath(c.path, home)}  [${c.client}]  ${servers}`));
  }
  lines.push("");

  const width = Math.max(...report.findings.map((f) => f.code.length), 10);
  for (const f of report.findings) {
    const badge = st.sev(f.severity, ` ${f.severity.padEnd(8)} `);
    const where = `${displayPath(f.file, home)}${f.servers.length > 0 ? ` › ${f.servers.join(" + ")}` : ""}`;
    lines.push(`${badge} ${st.bold(f.code.padEnd(width))}  ${st.cyan(where)}`);
    lines.push(`           ${f.message}`);
    lines.push(st.dim(`           fix: ${f.fix}`));
    lines.push("");
  }

  if (report.probes !== undefined && report.probes.length > 0) {
    lines.push(st.bold("  Tool schema pins (--probe)"));
    for (const p of report.probes) {
      if (!p.ok) {
        lines.push(st.dim(`    ${p.server}: probe failed (${p.error ?? "unknown error"})`));
        continue;
      }
      lines.push(`    ${p.server}  ${st.dim(`(${p.tools.length} tool${p.tools.length === 1 ? "" : "s"})`)}`);
      for (const t of p.tools) lines.push(`      ${JSON.stringify(t.name)}: ${t.digest}${t.poisoning.length > 0 ? `  ${st.sev("CRITICAL", " POISONED ")}` : ""}`);
    }
    lines.push("");
  }

  const s = report.summary;
  const parts = SEVERITIES.map((sev) => (s[sev] > 0 ? st.sev(sev, ` ${s[sev]} ${sev} `) : st.dim(`0 ${sev}`)));
  lines.push(`  ${st.bold("Summary:")} ${parts.join("  ")}`);
  if (report.findings.length === 0) {
    lines.push(`  ${st.green("✓ No issues found in the scanned MCP configs.")}`);
  } else if (options.suggestFix !== false) {
    lines.push("");
    lines.push(`  ${st.bold("→")} Run ${st.bold('"npx gatezero-core scan --fix"')} to generate a fail-closed policy`);
    lines.push(st.dim("    (writes gatezero-policy.yaml + mcp.gatezero.json next to you; your IDE configs are never modified)"));
  }
  lines.push("");
  return `${lines.join("\n")}\n`;
}
