/**
 * Deterministic static checks over discovered MCP client configs.
 *
 *   PLAINTEXT_SECRET_IN_CONFIG  (CRITICAL) credentials in env / args / headers / URLs
 *   UNPINNED_SUPPLY_CHAIN       (HIGH)     npx / uvx / bunx ... without an exact version
 *                               (MEDIUM)   pinned, but tool definitions are not pinned (no GateZero)
 *   LETHAL_TAINT_COMBO          (CRITICAL) untrusted-input server + unguarded privileged server
 *   UNBOUNDED_PRIVILEGED_TOOL   (HIGH)     payment / database / shell / filesystem without GateZero
 *
 * Pure functions of the parsed configs: no I/O, no process execution.
 */
import { detectArgSecrets, detectSecret, detectUrlSecret } from "./secrets.js";
import type { DiscoveredConfig, Finding, McpServerEntry } from "./types.js";

// ---------------------------------------------------------------------------
// Server classification
// ---------------------------------------------------------------------------

export const UNTRUSTED_KEYWORDS = ["fetch", "web", "puppeteer", "playwright", "browser", "search", "gmail", "email", "slack", "github", "notion", "linear"] as const;
export const PRIVILEGED_KEYWORDS = [
  "filesystem", "shell", "bash", "terminal", "postgres", "mysql", "sqlite", "stripe", "paypal", "aws", "docker", "kubernetes", "github", "email",
] as const;

/** Privileged categories that need a spend mandate or a human approval layer. */
const UNBOUNDED_CATEGORIES: Readonly<Record<string, readonly string[]>> = {
  payment: ["stripe", "paypal", "payments", "payment", "billing", "square", "braintree", "adyen"],
  database: ["postgres", "postgresql", "mysql", "sqlite", "mongodb", "mongo", "redis", "mssql", "supabase", "neon", "database", "db"],
  shell: ["shell", "bash", "terminal", "exec", "powershell", "desktop-commander", "commander"],
  filesystem: ["filesystem", "fs", "files"],
};

/** Extra synonyms that map onto a keyword. */
const SYNONYMS: Readonly<Record<string, string>> = {
  mail: "email",
  imap: "email",
  smtp: "email",
  outlook: "email",
  gh: "github",
  k8s: "kubernetes",
  kubectl: "kubernetes",
  postgresql: "postgres",
  pg: "postgres",
  chrome: "browser",
  chromium: "browser",
  brave: "search",
  tavily: "search",
  exa: "search",
  firecrawl: "web",
  scrape: "web",
  scraper: "web",
  crawl: "web",
  websearch: "search",
};

/** The package / image a server runs, if recognizable from its command line. */
export interface LaunchSpec {
  readonly runner: "npx" | "bunx" | "pnpm-dlx" | "yarn-dlx" | "uvx" | "pipx" | "docker" | "gatezero" | "other";
  readonly pkg?: string | undefined;
  /** An exact version (or image digest) is pinned. */
  readonly pinned: boolean;
}

const EXACT_SEMVER = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function commandBase(command: string): string {
  const base = command.replace(/\\/g, "/").split("/").pop() ?? command;
  return base.toLowerCase().replace(/\.(cmd|exe|bat|ps1)$/, "");
}

/** First argument that is not a flag (skipping the values of flags that take one). */
function firstPositional(args: readonly string[], flagsWithValue: ReadonlySet<string>): { value: string; index: number } | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === "--") return args[i + 1] !== undefined ? { value: args[i + 1] ?? "", index: i + 1 } : undefined;
    if (a.startsWith("-")) {
      if (!a.includes("=") && flagsWithValue.has(a)) i++;
      continue;
    }
    return { value: a, index: i };
  }
  return undefined;
}

function npmPinned(spec: string): boolean {
  const at = spec.lastIndexOf("@");
  if (at <= 0) return false; // no version (or only the scope's @)
  return EXACT_SEMVER.test(spec.slice(at + 1));
}

function pyPinned(spec: string): boolean {
  const m = /==\s*([^\s,;]+)$/.exec(spec) ?? /@([^@\s/]+)$/.exec(spec);
  if (m === null) return false;
  const ref = m[1] ?? "";
  return /^v?\d+(\.\d+)+([.-]?[A-Za-z0-9]+)*$/.test(ref) || /^[0-9a-f]{40}$/i.test(ref);
}

const NPX_VALUE_FLAGS = new Set(["-p", "--package", "-c", "--call", "--cache", "--registry", "--userconfig"]);
const UVX_VALUE_FLAGS = new Set(["--from", "--with", "-p", "--python", "--index", "--index-url", "--extra-index-url", "--with-requirements"]);

/** Is this command line GateZero wrapping a server (`gatezero run` / `serve`)? */
export function isGatezeroWrapped(server: McpServerEntry): boolean {
  const words = [server.command ?? "", ...server.args].map((w) => w.toLowerCase());
  const hasGz = words.some((w) => /(^|[\\/@])gatezero(-core)?(@[^\s]*)?$/.test(w) || /gatezero[\\/]dist[\\/]cli\.js$/.test(w) || w.endsWith("gatezero-core/dist/cli.js"));
  return hasGz && (words.includes("run") || words.includes("serve"));
}

/** `cmd /c npx ...` (common on Windows) is the same launch as `npx ...`. */
export function unwrapShellLauncher(server: McpServerEntry): McpServerEntry {
  const cmd = commandBase(server.command ?? "");
  const first = server.args[0]?.toLowerCase();
  if (cmd === "cmd" && (first === "/c" || first === "/k") && server.args[1] !== undefined) {
    return { ...server, command: server.args[1], args: server.args.slice(2) };
  }
  return server;
}

export function launchSpec(entry: McpServerEntry): LaunchSpec {
  const server = unwrapShellLauncher(entry);
  if (isGatezeroWrapped(server)) {
    const gz = server.args.find((a) => /^gatezero-core(@|$)/.test(a));
    return { runner: "gatezero", pkg: gz, pinned: gz === undefined ? true : npmPinned(gz) };
  }
  const cmd = commandBase(server.command ?? "");
  let args = server.args;
  let runner: LaunchSpec["runner"] = "other";
  if (cmd === "npx") runner = "npx";
  else if (cmd === "bunx") runner = "bunx";
  else if ((cmd === "pnpm" || cmd === "yarn") && (args[0] === "dlx" || args[0] === "exec")) {
    runner = cmd === "pnpm" ? "pnpm-dlx" : "yarn-dlx";
    args = args.slice(1);
  } else if (cmd === "bun" && args[0] === "x") {
    runner = "bunx";
    args = args.slice(1);
  } else if (cmd === "uvx" || (cmd === "uv" && args[0] === "tool" && args[1] === "run")) {
    runner = "uvx";
    if (cmd === "uv") args = args.slice(2);
  } else if (cmd === "pipx" && args[0] === "run") {
    runner = "pipx";
    args = args.slice(1);
  } else if ((cmd === "docker" || cmd === "podman") && args[0] === "run") {
    runner = "docker";
  }

  switch (runner) {
    case "npx":
    case "bunx":
    case "pnpm-dlx":
    case "yarn-dlx": {
      const pkgFlag = args.findIndex((a) => a === "-p" || a === "--package");
      const inlinePkg = args.find((a) => a.startsWith("--package="));
      const spec = inlinePkg?.slice("--package=".length) ?? (pkgFlag !== -1 ? args[pkgFlag + 1] : firstPositional(args, NPX_VALUE_FLAGS)?.value);
      return { runner, pkg: spec, pinned: spec !== undefined && npmPinned(spec) };
    }
    case "uvx":
    case "pipx": {
      const fromIdx = args.findIndex((a) => a === "--from" || a === "--spec");
      const inline = args.find((a) => a.startsWith("--from=") || a.startsWith("--spec="));
      const spec = inline?.split("=").slice(1).join("=") ?? (fromIdx !== -1 ? args[fromIdx + 1] : firstPositional(args, UVX_VALUE_FLAGS)?.value);
      return { runner, pkg: spec, pinned: spec !== undefined && pyPinned(spec) };
    }
    case "docker": {
      const image = firstPositional(args.slice(1), new Set(["-e", "--env", "-v", "--volume", "--name", "--network", "-p", "--publish", "-w", "--workdir", "--env-file", "-u", "--user", "--entrypoint", "--mount", "--platform"]));
      return { runner, pkg: image?.value, pinned: image !== undefined && image.value.includes("@sha256:") };
    }
    default:
      return { runner, pinned: true };
  }
}

const VCS_HOSTS = new Set(["github.com", "githubusercontent.com", "raw.githubusercontent.com", "gitlab.com", "bitbucket.org", "codeberg.org"]);

/** Strip code-hosting origins (e.g. git+https://github.com/org/repo) so the host name isn't mistaken for a GitHub MCP server. */
function stripVcsHost(raw: string): string {
  const shorthand = /^(?:github|gitlab|bitbucket):(.+)$/i.exec(raw);
  if (shorthand !== null) return shorthand[1] ?? "";
  const scp = /^git@([^:]+):(.*)$/i.exec(raw);
  if (scp !== null) {
    const host = (scp[1] ?? "").toLowerCase().replace(/^www\./, "");
    return VCS_HOSTS.has(host) ? (scp[2] ?? "") : raw;
  }
  const cleaned = raw.replace(/^git\+/i, "");
  if (/^(?:https?|ssh):\/\//i.test(cleaned)) {
    try {
      const u = new URL(cleaned);
      const host = u.hostname.toLowerCase().replace(/^www\./, "");
      if (VCS_HOSTS.has(host)) return u.pathname;
    } catch {
      // fall through
    }
  }
  return raw;
}

/** Lowercase identifier tokens describing what a server is (name, package, command, URL host). */
export function serverTokens(server: McpServerEntry): Set<string> {
  const spec = launchSpec(server);
  const unwrapped = unwrapShellLauncher(server);
  const parts = [server.name, spec.pkg !== undefined ? stripVcsHost(spec.pkg) : ""];
  if (spec.runner === "other") parts.push(commandBase(unwrapped.command ?? ""));
  // Local scripts: their last path segments say what they are (e.g. server-postgres/dist/index.js).
  for (const a of unwrapped.args) {
    if (!a.startsWith("-") && /[\\/]/.test(a)) {
      const normalized = stripVcsHost(a).replace(/\\/g, "/");
      parts.push(normalized.split("/").slice(-3).join("/"));
    }
  }
  if (server.url !== undefined) {
    try {
      parts.push(new URL(server.url).hostname, new URL(server.url).pathname);
    } catch {
      parts.push(server.url);
    }
  }
  const tokens = new Set<string>();
  for (const part of parts) {
    const lower = part.toLowerCase();
    for (const t of lower.split(/[^a-z0-9]+/)) {
      if (t.length === 0) continue;
      tokens.add(t);
      const syn = SYNONYMS[t];
      if (syn !== undefined) tokens.add(syn);
    }
    // Compound names kept whole too (desktop-commander).
    for (const t of lower.split(/[^a-z0-9-]+/)) if (t.length > 0) tokens.add(t);
  }
  return tokens;
}

export interface ServerProfile {
  readonly untrusted: readonly string[];
  readonly privileged: readonly string[];
  /** payment / database / shell / filesystem, if any. */
  readonly unboundedCategory?: string | undefined;
  readonly wrapped: boolean;
}

export function profileServer(server: McpServerEntry): ServerProfile {
  const tokens = serverTokens(server);
  const untrusted = UNTRUSTED_KEYWORDS.filter((k) => tokens.has(k));
  const privileged = PRIVILEGED_KEYWORDS.filter((k) => tokens.has(k));
  let unboundedCategory: string | undefined;
  for (const [category, words] of Object.entries(UNBOUNDED_CATEGORIES)) {
    if (words.some((w) => tokens.has(w))) {
      unboundedCategory = category;
      break;
    }
  }
  return { untrusted, privileged, unboundedCategory, wrapped: isGatezeroWrapped(server) };
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

const label = (s: McpServerEntry): string => s.name;

export function checkPlaintextSecrets(config: DiscoveredConfig): Finding[] {
  const findings: Finding[] = [];
  for (const server of config.servers) {
    const hits: string[] = [];
    for (const [name, value] of Object.entries(server.env)) {
      const hit = detectSecret(value, name);
      if (hit !== null) hits.push(`env.${name} holds a plaintext ${hit.kind} (${hit.masked})`);
    }
    for (const hit of detectArgSecrets(server.args)) hits.push(`args[${hit.index}] holds a plaintext ${hit.kind} (${hit.masked})`);
    for (const [name, value] of Object.entries(server.headers)) {
      const hit = detectSecret(value, name);
      if (hit !== null) hits.push(`headers.${name} holds a plaintext ${hit.kind} (${hit.masked})`);
    }
    if (server.url !== undefined) {
      const hit = detectUrlSecret(server.url);
      if (hit !== null) hits.push(`url holds a plaintext ${hit.kind} (${hit.masked})`);
    }
    for (const message of hits) {
      findings.push({
        code: "PLAINTEXT_SECRET_IN_CONFIG",
        severity: "CRITICAL",
        file: config.path,
        servers: [label(server)],
        message,
        fix: "Rotate it, move it into the encrypted vault (`gatezero vault set <name>`, then { from: vault, name }) or replace it with a scoped OAuth 2.1 token minted per call by the GateZero broker (broker_auth); the agent never sees it.",
      });
    }
  }
  return findings;
}

export function checkSupplyChain(config: DiscoveredConfig): Finding[] {
  const findings: Finding[] = [];
  for (const server of config.servers) {
    const spec = launchSpec(server);
    if (!spec.pinned) {
      const what = spec.pkg !== undefined ? `"${spec.pkg.slice(0, 120)}"` : "its package";
      const how = spec.runner === "docker" ? "image is not pinned by @sha256 digest" : "has no exact version";
      findings.push({
        code: "UNPINNED_SUPPLY_CHAIN",
        severity: "HIGH",
        file: config.path,
        servers: [label(server)],
        message: `${spec.runner} runs ${what}, which ${how}: the next registry release runs with your credentials (rug-pull).`,
        fix: spec.runner === "docker" ? "Pin the image by digest (image@sha256:...)." : "Pin an exact version (pkg@1.2.3 / pkg==1.2.3) and wrap the server with GateZero schema pins.",
      });
    } else if (spec.runner !== "gatezero") {
      findings.push({
        code: "UNPINNED_SUPPLY_CHAIN",
        severity: "MEDIUM",
        file: config.path,
        servers: [label(server)],
        message: `Tool definitions are not pinned: the server can change a tool's description or schema at runtime without anyone noticing.`,
        fix: "Wrap it with `gatezero run` and pin its tools (`gatezero pin`) so a changed definition is blocked (TOOL_SCHEMA_DRIFT).",
      });
    }
  }
  return findings;
}

export function checkTaintCombos(config: DiscoveredConfig): Finding[] {
  const profiles = config.servers.map((s) => ({ server: s, profile: profileServer(s) }));
  const sources = profiles.filter((p) => p.profile.untrusted.length > 0);
  // A privileged server behind GateZero has its writes gated by policy; an unwrapped one does not.
  const sinks = profiles.filter((p) => p.profile.privileged.length > 0 && !p.profile.wrapped);
  if (sources.length === 0 || sinks.length === 0) return [];
  const findings: Finding[] = [];
  const reported = new Set<string>();
  for (const sink of sinks) {
    const others = sources.filter((s) => s.server !== sink.server);
    const self = sources.find((s) => s.server === sink.server);
    const involved = others.length > 0 ? others : self !== undefined ? [self] : [];
    if (involved.length === 0) continue;
    const key = [sink.server.name, ...involved.map((s) => s.server.name)].join("|");
    if (reported.has(key)) continue;
    reported.add(key);
    const sourceNames = involved.map((s) => `${s.server.name} (${s.profile.untrusted.join("/")})`).join(", ");
    const sinkDesc = `${sink.server.name} (${sink.profile.privileged.join("/")})`;
    findings.push({
      code: "LETHAL_TAINT_COMBO",
      severity: "CRITICAL",
      file: config.path,
      servers: [...new Set([...involved.map((s) => s.server.name), sink.server.name])],
      message:
        others.length > 0
          ? `Untrusted input ${sourceNames} can steer privileged ${sinkDesc}: one prompt injection reads attacker text, the next call writes, executes or pays.`
          : `${sinkDesc} both ingests untrusted content and performs privileged writes: a single injected issue/page/message can drive its write tools.`,
      fix: "Put the privileged server behind GateZero with IFC (untrusted_source + requires_trusted_context) and approvals for writes.",
    });
  }
  return findings;
}

export function checkUnboundedPrivileged(config: DiscoveredConfig): Finding[] {
  const findings: Finding[] = [];
  for (const server of config.servers) {
    const profile = profileServer(server);
    if (profile.unboundedCategory === undefined || profile.wrapped) continue;
    const what: Record<string, string> = {
      payment: "can move money with no spend mandate, budget cap or human approval",
      database: "can run arbitrary writes / DDL with no human approval layer",
      shell: "can execute arbitrary commands with no human approval layer",
      filesystem: "can write and delete files with no human approval layer",
    };
    findings.push({
      code: "UNBOUNDED_PRIVILEGED_TOOL",
      severity: "HIGH",
      file: config.path,
      servers: [server.name],
      message: `${profile.unboundedCategory} server ${what[profile.unboundedCategory] ?? "runs unbounded"}.`,
      fix:
        profile.unboundedCategory === "payment"
          ? "Wrap with GateZero and add a `budget:` block (per-call cap + approval threshold)."
          : "Wrap with GateZero: deny destructive tools, require approval for writes.",
    });
  }
  return findings;
}

export function checkInvalid(config: DiscoveredConfig): Finding[] {
  if (config.error === undefined) return [];
  return [{ code: "INVALID_CONFIG", severity: "MEDIUM", file: config.path, servers: [], message: `Config could not be scanned: ${config.error}.`, fix: "Fix the file so its servers can be checked." }];
}

/** All static checks for one config, in report order. */
export function runStaticChecks(config: DiscoveredConfig): Finding[] {
  return [
    ...checkInvalid(config),
    ...checkPlaintextSecrets(config),
    ...checkTaintCombos(config),
    ...checkUnboundedPrivileged(config),
    ...checkSupplyChain(config),
  ];
}
