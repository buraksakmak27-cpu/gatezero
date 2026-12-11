/**
 * Read-only discovery of MCP client configuration files.
 *
 * Never writes, never executes anything: files are read (size-capped) and
 * parsed as JSON / JSONC. Missing files are skipped silently; files that
 * exist but cannot be parsed are reported with an error.
 */
import { readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import type { DiscoveredConfig, McpServerEntry } from "./types.js";

/** Config files larger than this are not parsed (~/.claude.json can be a few MB). */
export const MAX_CONFIG_BYTES = 32 * 1024 * 1024;
const MAX_SERVERS_PER_FILE = 1000;

export interface DiscoveryEnv {
  readonly cwd: string;
  readonly home: string;
  readonly platform: NodeJS.Platform;
  /** %APPDATA% on Windows. */
  readonly appData?: string | undefined;
  /** $XDG_CONFIG_HOME on Linux. */
  readonly xdgConfigHome?: string | undefined;
}

export interface ConfigCandidate {
  readonly path: string;
  readonly client: string;
}

/** Project-level config files inside `dir`. */
export function projectCandidates(dir: string): ConfigCandidate[] {
  return [
    { path: join(dir, ".mcp.json"), client: "Claude Code (project)" },
    { path: join(dir, ".cursor", "mcp.json"), client: "Cursor (project)" },
    { path: join(dir, ".vscode", "mcp.json"), client: "VS Code (project)" },
  ];
}

/** User-level (global) config files for the current platform. */
export function globalCandidates(env: DiscoveryEnv): ConfigCandidate[] {
  const out: ConfigCandidate[] = [];
  const { home } = env;
  if (env.platform === "win32") {
    const appData = env.appData ?? join(home, "AppData", "Roaming");
    out.push({ path: join(appData, "Claude", "claude_desktop_config.json"), client: "Claude Desktop" });
  } else if (env.platform === "darwin") {
    out.push({ path: join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), client: "Claude Desktop" });
  } else {
    out.push({ path: join(env.xdgConfigHome ?? join(home, ".config"), "Claude", "claude_desktop_config.json"), client: "Claude Desktop" });
  }
  out.push(
    { path: join(home, ".claude.json"), client: "Claude Code" },
    { path: join(home, ".claude", "settings.json"), client: "Claude Code (settings)" },
    { path: join(home, ".cursor", "mcp.json"), client: "Cursor" },
    { path: join(home, ".codeium", "windsurf", "mcp_config.json"), client: "Windsurf" },
  );
  return out;
}

/** Remove // and /* *\/ comments and trailing commas outside of strings (JSONC, as VS Code writes it). */
export function stripJsonc(text: string): string {
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (ch === "/" && text[i + 1] === "/") {
      while (i < n && text[i] !== "\n") i++;
    } else if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
    } else if (ch === ",") {
      let j = i + 1;
      while (j < n && /\s/.test(text[j] ?? "")) j++;
      if (text[j] !== "}" && text[j] !== "]") out += ch;
      i++;
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

export function parseJsonc(text: string): unknown {
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  try {
    return JSON.parse(body) as unknown;
  } catch {
    return JSON.parse(stripJsonc(body)) as unknown;
  }
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

function stringRecord(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!isRecord(value)) return out;
  for (const [key, v] of Object.entries(value)) {
    if (typeof v === "string") out[key] = v;
    else if (typeof v === "number" || typeof v === "boolean") out[key] = String(v);
  }
  return out;
}

function normalizeServer(name: string, scope: string, value: unknown): McpServerEntry | null {
  if (!isRecord(value)) return null;
  const command = typeof value["command"] === "string" ? value["command"] : undefined;
  const args = Array.isArray(value["args"]) ? value["args"].filter((a): a is string => typeof a === "string") : [];
  const urlValue = value["url"] ?? value["serverUrl"] ?? value["httpUrl"];
  const url = typeof urlValue === "string" ? urlValue : undefined;
  const type = typeof value["type"] === "string" ? value["type"] : typeof value["transport"] === "string" ? value["transport"] : undefined;
  if (command === undefined && url === undefined) return null;
  return { name, scope, command, args, env: stringRecord(value["env"]), url, headers: stringRecord(value["headers"]), type };
}

function serversIn(container: unknown, scope: string, out: McpServerEntry[]): void {
  if (!isRecord(container)) return;
  for (const [name, value] of Object.entries(container)) {
    if (out.length >= MAX_SERVERS_PER_FILE) return;
    const entry = normalizeServer(name, scope, value);
    if (entry !== null) out.push(entry);
  }
}

/** Extract every MCP server entry from a parsed client config (all known layouts). */
export function extractServers(doc: unknown): McpServerEntry[] {
  const out: McpServerEntry[] = [];
  if (!isRecord(doc)) return out;
  serversIn(doc["mcpServers"], "mcpServers", out);
  // VS Code: { "servers": { ... } }
  serversIn(doc["servers"], "servers", out);
  // VS Code user settings: { "mcp": { "servers": { ... } } }
  if (isRecord(doc["mcp"])) serversIn(doc["mcp"]["servers"], "mcp.servers", out);
  // Claude Code ~/.claude.json: per-project servers
  if (isRecord(doc["projects"])) {
    for (const [project, value] of Object.entries(doc["projects"])) {
      if (isRecord(value)) serversIn(value["mcpServers"], `projects[${JSON.stringify(project)}].mcpServers`, out);
    }
  }
  return out;
}

/** Read and parse one config file. Returns null if the file does not exist. */
export async function readConfig(candidate: ConfigCandidate): Promise<DiscoveredConfig | null> {
  const path = resolve(candidate.path);
  let size: number;
  try {
    const info = await stat(path);
    if (!info.isFile()) return null;
    size = info.size;
  } catch {
    return null;
  }
  if (size > MAX_CONFIG_BYTES) return { path, client: candidate.client, servers: [], error: `file is larger than ${MAX_CONFIG_BYTES} bytes; not parsed` };
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err: unknown) {
    return { path, client: candidate.client, servers: [], error: `cannot read file: ${err instanceof Error ? err.message : String(err)}` };
  }
  let doc: unknown;
  try {
    doc = parseJsonc(text);
  } catch {
    return { path, client: candidate.client, servers: [], error: "not valid JSON" };
  }
  return { path, client: candidate.client, servers: extractServers(doc) };
}

export interface DiscoverOptions {
  /** Explicit files (`--config`). */
  readonly configs?: readonly string[];
  /** Positional path: a file is scanned as is; a directory is searched for project configs. */
  readonly path?: string | undefined;
}

/**
 * Find and parse configs. With no explicit file/path: the current
 * directory's project configs plus every user-level config of this platform.
 */
export async function discoverConfigs(env: DiscoveryEnv, options: DiscoverOptions = {}): Promise<DiscoveredConfig[]> {
  const candidates: ConfigCandidate[] = [];
  const explicit = [...(options.configs ?? [])];
  if (options.path !== undefined) {
    const target = resolve(env.cwd, options.path);
    let isDir = false;
    try {
      isDir = (await stat(target)).isDirectory();
    } catch {
      throw new Error(`cannot read ${target}`);
    }
    if (isDir) candidates.push(...projectCandidates(target));
    else explicit.push(target);
  }
  const explicitPaths = new Set(explicit.map((file) => resolve(env.cwd, file)));
  for (const file of explicitPaths) candidates.push({ path: file, client: "MCP config" });
  if (explicit.length === 0 && options.path === undefined) candidates.push(...projectCandidates(env.cwd), ...globalCandidates(env));

  const seen = new Set<string>();
  const found: DiscoveredConfig[] = [];
  for (const candidate of candidates) {
    const key = env.platform === "win32" || env.platform === "darwin" ? resolve(candidate.path).toLowerCase() : resolve(candidate.path);
    if (seen.has(key)) continue;
    seen.add(key);
    const config = await readConfig(candidate);
    if (config !== null) found.push(config);
    else if (explicitPaths.has(candidate.path)) throw new Error(`cannot read ${candidate.path}`);
  }
  return found;
}
