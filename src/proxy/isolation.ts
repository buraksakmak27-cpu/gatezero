/**
 * Local STDIO process isolation for downstream MCP servers.
 *
 * Opt-in per server (`servers.<id>.isolation`); without it v0.2 behaviour is
 * unchanged. Cross-platform layer (every OS):
 *   - env_mode strict | minimal: an explicit allowlist, nothing else from the host;
 *   - allowed_cwd: canonicalized (realpath) working directory, `..` / symlink
 *     escapes refused (ISOLATION_CWD_VIOLATION);
 *   - max_output_bytes: hard cap on one stdout frame and one stderr line
 *     (ISOLATION_LIMIT_EXCEEDED -> the process tree is killed);
 *   - call_timeout_ms: per-call deadline (ISOLATION_TIMEOUT -> tree killed).
 * OS layer (os_sandbox auto | required):
 *   - Linux: bubblewrap (read-only root, writable workspace, private /tmp,
 *     --unshare-net unless allow_network, --die-with-parent);
 *   - macOS: sandbox-exec with a generated deny-by-default Seatbelt profile;
 *   - elsewhere / binary missing: auto degrades (audited), required refuses
 *     to start (OS_SANDBOX_UNAVAILABLE).
 */
import { execFile, type ChildProcess } from "node:child_process";
import { accessSync, constants, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import spawn from "cross-spawn";
import { deserializeMessage, serializeMessage } from "@modelcontextprotocol/sdk/shared/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import type { ResolvedSecrets } from "../config/secrets.js";
import type { IsolationConfig } from "../policy/schema.js";
import { isHostOnlyEnvName, SAFE_BASE_ENV_VARS } from "./env.js";

export type IsolationErrorCode = "ISOLATION_CWD_VIOLATION" | "OS_SANDBOX_UNAVAILABLE" | "ISOLATION_LIMIT_EXCEEDED" | "ISOLATION_TIMEOUT";

export class IsolationError extends Error {
  override readonly name = "IsolationError";
  constructor(
    readonly code: IsolationErrorCode,
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}

/**
 * OS-minimal baseline for env_mode strict (no user identity, no tool config, no secrets).
 * Note: on Windows, libuv itself re-adds a fixed set of required variables to
 * every child (e.g. HOMEDRIVE, USERNAME, USERPROFILE); none of them are secrets.
 */
export const STRICT_BASE_ENV_VARS: readonly string[] = ["PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "HOME", "TEMP", "TMP", "TMPDIR"];

/** Default per-frame cap when isolation is on but max_output_bytes is not set (the SDK's own bound). */
export const DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024;

/**
 * Environment of an isolated child: the baseline for the mode, the policy's
 * non-secret `pass_env` names, then the resolved credentials. `GATEZERO_*`
 * is always stripped. Lookup is case-insensitive (Windows).
 */
export function buildIsolatedEnv(
  mode: "strict" | "minimal",
  secrets: ResolvedSecrets,
  parentEnv: Readonly<Record<string, string | undefined>>,
  passEnv: readonly string[] = [],
): Record<string, string> {
  const base = mode === "strict" ? STRICT_BASE_ENV_VARS : SAFE_BASE_ENV_VARS;
  const wanted = new Set([...base, ...passEnv].map((n) => n.toUpperCase()));
  const env: Record<string, string> = {};
  for (const [name, value] of Object.entries(parentEnv)) {
    if (value !== undefined && wanted.has(name.toUpperCase())) env[name] = value;
  }
  for (const [name, value] of Object.entries(secrets)) env[name] = value;
  for (const name of Object.keys(env)) if (isHostOnlyEnvName(name)) delete env[name];
  return env;
}

const within = (root: string, target: string): boolean => {
  const rel = relative(root, target);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
};

/**
 * Canonical working directory inside `allowedCwd` (both resolved against
 * `baseDir`, then realpath'd so symlinks cannot escape). Throws
 * ISOLATION_CWD_VIOLATION.
 */
export function resolveConfinedCwd(allowedCwd: string, cwd: string | undefined, baseDir: string): string {
  if (cwd !== undefined && cwd.split(/[\\/]/).includes("..")) {
    throw new IsolationError("ISOLATION_CWD_VIOLATION", "cwd must not contain '..' segments");
  }
  let root: string;
  try {
    root = realpathSync(resolve(baseDir, allowedCwd));
    if (!statSync(root).isDirectory()) throw new Error("not a directory");
  } catch {
    throw new IsolationError("ISOLATION_CWD_VIOLATION", "allowed_cwd does not exist or is not a directory");
  }
  const requested = cwd === undefined ? root : resolve(root, cwd);
  let real: string;
  try {
    real = realpathSync(requested);
    if (!statSync(real).isDirectory()) throw new Error("not a directory");
  } catch {
    throw new IsolationError("ISOLATION_CWD_VIOLATION", "cwd does not exist or is not a directory");
  }
  if (!within(root, real)) throw new IsolationError("ISOLATION_CWD_VIOLATION", "cwd resolves outside allowed_cwd (symlink or traversal escape)");
  return real;
}

// ---------------------------------------------------------------------------
// OS sandboxes
// ---------------------------------------------------------------------------

export type SandboxKind = "bwrap" | "sandbox-exec";

/** Look up an executable on PATH. Pure apart from the injected `exists`. */
export function findExecutable(
  name: string,
  env: Readonly<Record<string, string | undefined>>,
  platform: NodeJS.Platform = process.platform,
  exists: (path: string) => boolean = isExecutable,
): string | undefined {
  // Fixed system locations first: a writable PATH entry must not shadow the sandbox binary.
  const fixed = name === "sandbox-exec" ? ["/usr/bin/sandbox-exec"] : name === "bwrap" ? ["/usr/bin/bwrap", "/bin/bwrap"] : [];
  for (const p of fixed) if (exists(p)) return p;
  const pathVar = Object.entries(env).find(([k]) => k.toUpperCase() === "PATH")?.[1] ?? "";
  for (const dir of pathVar.split(platform === "win32" ? ";" : ":")) {
    if (dir.length === 0 || !isAbsolute(dir)) continue;
    const candidate = join(dir, name);
    if (exists(candidate)) return candidate;
  }
  return undefined;
}

function isExecutable(path: string): boolean {
  try {
    accessSync(path, constants.X_OK);
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

export interface SandboxSpec {
  readonly command: string;
  readonly args: readonly string[];
  /** Canonical writable workspace (allowed_cwd). */
  readonly workspace: string;
  readonly allowNetwork: boolean;
}

/** bubblewrap argv: read-only host root, writable workspace, private /tmp, own pid/ipc/uts (and net) namespaces. */
export function buildBwrapArgv(bwrap: string, spec: SandboxSpec): string[] {
  return [
    bwrap,
    "--ro-bind", "/", "/",
    "--dev", "/dev",
    "--proc", "/proc",
    "--tmpfs", "/tmp",
    "--bind", spec.workspace, spec.workspace,
    "--chdir", spec.workspace,
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-uts",
    ...(spec.allowNetwork ? [] : ["--unshare-net"]),
    "--die-with-parent",
    "--new-session",
    "--",
    spec.command,
    ...spec.args,
  ];
}

const SBPL_SAFE_PATH = /^\/[^"\\\0\n\r]*$/;

/** Deny-by-default Seatbelt profile: read-only filesystem, writes only to the workspace and temp dirs, optional network. */
export function buildSeatbeltProfile(workspace: string, allowNetwork: boolean): string {
  if (!SBPL_SAFE_PATH.test(workspace)) throw new IsolationError("OS_SANDBOX_UNAVAILABLE", "workspace path cannot be expressed in a Seatbelt profile");
  return [
    "(version 1)",
    "(deny default)",
    "(allow process-exec)",
    "(allow process-fork)",
    "(allow signal (target same-sandbox))",
    "(allow sysctl-read)",
    "(allow mach-lookup)",
    "(allow ipc-posix-shm)",
    "(allow file-read*)",
    `(allow file-write* (subpath "${workspace}") (subpath "/private/tmp") (subpath "/private/var/folders") (literal "/dev/null") (literal "/dev/tty"))`,
    allowNetwork ? "(allow network*)" : "(deny network*)",
  ].join("\n");
}

export function buildSandboxExecArgv(sandboxExec: string, spec: SandboxSpec): string[] {
  return [sandboxExec, "-p", buildSeatbeltProfile(spec.workspace, spec.allowNetwork), spec.command, ...spec.args];
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

export interface IsolationPlan {
  readonly command: string;
  readonly args: readonly string[];
  readonly env: Record<string, string>;
  readonly cwd: string | undefined;
  readonly envMode: "strict" | "minimal";
  readonly sandbox: SandboxKind | "none";
  readonly osSandbox: IsolationConfig["os_sandbox"];
  /** os_sandbox auto without a usable sandbox: cross-platform isolation only. */
  readonly degraded: boolean;
  readonly degradedReason?: string;
  readonly maxOutputBytes: number;
  readonly callTimeoutMs: number | undefined;
}

export interface PlanIsolationInput {
  readonly command: string;
  readonly args: readonly string[];
  readonly isolation: IsolationConfig;
  readonly secrets: ResolvedSecrets;
  readonly parentEnv: Readonly<Record<string, string | undefined>>;
  /** Base for relative allowed_cwd (the policy file's directory). */
  readonly baseDir: string;
  readonly platform?: NodeJS.Platform;
  /** Sandbox lookup (tests inject it). */
  readonly findSandbox?: (name: SandboxKind) => string | undefined;
}

/** Decide how to launch an isolated server. Throws IsolationError (fail-closed). */
export function planIsolation(input: PlanIsolationInput): IsolationPlan {
  const iso = input.isolation;
  const platform = input.platform ?? process.platform;
  const envMode = iso.env_mode ?? "minimal";
  const env = buildIsolatedEnv(envMode, input.secrets, input.parentEnv, iso.pass_env);
  const cwd = iso.allowed_cwd !== undefined ? resolveConfinedCwd(iso.allowed_cwd, iso.cwd, input.baseDir) : undefined;
  const base = {
    env,
    cwd,
    envMode,
    osSandbox: iso.os_sandbox,
    maxOutputBytes: iso.max_output_bytes ?? DEFAULT_MAX_OUTPUT_BYTES,
    callTimeoutMs: iso.call_timeout_ms,
  };
  if (iso.os_sandbox === "off") return { ...base, command: input.command, args: [...input.args], sandbox: "none", degraded: false };

  const kind: SandboxKind | undefined = platform === "linux" ? "bwrap" : platform === "darwin" ? "sandbox-exec" : undefined;
  const find = input.findSandbox ?? ((name: SandboxKind) => findExecutable(name, input.parentEnv, platform));
  const binary = kind !== undefined ? find(kind) : undefined;
  if (kind === undefined || binary === undefined || cwd === undefined) {
    const reason =
      kind === undefined ? `no OS sandbox is supported on ${platform}` : binary === undefined ? `${kind} was not found` : "no allowed_cwd workspace";
    if (iso.os_sandbox === "required") throw new IsolationError("OS_SANDBOX_UNAVAILABLE", `${reason}; os_sandbox: required refuses to start the server`);
    return { ...base, command: input.command, args: [...input.args], sandbox: "none", degraded: true, degradedReason: reason };
  }
  const spec: SandboxSpec = { command: input.command, args: input.args, workspace: cwd, allowNetwork: iso.allow_network };
  const [command, ...args] = kind === "bwrap" ? buildBwrapArgv(binary, spec) : buildSandboxExecArgv(binary, spec);
  return { ...base, command: command ?? binary, args, sandbox: kind, degraded: false };
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/** Kill a process and all of its descendants. Best effort, never throws. */
export function killProcessTree(child: ChildProcess): void {
  const pid = child.pid;
  if (pid === undefined || child.exitCode !== null || child.signalCode !== null) return;
  try {
    if (process.platform === "win32") {
      execFile("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true }, () => undefined);
    } else {
      process.kill(-pid, "SIGKILL"); // the child leads its own process group (detached)
    }
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {
      /* already gone */
    }
  }
}

export interface IsolatedTransportOptions {
  readonly plan: IsolationPlan;
  readonly stderr: "inherit" | "pipe" | "ignore";
  readonly onViolation?: (error: IsolationError) => void;
}

/**
 * stdio transport for isolated servers: exact env (no SDK default merge),
 * confined cwd, its own process group, and a hard per-frame output cap.
 */
export class IsolatedStdioTransport implements Transport {
  onclose?: (() => void) | undefined;
  onerror?: ((error: Error) => void) | undefined;
  onmessage?: ((message: JSONRPCMessage) => void) | undefined;

  readonly #o: IsolatedTransportOptions;
  #child: ChildProcess | undefined;
  #stdout: Buffer[] = [];
  #stdoutBytes = 0;
  #stderrLineBytes = 0;
  #violated = false;

  constructor(options: IsolatedTransportOptions) {
    this.#o = options;
  }

  get pid(): number | undefined {
    return this.#child?.pid;
  }

  start(): Promise<void> {
    if (this.#child !== undefined) return Promise.reject(new Error("IsolatedStdioTransport already started"));
    const { plan } = this.#o;
    return new Promise((resolveStart, reject) => {
      const child = spawn(plan.command, [...plan.args], {
        env: plan.env,
        ...(plan.cwd !== undefined ? { cwd: plan.cwd } : {}),
        stdio: ["pipe", "pipe", "pipe"],
        shell: false,
        windowsHide: true,
        detached: process.platform !== "win32",
      });
      this.#child = child;
      child.on("error", (err) => {
        reject(err);
        this.onerror?.(err);
      });
      child.on("spawn", () => resolveStart());
      child.on("close", () => {
        this.#child = undefined;
        this.onclose?.();
      });
      child.stdin?.on("error", (err) => this.onerror?.(err));
      child.stdout?.on("data", (chunk: Buffer) => this.#onStdout(chunk));
      child.stderr?.on("data", (chunk: Buffer) => this.#onStderr(chunk));
    });
  }

  #violation(message: string): void {
    if (this.#violated) return;
    this.#violated = true;
    const err = new IsolationError("ISOLATION_LIMIT_EXCEEDED", message);
    this.#o.onViolation?.(err);
    this.onerror?.(err);
    if (this.#child !== undefined) killProcessTree(this.#child);
  }

  #onStdout(chunk: Buffer): void {
    if (this.#violated) return;
    const cap = this.#o.plan.maxOutputBytes;
    let start = 0;
    let nl = chunk.indexOf(0x0a, start);
    while (nl !== -1) {
      const piece = chunk.subarray(start, nl);
      if (this.#stdoutBytes + piece.length > cap) return this.#violation(`a stdout frame exceeded max_output_bytes (${cap}); process tree killed`);
      this.#stdout.push(piece);
      const line = Buffer.concat(this.#stdout).toString("utf8").replace(/\r$/, "");
      this.#stdout = [];
      this.#stdoutBytes = 0;
      if (line.length > 0) {
        try {
          this.onmessage?.(deserializeMessage(line));
        } catch (err: unknown) {
          this.onerror?.(err instanceof Error ? err : new Error(String(err)));
        }
      }
      start = nl + 1;
      nl = chunk.indexOf(0x0a, start);
    }
    const rest = chunk.subarray(start);
    if (this.#stdoutBytes + rest.length > cap) return this.#violation(`a stdout frame exceeded max_output_bytes (${cap}); process tree killed`);
    if (rest.length > 0) {
      this.#stdout.push(rest);
      this.#stdoutBytes += rest.length;
    }
  }

  #onStderr(chunk: Buffer): void {
    if (this.#violated) return;
    const cap = this.#o.plan.maxOutputBytes;
    const nl = chunk.lastIndexOf(0x0a);
    this.#stderrLineBytes = nl === -1 ? this.#stderrLineBytes + chunk.length : chunk.length - nl - 1;
    if (this.#stderrLineBytes > cap || (nl !== -1 && chunk.indexOf(0x0a) > cap)) {
      return this.#violation(`a stderr line exceeded max_output_bytes (${cap}); process tree killed`);
    }
    if (this.#o.stderr === "inherit") process.stderr.write(chunk);
  }

  send(message: JSONRPCMessage): Promise<void> {
    const stdin = this.#child?.stdin;
    if (stdin === undefined || stdin === null) return Promise.reject(new Error("not connected"));
    return new Promise((resolveSend) => {
      if (stdin.write(serializeMessage(message))) resolveSend();
      else stdin.once("drain", resolveSend);
    });
  }

  /** Kill the whole process tree (runaway server). */
  kill(): void {
    if (this.#child !== undefined) killProcessTree(this.#child);
  }

  async close(): Promise<void> {
    const child = this.#child;
    if (child === undefined) return;
    const closed = new Promise<void>((r) => child.once("close", () => r()));
    child.stdin?.end();
    killProcessTree(child);
    await Promise.race([closed, new Promise<void>((r) => setTimeout(r, 2000).unref())]);
  }
}
