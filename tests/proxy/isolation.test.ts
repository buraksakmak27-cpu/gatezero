import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { main, type CliIO } from "../../src/cli.js";
import { IsolationSchema, parsePolicy, unwrapPolicy, type ServerConfig } from "../../src/policy/index.js";
import {
  buildBwrapArgv,
  buildIsolatedEnv,
  buildSandboxExecArgv,
  buildSeatbeltProfile,
  connectDownstream,
  findExecutable,
  IsolationError,
  planIsolation,
  resolveConfinedCwd,
  type DownstreamConnection,
  type IsolationViolationEvent,
} from "../../src/proxy/index.js";
import type { AuditEntry } from "../../src/audit/index.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { generateSigningKeyPair, verifyAuditLog } from "../../src/audit/index.js";
import { CLI_PATH, REPO_ROOT } from "./harness.js";

const FIXTURE = join(REPO_ROOT, "tests", "fixtures", "isolation-mcp-server.ts");
/** Absolute loader URL, so the child can start from any (confined) working directory. */
const TSX = import.meta.resolve("tsx");
/** Variables libuv always adds to a Windows child's environment (not secrets). */
const LIBUV_WINDOWS_REQUIRED = ["HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "USERDOMAIN", "USERNAME", "USERPROFILE", "WINDIR", "PATH"];
const HOST_SECRET = "host-secret-value-must-not-leak-123";

const dirs: string[] = [];
const conns: DownstreamConnection[] = [];
afterEach(async () => {
  await Promise.all(conns.splice(0).map((c) => c.close().catch(() => undefined)));
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })));
});
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-iso-"));
  dirs.push(dir);
  return dir;
}

const iso = (raw: Record<string, unknown>) => IsolationSchema.parse(raw);
const text = (r: CallToolResult): string => r.content.map((c) => (c.type === "text" ? c.text : "")).join("");

function serverConfig(isolation: Record<string, unknown>): ServerConfig {
  const yaml = `version: 1\nname: iso\ndefault: deny\nservers:\n  s:\n    command: ${JSON.stringify(process.execPath)}\n    args: ${JSON.stringify(["--import", TSX, FIXTURE])}\n    credentials: { MOCK_TOKEN: { from: env, key: MOCK_TOKEN } }\n    isolation: ${JSON.stringify(isolation)}\nrules: []\n`;
  const server = unwrapPolicy(parsePolicy(yaml)).policy.servers["s"];
  if (server === undefined) throw new Error("no server");
  return server;
}

async function connect(isolation: Record<string, unknown>, extra: Partial<Parameters<typeof connectDownstream>[0]> = {}): Promise<DownstreamConnection> {
  const conn = await connectDownstream({
    config: serverConfig(isolation),
    secrets: { MOCK_TOKEN: "brokered-credential-value-42" },
    parentEnv: { ...process.env, AWS_SECRET_ACCESS_KEY: HOST_SECRET, GITHUB_TOKEN: HOST_SECRET, GATEZERO_SECRET_X: HOST_SECRET, NODE_OPTIONS: undefined },
    cwd: REPO_ROOT,
    baseDir: REPO_ROOT,
    stderr: "ignore",
    ...extra,
  });
  conns.push(conn);
  return conn;
}

describe("strict / minimal env", () => {
  it("buildIsolatedEnv passes only the baseline, pass_env and credentials", () => {
    const parent = { PATH: "/bin", Path2: "x", HOME: "/home/a", USER: "alice", AWS_SECRET_ACCESS_KEY: "s", LANG: "C", NODE_ENV: "production", GATEZERO_VAULT_PASSPHRASE: "p", EXTRA: "e" };
    expect(buildIsolatedEnv("strict", { API_KEY: "k" }, parent)).toEqual({ PATH: "/bin", HOME: "/home/a", API_KEY: "k" });
    expect(buildIsolatedEnv("strict", {}, parent, ["EXTRA"])).toEqual({ PATH: "/bin", HOME: "/home/a", EXTRA: "e" });
    expect(buildIsolatedEnv("minimal", {}, parent)).toEqual({ PATH: "/bin", HOME: "/home/a", LANG: "C", NODE_ENV: "production" });
  });

  it("schema refuses secret-looking pass_env names and GATEZERO_* names", () => {
    expect(() => iso({ pass_env: ["GITHUB_TOKEN"] })).toThrow(/secret/);
    expect(() => iso({ pass_env: ["GATEZERO_X"] })).toThrow();
    expect(() => iso({ cwd: "sub" })).toThrow(/allowed_cwd/);
    expect(() => iso({ os_sandbox: "auto" })).toThrow(/allowed_cwd/);
    expect(iso({}).os_sandbox).toBe("off");
  });

  it("a strict child sees no host secrets (only the OS baseline + its credential)", async () => {
    const conn = await connect({ env_mode: "strict" });
    const keys = JSON.parse(text(await conn.callTool("env_keys", {}))) as string[];
    expect(keys).toContain("MOCK_TOKEN");
    const allowed = ["PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "HOME", "TEMP", "TMP", "TMPDIR", "MOCK_TOKEN", ...(process.platform === "win32" ? LIBUV_WINDOWS_REQUIRED : [])];
    for (const k of keys) expect(allowed).toContain(k.toUpperCase());
    expect(keys.some((k) => /SECRET|GITHUB|GATEZERO|APPDATA|NODE_OPTIONS/i.test(k))).toBe(false);
    expect(conn.isolation).toMatchObject({ envMode: "strict", sandbox: "none", degraded: false });
  }, 60_000);
});

describe("cwd confinement", () => {
  it("canonicalizes the cwd and refuses traversal and symlink escapes", async () => {
    const root = await tempDir();
    const outside = await tempDir();
    await mkdir(join(root, "work", "sub"), { recursive: true });
    expect(resolveConfinedCwd(root, "work/sub", "/")).toMatch(/work[\\/]sub$/);
    expect(() => resolveConfinedCwd(root, "../x", "/")).toThrow(/ISOLATION_CWD_VIOLATION/);
    expect(() => resolveConfinedCwd(root, "work/../../x", "/")).toThrow(/ISOLATION_CWD_VIOLATION/);
    expect(() => resolveConfinedCwd(root, outside, "/")).toThrow(/outside allowed_cwd/);
    expect(() => resolveConfinedCwd(join(root, "missing"), undefined, "/")).toThrow(/ISOLATION_CWD_VIOLATION/);
    let linked = false;
    try {
      await symlink(outside, join(root, "escape"), "junction");
      linked = true;
    } catch {
      /* symlinks may be unavailable */
    }
    if (linked) expect(() => resolveConfinedCwd(root, "escape", "/")).toThrow(/outside allowed_cwd/);
  });

  it("starts the child inside allowed_cwd; refuses to start on an escape", async () => {
    const root = await tempDir();
    await mkdir(join(root, "ws"));
    const conn = await connect({ allowed_cwd: root, cwd: "ws" });
    expect(text(await conn.callTool("cwd", {}))).toMatch(/ws$/);
    await expect(connect({ allowed_cwd: root, cwd: "../.." })).rejects.toThrow(/ISOLATION_CWD_VIOLATION/);
  }, 60_000);
});

describe("output cap and call timeout", () => {
  it("a stdout frame over max_output_bytes kills the server (ISOLATION_LIMIT_EXCEEDED); calls then fail closed", async () => {
    const events: IsolationViolationEvent[] = [];
    const conn = await connect({ max_output_bytes: 64 * 1024 }, { onIsolationViolation: (e) => events.push(e) });
    expect(text(await conn.callTool("big_output", { bytes: 1000 }))).toHaveLength(1000);
    await expect(conn.callTool("big_output", { bytes: 200_000 })).rejects.toThrow(/ISOLATION_LIMIT_EXCEEDED/);
    expect(events).toEqual([expect.objectContaining({ code: "ISOLATION_LIMIT_EXCEEDED" })]);
    await expect(conn.callTool("cwd", {})).rejects.toThrow(/ISOLATION_LIMIT_EXCEEDED/);
  }, 60_000);

  it("a stderr line over the cap is a violation too", async () => {
    const events: IsolationViolationEvent[] = [];
    const conn = await connect({ max_output_bytes: 4096 }, { onIsolationViolation: (e) => events.push(e) });
    await expect(conn.callTool("stderr_flood", { bytes: 100_000 })).rejects.toThrow(/ISOLATION_LIMIT_EXCEEDED/);
    expect(events[0]?.code).toBe("ISOLATION_LIMIT_EXCEEDED");
  }, 60_000);

  it("call_timeout_ms kills the whole process tree of a runaway server", async () => {
    const events: IsolationViolationEvent[] = [];
    const conn = await connect({ call_timeout_ms: 1500 }, { onIsolationViolation: (e) => events.push(e) });
    const grandchild = Number(text(await conn.callTool("spawn_grandchild", {})));
    expect(alive(grandchild)).toBe(true);
    await expect(conn.callTool("hang", {})).rejects.toThrow(/ISOLATION_TIMEOUT/);
    expect(events[0]?.code).toBe("ISOLATION_TIMEOUT");
    for (let i = 0; i < 50 && alive(grandchild); i++) await new Promise((r) => setTimeout(r, 100));
    expect(alive(grandchild)).toBe(false);
  }, 60_000);
});

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

describe("OS sandbox", () => {
  const spec = { command: "/usr/bin/node", args: ["server.js", "--flag"], workspace: "/srv/ws", allowNetwork: false };

  it("builds a bubblewrap argv: ro root, writable workspace, no network, dies with parent", () => {
    const argv = buildBwrapArgv("/usr/bin/bwrap", spec);
    expect(argv.slice(0, 4)).toEqual(["/usr/bin/bwrap", "--ro-bind", "/", "/"]);
    expect(argv.join(" ")).toContain("--bind /srv/ws /srv/ws --chdir /srv/ws");
    expect(argv).toContain("--unshare-net");
    expect(argv).toContain("--die-with-parent");
    expect(argv.slice(argv.indexOf("--") + 1)).toEqual(["/usr/bin/node", "server.js", "--flag"]);
    expect(buildBwrapArgv("/usr/bin/bwrap", { ...spec, allowNetwork: true })).not.toContain("--unshare-net");
  });

  it("builds a deny-by-default Seatbelt profile and sandbox-exec argv", () => {
    const profile = buildSeatbeltProfile("/srv/ws", false);
    expect(profile).toMatch(/^\(version 1\)\n\(deny default\)/);
    expect(profile).toContain('(subpath "/srv/ws")');
    expect(profile).toContain("(deny network*)");
    expect(buildSeatbeltProfile("/srv/ws", true)).toContain("(allow network*)");
    expect(() => buildSeatbeltProfile('/srv/"ws) (allow default', false)).toThrow(IsolationError);
    const argv = buildSandboxExecArgv("/usr/bin/sandbox-exec", spec);
    expect(argv.slice(0, 2)).toEqual(["/usr/bin/sandbox-exec", "-p"]);
    expect(argv.slice(3)).toEqual(["/usr/bin/node", "server.js", "--flag"]);
  });

  it("findExecutable prefers fixed system paths and ignores relative PATH entries", () => {
    const exists = (p: string) => p === "/usr/bin/bwrap" || p === join("/opt/x", "tool");
    expect(findExecutable("bwrap", { PATH: "/evil" }, "linux", exists)).toBe("/usr/bin/bwrap");
    expect(findExecutable("tool", { PATH: `relative:/opt/x` }, "linux", exists)).toBe(join("/opt/x", "tool"));
    expect(findExecutable("nope", { PATH: "/opt/x" }, "linux", exists)).toBeUndefined();
  });

  it("plans: linux -> bwrap, darwin -> sandbox-exec, required without binary -> OS_SANDBOX_UNAVAILABLE, auto -> degraded", async () => {
    const root = await tempDir();
    const base = { command: "node", args: ["s.js"], secrets: {}, parentEnv: { PATH: "/bin" }, baseDir: "/" };
    const linux = planIsolation({ ...base, isolation: iso({ allowed_cwd: root, os_sandbox: "required" }), platform: "linux", findSandbox: () => "/usr/bin/bwrap" });
    expect(linux).toMatchObject({ sandbox: "bwrap", command: "/usr/bin/bwrap", degraded: false });
    expect(linux.args).toContain("--unshare-net");
    const macPlan = () => planIsolation({ ...base, isolation: iso({ allowed_cwd: root, os_sandbox: "auto", allow_network: true }), platform: "darwin", findSandbox: () => "/usr/bin/sandbox-exec" });
    if (process.platform === "win32") expect(macPlan).toThrow(IsolationError); // a C:\ path is not a Seatbelt path
    else expect(macPlan()).toMatchObject({ sandbox: "sandbox-exec", command: "/usr/bin/sandbox-exec" });
    expect(() => planIsolation({ ...base, isolation: iso({ allowed_cwd: root, os_sandbox: "required" }), platform: "linux", findSandbox: () => undefined })).toThrow(/OS_SANDBOX_UNAVAILABLE/);
    expect(() => planIsolation({ ...base, isolation: iso({ allowed_cwd: root, os_sandbox: "required" }), platform: "win32" })).toThrow(/OS_SANDBOX_UNAVAILABLE/);
    const degraded = planIsolation({ ...base, isolation: iso({ allowed_cwd: root, os_sandbox: "auto", env_mode: "strict" }), platform: "win32" });
    expect(degraded).toMatchObject({ sandbox: "none", degraded: true, envMode: "strict", command: "node" });
    expect(degraded.degradedReason).toMatch(/win32/);
  });
});

describe("gatezero run audits isolation (signed audit events)", () => {
  function io(env: Record<string, string>): CliIO & { err: () => string } {
    let err = "";
    return { stdout: { write: () => true }, stderr: { write: (s: string) => (err += s) }, env, err: () => err };
  }

  it("os_sandbox required without a sandbox refuses to start and audits isolation_violation", async () => {
    const dir = await tempDir();
    const audit = join(dir, "audit.jsonl");
    const policy = join(dir, "policy.yaml");
    await writeFile(
      policy,
      `version: 1\nname: iso\ndefault: deny\nservers:\n  s:\n    command: node\n    isolation: { allowed_cwd: ${JSON.stringify(dir)}, os_sandbox: required }\nrules: []\naudit: { sink: file, path: ${JSON.stringify(audit)}, hash_chain: true }\n`,
    );
    const out = io({ PATH: "" });
    const code = await main(["run", "--policy", policy, "--server", "s"], out);
    if (process.platform === "linux" || process.platform === "darwin") {
      // A real sandbox binary may exist here; this case is covered by the planIsolation unit test.
      if (code !== 1) return;
    }
    expect(code).toBe(1);
    expect(out.err()).toMatch(/OS_SANDBOX_UNAVAILABLE/);
    const entries = (await readFile(audit, "utf8")).trim().split("\n").map((l) => JSON.parse(l) as AuditEntry);
    expect(entries.at(-1)).toMatchObject({ eventType: "isolation_violation", effect: "deny", isolation: { osSandbox: "required", code: "OS_SANDBOX_UNAVAILABLE" } });
  }, 60_000);

  it("os_sandbox auto: the server starts; isolation_degraded / process_isolation_applied are signed audit entries", async () => {
    const dir = await tempDir();
    const audit = join(dir, "audit.jsonl");
    const policy = join(dir, "policy.yaml");
    const keys = generateSigningKeyPair();
    await writeFile(join(dir, "k.pem"), keys.privateKeyPem);
    await writeFile(
      policy,
      `version: 1
name: iso
default: deny
servers:
  s:
    command: ${JSON.stringify(process.execPath)}
    args: ${JSON.stringify(["--import", TSX, FIXTURE])}
    isolation: { env_mode: strict, allowed_cwd: ${JSON.stringify(dir)}, os_sandbox: auto, max_output_bytes: 65536, call_timeout_ms: 30000 }
rules:
  - { id: env, effect: allow, server: s, tools: [env_keys], reason: ok }
audit: { sink: file, path: ${JSON.stringify(audit)}, hash_chain: true }
`,
    );
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ["--import", "tsx", CLI_PATH, "run", "--policy", policy, "--server", "s", "--signing-key-file", join(dir, "k.pem")],
      env: { ...process.env, GITHUB_TOKEN: HOST_SECRET } as Record<string, string>,
      cwd: REPO_ROOT,
      stderr: "pipe",
    });
    const client = new Client({ name: "iso", version: "1" }, { capabilities: {} });
    try {
      await client.connect(transport);
      const result = (await client.callTool({ name: "env_keys", arguments: {} })) as CallToolResult;
      expect(text(result)).not.toMatch(/GITHUB_TOKEN/);
    } finally {
      await client.close();
    }
    const entries = (await readFile(audit, "utf8")).trim().split("\n").map((l) => JSON.parse(l) as AuditEntry);
    const types = entries.map((e) => e.eventType);
    const sandboxed = process.platform === "linux" || process.platform === "darwin" ? entries.find((e) => e.eventType === "process_isolation_applied")?.isolation?.sandbox !== "none" : false;
    if (!sandboxed) expect(types).toContain("isolation_degraded");
    expect(types).toContain("process_isolation_applied");
    expect(entries.find((e) => e.eventType === "process_isolation_applied")).toMatchObject({ isolation: { envMode: "strict", osSandbox: "auto", cwdConfined: true, maxOutputBytes: 65536, callTimeoutMs: 30000 } });
    expect(entries.every((e) => e.signature !== undefined)).toBe(true);
    expect(await verifyAuditLog(audit, { publicKeyPem: keys.publicKeyPem, requireSignatures: true })).toMatchObject({ valid: true });
  }, 60_000);
});
