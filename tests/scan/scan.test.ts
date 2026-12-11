/**
 * `gatezero scan`: discovery, the static checks, secret masking, JSON / strict
 * output and the non-destructive `--fix` generator, over synthetic configs.
 */
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { main, type CliIO } from "../../src/cli.js";
import { parsePolicy } from "../../src/policy/index.js";
import {
  detectArgSecrets,
  detectSecret,
  discoverConfigs,
  extractServers,
  generateFix,
  globalCandidates,
  launchSpec,
  parseJsonc,
  profileServer,
  runScan,
  type DiscoveryEnv,
  type McpServerEntry,
  type ScanReport,
} from "../../src/scan/index.js";

// Synthetic credentials (assembled at runtime; never real).
const OPENAI = `sk-proj-${"Ab3dEf6hIj".repeat(4)}`;
const GITHUB = `ghp_${"a1B2c3D4e5".repeat(4)}`;
const STRIPE = `sk_live_${"Zx9Yw8Vu7T".repeat(3)}`;
const SLACK = `xoxb-${"1234567890"}-${"abcdefABCDEF".repeat(2)}`;
const AWS = `AKIA${"ABCDEFGHIJKLMNOP"}`;
const PG_PASSWORD = "hunter2-Sup3rSecret!";
const ALL_SECRETS = [OPENAI, GITHUB, STRIPE, SLACK, AWS, PG_PASSWORD];

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-scan-"));
  dirs.push(dir);
  return dir;
}

/** An isolated environment: empty home, project dir as cwd. */
async function sandbox(): Promise<{ env: DiscoveryEnv; home: string; project: string }> {
  const root = await tempDir();
  const home = join(root, "home");
  const project = join(root, "project");
  await mkdir(home, { recursive: true });
  await mkdir(project, { recursive: true });
  return { home, project, env: { cwd: project, home, platform: "linux" } };
}

const RISKY = {
  mcpServers: {
    github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_PERSONAL_ACCESS_TOKEN: GITHUB } },
    fetch: { command: "uvx", args: ["mcp-server-fetch"] },
    filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me"] },
    postgres: { command: "npx", args: ["-y", "@modelcontextprotocol/server-postgres@0.6.2", `postgresql://admin:${PG_PASSWORD}@db.internal:5432/prod`] },
    stripe: { command: "npx", args: ["-y", "@stripe/mcp", "--tools=all", `--api-key=${STRIPE}`] },
    openai: { command: "node", args: ["server.js"], env: { OPENAI_API_KEY: OPENAI, LOG_LEVEL: "debug" } },
    slack: { command: "npx", args: ["-y", "@modelcontextprotocol/server-slack@2025.4.25"], env: { SLACK_BOT_TOKEN: SLACK, AWS_ACCESS_KEY_ID: AWS } },
  },
};

const CLEAN = {
  mcpServers: {
    memory: { command: "npx", args: ["-y", "@modelcontextprotocol/server-memory@0.6.3"] },
    time: { command: "uvx", args: ["mcp-server-time==0.6.2"], env: { TZ: "Europe/Istanbul", API_KEY: "${env:API_KEY}" } },
  },
};

async function writeJson(path: string, value: unknown): Promise<void> {
  await mkdir(join(path, ".."), { recursive: true });
  await writeFile(path, JSON.stringify(value, null, 2));
}

function captureIO(env: Record<string, string>): CliIO & { out: () => string; err: () => string } {
  let out = "";
  let err = "";
  return { stdout: { write: (s: string) => (out += s) }, stderr: { write: (s: string) => (err += s) }, env, out: () => out, err: () => err };
}

const codesOf = (report: ScanReport) => report.findings.map((f) => `${f.severity}:${f.code}:${f.servers.join("+")}`);

describe("discovery", () => {
  it("finds project configs (.mcp.json, .cursor, .vscode) and user-level configs", async () => {
    const { env, home, project } = await sandbox();
    await writeJson(join(project, ".mcp.json"), CLEAN);
    await writeJson(join(project, ".cursor", "mcp.json"), CLEAN);
    await mkdir(join(project, ".vscode"), { recursive: true });
    await writeFile(join(project, ".vscode", "mcp.json"), `{\n  // VS Code allows comments\n  "servers": { "time": { "command": "uvx", "args": ["mcp-server-time==0.6.2"], }, },\n}`);
    await writeJson(join(home, ".config", "Claude", "claude_desktop_config.json"), CLEAN);
    await writeJson(join(home, ".claude.json"), { mcpServers: {}, projects: { "/repo": { mcpServers: CLEAN.mcpServers } } });
    await writeJson(join(home, ".cursor", "mcp.json"), CLEAN);
    await writeJson(join(home, ".codeium", "windsurf", "mcp_config.json"), CLEAN);

    const configs = await discoverConfigs(env);
    expect(configs.map((c) => c.client)).toEqual([
      "Claude Code (project)",
      "Cursor (project)",
      "VS Code (project)",
      "Claude Desktop",
      "Claude Code",
      "Cursor",
      "Windsurf",
    ]);
    expect(configs.find((c) => c.client === "VS Code (project)")?.servers.map((s) => s.name)).toEqual(["time"]);
    expect(configs.find((c) => c.client === "Claude Code")?.servers[0]?.scope).toBe('projects["/repo"].mcpServers');
  });

  it("uses the per-platform Claude Desktop location", () => {
    const home = "/h";
    expect(globalCandidates({ cwd: "/", home, platform: "darwin" })[0]?.path).toBe(join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"));
    expect(globalCandidates({ cwd: "/", home, platform: "win32", appData: "C:\\AppData" })[0]?.path).toBe(join("C:\\AppData", "Claude", "claude_desktop_config.json"));
    expect(globalCandidates({ cwd: "/", home, platform: "linux" })[0]?.path).toBe(join(home, ".config", "Claude", "claude_desktop_config.json"));
  });

  it("a path argument limits the scan to that file or directory", async () => {
    const { env, home, project } = await sandbox();
    await writeJson(join(home, ".cursor", "mcp.json"), RISKY);
    await writeJson(join(project, "custom.json"), CLEAN);
    expect((await discoverConfigs(env, { path: "custom.json" })).map((c) => c.path)).toEqual([join(project, "custom.json")]);
    await expect(discoverConfigs(env, { configs: ["missing.json"] })).rejects.toThrow(/cannot read/);
  });

  it("reports unparseable files instead of crashing", async () => {
    const { env, project } = await sandbox();
    await writeFile(join(project, ".mcp.json"), "{ not json");
    const { report } = await runScan(env);
    expect(codesOf(report)).toEqual(["MEDIUM:INVALID_CONFIG:"]);
  });

  it("parses JSONC without touching // inside strings", () => {
    expect(parseJsonc('{"u": "https://x.y/z", /* c */ "a": [1,2,],}')).toEqual({ u: "https://x.y/z", a: [1, 2] });
    expect(extractServers({ mcp: { servers: { a: { url: "https://m.example.com/mcp" } } } })[0]?.url).toBe("https://m.example.com/mcp");
  });
});

describe("static checks", () => {
  it("flags the risky config with every check, and never prints a secret", async () => {
    const { env, project } = await sandbox();
    await writeJson(join(project, ".mcp.json"), RISKY);
    const { report } = await runScan(env);
    const codes = codesOf(report);

    // 1. Plaintext secrets (CRITICAL), masked.
    const secrets = report.findings.filter((f) => f.code === "PLAINTEXT_SECRET_IN_CONFIG");
    expect(secrets.map((f) => f.message)).toEqual(
      expect.arrayContaining([
        expect.stringMatching(/env\.GITHUB_PERSONAL_ACCESS_TOKEN .*GitHub token \(ghp_\*\*\*\)/),
        expect.stringMatching(/args\[2\] .*database URI.*\(postgresql:\/\/\[REDACTED\]\)/),
        expect.stringMatching(/args\[3\] .*Stripe secret key \(sk_live_\*\*\*\)/),
        expect.stringMatching(/env\.OPENAI_API_KEY .*OpenAI API key \(sk-\*\*\*\)/),
        expect.stringMatching(/env\.SLACK_BOT_TOKEN .*Slack token \(xoxb-\*\*\*\)/),
        expect.stringMatching(/env\.AWS_ACCESS_KEY_ID .*AWS access key \(AKIA\*\*\*\)/),
      ]),
    );
    expect(secrets.every((f) => f.severity === "CRITICAL")).toBe(true);
    expect(secrets.some((f) => f.message.includes("LOG_LEVEL"))).toBe(false);

    // 2. Unpinned supply chain (HIGH) for unversioned npx / uvx only.
    expect(codes).toEqual(expect.arrayContaining(["HIGH:UNPINNED_SUPPLY_CHAIN:github", "HIGH:UNPINNED_SUPPLY_CHAIN:fetch", "HIGH:UNPINNED_SUPPLY_CHAIN:filesystem", "HIGH:UNPINNED_SUPPLY_CHAIN:stripe"]));
    expect(codes).not.toContain("HIGH:UNPINNED_SUPPLY_CHAIN:postgres");
    expect(codes).toContain("MEDIUM:UNPINNED_SUPPLY_CHAIN:postgres");

    // 3. Lethal taint combo (CRITICAL): untrusted fetch/github/slack + privileged filesystem/postgres/stripe.
    const combos = report.findings.filter((f) => f.code === "LETHAL_TAINT_COMBO");
    expect(combos.length).toBeGreaterThanOrEqual(3);
    expect(combos.every((f) => f.severity === "CRITICAL")).toBe(true);
    const sinks = combos.map((f) => f.servers.at(-1));
    expect(sinks).toEqual(expect.arrayContaining(["filesystem", "postgres", "stripe"]));

    // 4. Unbounded privileged tools (HIGH).
    expect(codes).toEqual(
      expect.arrayContaining(["HIGH:UNBOUNDED_PRIVILEGED_TOOL:filesystem", "HIGH:UNBOUNDED_PRIVILEGED_TOOL:postgres", "HIGH:UNBOUNDED_PRIVILEGED_TOOL:stripe"]),
    );
    expect(report.findings.find((f) => f.code === "UNBOUNDED_PRIVILEGED_TOOL" && f.servers[0] === "stripe")?.message).toMatch(/spend mandate/);

    // Sorted by severity; no raw secret anywhere in the report.
    const severities = report.findings.map((f) => f.severity);
    expect(severities).toEqual([...severities].sort((a, b) => ["CRITICAL", "HIGH", "MEDIUM"].indexOf(a) - ["CRITICAL", "HIGH", "MEDIUM"].indexOf(b)));
    const serialized = JSON.stringify(report);
    for (const secret of ALL_SECRETS) expect(serialized).not.toContain(secret);
  });

  it("a clean, pinned config has no CRITICAL or HIGH findings", async () => {
    const { env, project } = await sandbox();
    await writeJson(join(project, ".mcp.json"), CLEAN);
    const { report } = await runScan(env);
    expect(report.summary.CRITICAL).toBe(0);
    expect(report.summary.HIGH).toBe(0);
    expect(report.findings.every((f) => f.code === "UNPINNED_SUPPLY_CHAIN" && f.severity === "MEDIUM")).toBe(true);
  });

  it("servers wrapped by `gatezero run` are not flagged as unbounded or as taint sinks", async () => {
    const { env, project } = await sandbox();
    await writeJson(join(project, ".mcp.json"), {
      mcpServers: {
        fetch: { command: "uvx", args: ["mcp-server-fetch==2025.4.7"] },
        filesystem: { command: "npx", args: ["-y", "gatezero-core@0.2.1", "run", "--policy", "/p/gatezero-policy.yaml", "--server", "filesystem"] },
      },
    });
    const { report } = await runScan(env);
    expect(codesOf(report)).toEqual(["MEDIUM:UNPINNED_SUPPLY_CHAIN:fetch"]);
  });

  it("a single server that reads untrusted content and writes (github) is a taint combo", async () => {
    const { env, project } = await sandbox();
    await writeJson(join(project, ".mcp.json"), { mcpServers: { gh: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github@2025.4.8"] } } });
    const { report } = await runScan(env);
    expect(codesOf(report)).toContain("CRITICAL:LETHAL_TAINT_COMBO:gh");
  });

  it.each<[string[], string, boolean]>([
    [["npx", "-y", "@scope/pkg"], "@scope/pkg", false],
    [["npx", "-y", "@scope/pkg@latest"], "@scope/pkg@latest", false],
    [["npx", "-y", "@scope/pkg@^1.2.0"], "@scope/pkg@^1.2.0", false],
    [["npx", "-y", "@scope/pkg@1.2.3"], "@scope/pkg@1.2.3", true],
    [["npx", "--yes", "--registry", "https://r", "pkg@1.0.0-beta.1"], "pkg@1.0.0-beta.1", true],
    [["npx", "-y", "-p", "pkg@1.2.3", "bin"], "pkg@1.2.3", true],
    [["cmd", "/c", "npx", "-y", "pkg"], "pkg", false],
    [["uvx", "mcp-server-fetch"], "mcp-server-fetch", false],
    [["uvx", "mcp-server-fetch==2025.4.7"], "mcp-server-fetch==2025.4.7", true],
    [["uvx", "--from", "pkg==1.2", "cmd"], "pkg==1.2", true],
    [["pnpm", "dlx", "pkg"], "pkg", false],
    [["docker", "run", "-i", "--rm", "-e", "X", "mcp/github"], "mcp/github", false],
    [["docker", "run", "-i", "mcp/github@sha256:abc"], "mcp/github@sha256:abc", true],
  ])("launchSpec %j", ([command, ...args], pkg, pinned) => {
    const spec = launchSpec({ name: "s", scope: "mcpServers", command, args, env: {}, headers: {} });
    expect(spec.pkg).toBe(pkg);
    expect(spec.pinned).toBe(pinned);
  });

  it("classifies servers by name and package", () => {
    const entry = (name: string, args: string[]): McpServerEntry => ({ name, scope: "", command: "npx", args, env: {}, headers: {} });
    expect(profileServer(entry("x", ["-y", "@playwright/mcp"])).untrusted).toEqual(["playwright"]);
    expect(profileServer(entry("my-db", ["-y", "@modelcontextprotocol/server-postgres"])).unboundedCategory).toBe("database");
    expect(profileServer(entry("notes", ["-y", "@modelcontextprotocol/server-memory"]))).toMatchObject({ untrusted: [], privileged: [] });
    expect(profileServer({ ...entry("helper", []), command: "cmd", args: ["/c", "npx", "-y", "some-tool@1.0.0"] }).unboundedCategory).toBeUndefined();
  });

  it("secret detection ignores placeholders and references", () => {
    for (const v of ["${GITHUB_TOKEN}", "$TOKEN", "%TOKEN%", "<your-token>", "your-api-key-here", "${input:token}", "op://vault/item/field", "xxxxxxxxxxxx", "changeme"]) {
      expect(detectSecret(v, "API_TOKEN")).toBeNull();
    }
    expect(detectSecret("a-real-looking-value-123456", "API_TOKEN")).toEqual({ kind: "literal value in API_TOKEN", masked: "[REDACTED]" });
    expect(detectSecret("Bearer abcdefghijklmnopqrstuvwx", "Authorization")?.masked).toBe("Bearer [REDACTED]");
    expect(detectArgSecrets(["--token", "s3cr3t-value-123456"])).toEqual([{ kind: "literal value for --token", masked: "[REDACTED]", index: 1 }]);
    expect(detectArgSecrets(["postgresql://user:${PGPASS}@host/db"])).toEqual([]);
  });
});

describe("gatezero scan CLI", () => {
  async function cli(args: string[], setup: (project: string, home: string) => Promise<void>) {
    const { project, home } = await sandbox();
    await setup(project, home);
    const io = captureIO({ HOME: home, USERPROFILE: home, APPDATA: join(home, "AppData"), NO_COLOR: "1" });
    const cwd = process.cwd();
    process.chdir(project);
    try {
      const code = await main(["scan", ...args], io);
      return { code, io, project, home };
    } finally {
      process.chdir(cwd);
    }
  }

  it("--help prints usage", async () => {
    const io = captureIO({});
    expect(await main(["scan", "--help"], io)).toBe(0);
    expect(io.out()).toMatch(/read-only security scanner/);
    expect(io.out()).toMatch(/--probe/);
  });

  it("renders a report with masked secrets and the --fix footer; exit 0 without --strict", async () => {
    const { code, io } = await cli([], (p) => writeJson(join(p, ".mcp.json"), RISKY));
    expect(code).toBe(0);
    const out = io.out();
    expect(out).toMatch(/CRITICAL\s+PLAINTEXT_SECRET_IN_CONFIG/);
    expect(out).toMatch(/LETHAL_TAINT_COMBO/);
    expect(out).toMatch(/Summary: .*CRITICAL/);
    expect(out).toContain('Run "npx gatezero-core scan --fix" to generate a fail-closed policy');
    for (const secret of ALL_SECRETS) expect(out).not.toContain(secret);
  });

  it("--strict exits 1 on CRITICAL/HIGH and 0 on a clean config", async () => {
    expect((await cli(["--strict"], (p) => writeJson(join(p, ".mcp.json"), RISKY))).code).toBe(1);
    expect((await cli(["--strict"], (p) => writeJson(join(p, ".mcp.json"), CLEAN))).code).toBe(0);
  });

  it("--json emits a machine-readable report without secrets", async () => {
    const { code, io } = await cli(["--json"], (p) => writeJson(join(p, ".mcp.json"), RISKY));
    expect(code).toBe(0);
    const report = JSON.parse(io.out()) as ScanReport;
    expect(report.version).toBe("0.2.1");
    expect(report.summary.CRITICAL).toBeGreaterThan(0);
    expect(report.summary.servers).toBe(7);
    expect(report.findings[0]).toEqual(expect.objectContaining({ code: expect.any(String), severity: "CRITICAL", file: expect.any(String), message: expect.any(String), fix: expect.any(String) }));
    for (const secret of ALL_SECRETS) expect(io.out()).not.toContain(secret);
  });

  it("reports when no configs are found", async () => {
    const { code, io } = await cli([], async () => undefined);
    expect(code).toBe(0);
    expect(io.out()).toMatch(/No MCP client configs found/);
  });

  it("--fix writes a valid fail-closed policy + wrapper config, without secrets or touching the original", async () => {
    const original = JSON.stringify(RISKY, null, 2);
    const { code, io, project } = await cli(["--fix"], (p) => writeJson(join(p, ".mcp.json"), RISKY));
    expect(code).toBe(0);
    expect(await readFile(join(project, ".mcp.json"), "utf8")).toBe(original);
    expect((await readdir(project)).sort()).toEqual([".mcp.json", "gatezero-policy.yaml", "mcp.gatezero.json"]);

    const policyText = await readFile(join(project, "gatezero-policy.yaml"), "utf8");
    const wrapperText = await readFile(join(project, "mcp.gatezero.json"), "utf8");
    for (const secret of ALL_SECRETS) {
      expect(policyText).not.toContain(secret);
      expect(wrapperText).not.toContain(secret);
    }
    const parsed = parsePolicy(policyText);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const { policy } = parsed.value;
    expect(policy.default).toBe("deny");
    expect(policy.schema_pinning).toEqual({ mode: "enforce", detect_tool_poisoning: true, pins: {} });
    expect(policy.isolate_untrusted_flow).toBe(true);
    expect(Object.keys(policy.servers).sort()).toEqual(["fetch", "filesystem", "github", "openai", "postgres", "slack", "stripe"]);
    expect(policy.servers["github"]).toMatchObject({ credentials: { GITHUB_PERSONAL_ACCESS_TOKEN: { from: "env", key: "GITHUB_PERSONAL_ACCESS_TOKEN" } } });
    const postgres = policy.servers["postgres"];
    expect(postgres?.transport === "stdio" ? postgres.args : []).toContain("REDACTED-move-this-secret-into-a-credential");
    const fetchReads = policy.rules.find((r) => r.id === "fetch.allow-reads");
    expect(fetchReads).toMatchObject({ effect: "allow", untrusted_source: true, read_only: true });
    expect(policy.rules.find((r) => r.id === "filesystem.approve-writes")).toMatchObject({ effect: "require_approval", requires_trusted_context: true });
    expect(policy.rules.find((r) => r.id === "stripe.deny-destructive")?.effect).toBe("deny");

    const wrapper = JSON.parse(wrapperText) as { mcpServers: Record<string, { command: string; args: string[]; env?: Record<string, string> }> };
    expect(wrapper.mcpServers["github"]?.args).toEqual(["-y", "gatezero-core@0.2.1", "run", "--policy", join(project, "gatezero-policy.yaml"), "--server", "github"]);
    expect(wrapper.mcpServers["openai"]?.env).toEqual({ LOG_LEVEL: "debug" });
    expect(io.out()).toMatch(/Your original MCP configs were not modified/);

    // Scanning the generated wrapper: everything is behind GateZero now.
    const rescan = await runScan({ cwd: project, home: project, platform: "linux" }, { configs: [join(project, "mcp.gatezero.json")] });
    expect(rescan.report.summary.CRITICAL).toBe(0);
    expect(rescan.report.summary.HIGH).toBe(0);
  });

  it("--fix never overwrites existing output files (unless --force)", async () => {
    const { code, io, project } = await cli(["--fix"], async (p) => {
      await writeJson(join(p, ".mcp.json"), RISKY);
      await writeFile(join(p, "mcp.gatezero.json"), "mine");
    });
    expect(code).toBe(1);
    expect(io.out()).toMatch(/already exists; refusing to overwrite/);
    expect(await readFile(join(project, "mcp.gatezero.json"), "utf8")).toBe("mine");
    await expect(stat(join(project, "gatezero-policy.yaml"))).rejects.toThrow();
  });

  it("--fix --out-dir writes elsewhere", async () => {
    const out = await tempDir();
    const { code } = await cli(["--fix", "--out-dir", join(out, "gz")], (p) => writeJson(join(p, ".mcp.json"), CLEAN));
    expect(code).toBe(0);
    expect((await readdir(join(out, "gz"))).sort()).toEqual(["gatezero-policy.yaml", "mcp.gatezero.json"]);
  });

  it("rejects unknown flags", async () => {
    const io = captureIO({});
    expect(await main(["scan", "--nope"], io)).toBe(2);
  });
});

describe("generateFix", () => {
  it("uses probed tool names and pins when available", () => {
    const configs = [{ path: "/c.json", client: "x", servers: [{ name: "fs", scope: "mcpServers", command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0"], env: {}, headers: {} }] }];
    const digest = `sha256:${"c".repeat(64)}`;
    const fix = generateFix({
      configs,
      policyPath: "/p.yaml",
      probes: [{ file: "/c.json", server: "fs", ok: true, tools: [{ name: "read_file", digest, poisoning: [] }, { name: "write_file", digest, poisoning: [] }, { name: "delete_file", digest, poisoning: [] }] }],
      generatedAt: new Date(0),
    });
    const parsed = parsePolicy(fix.policyYaml);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const { policy } = parsed.value;
    expect(policy.servers["fs"]?.schema_pins).toEqual({ read_file: digest, write_file: digest, delete_file: digest });
    expect(policy.rules.find((r) => r.id === "fs.allow-reads")?.tools).toEqual(["read_file"]);
    expect(policy.rules.find((r) => r.id === "fs.approve-writes")?.tools).toEqual(["write_file"]);
    expect(policy.rules.find((r) => r.id === "fs.deny-destructive")?.tools).toContain("delete_file");
  });

  it("sanitizes server names into valid, unique policy ids", () => {
    const entry = (name: string): McpServerEntry => ({ name, scope: "", command: "node", args: ["s.js"], env: {}, headers: {} });
    const fix = generateFix({ configs: [{ path: "/a", client: "x", servers: [entry("my server!"), entry("__proto__"), entry("my server?")] }], policyPath: "/p.yaml" });
    expect(fix.servers.map((s) => s.id)).toEqual(["my-server-", "proto__", "my-server--2"]);
    expect(parsePolicy(fix.policyYaml).ok).toBe(true);
  });
});
