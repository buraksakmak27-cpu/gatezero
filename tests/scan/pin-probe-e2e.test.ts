/**
 * End-to-end: `scan --probe`, `gatezero pin` and a rug-pull blocked by the
 * real `gatezero run` process, against a real (fixture) MCP server over stdio.
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it } from "vitest";
import type { AuditEntry } from "../../src/audit/index.js";
import { main, type CliIO } from "../../src/cli.js";
import { loadPolicyFromFile, toolSchemaDigest } from "../../src/policy/index.js";
import { runScan } from "../../src/scan/index.js";
import { DEFAULT_DESCRIPTION, SCHEMA } from "../fixtures/pinning-mcp-server.js";
import { CLI_PATH, REPO_ROOT } from "../proxy/harness.js";

const FIXTURE = join(REPO_ROOT, "tests", "fixtures", "pinning-mcp-server.ts");
const fixtureArgs = (...extra: string[]): string[] => ["--import", "tsx", FIXTURE, ...extra];
const GET_REPO_DIGEST = toolSchemaDigest({ name: "get_repo", description: DEFAULT_DESCRIPTION, inputSchema: SCHEMA });

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })));
});
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-pin-"));
  dirs.push(dir);
  return dir;
}

function captureIO(): CliIO & { out: () => string; err: () => string } {
  let out = "";
  let err = "";
  return { stdout: { write: (s: string) => (out += s) }, stderr: { write: (s: string) => (err += s) }, env: { ...process.env } as Record<string, string>, out: () => out, err: () => err };
}

describe("scan --probe", () => {
  it("lists tools, prints exact pins and flags a poisoned tool (no tool is called)", async () => {
    const dir = await tempDir();
    const config = join(dir, "mcp.json");
    await writeFile(config, JSON.stringify({ mcpServers: { fixture: { command: process.execPath, args: fixtureArgs("--poison") } } }));
    const { report } = await runScan({ cwd: dir, home: dir, platform: "linux" }, { configs: [config], probe: true, probeTimeoutMs: 30_000 });
    expect(report.probes).toHaveLength(1);
    const probe = report.probes?.[0];
    expect(probe?.ok).toBe(true);
    expect(probe?.tools.find((t) => t.name === "get_repo")?.digest).toBe(GET_REPO_DIGEST);
    expect(probe?.tools.find((t) => t.name === "add")?.poisoning.length).toBeGreaterThan(0);
    const poisoned = report.findings.find((f) => f.code === "TOOL_POISONING_DETECTED");
    expect(poisoned).toMatchObject({ severity: "CRITICAL", servers: ["fixture"] });
    expect(poisoned?.message).toMatch(/"add"/);
  }, 60_000);

  it("a server that cannot start is reported, not fatal", async () => {
    const dir = await tempDir();
    const config = join(dir, "mcp.json");
    await writeFile(config, JSON.stringify({ mcpServers: { broken: { command: process.execPath, args: ["-e", "process.exit(3)"] } } }));
    const { report } = await runScan({ cwd: dir, home: dir, platform: "linux" }, { configs: [config], probe: true, probeTimeoutMs: 10_000 });
    expect(report.findings.map((f) => f.code)).toContain("PROBE_FAILED");
  }, 30_000);
});

describe("gatezero pin", () => {
  it("prints a schema_pins snippet for a command", async () => {
    const io = captureIO();
    expect(await main(["pin", "--server", "fx", "--", process.execPath, ...fixtureArgs()], io)).toBe(0);
    expect(io.out()).toContain(`get_repo: ${GET_REPO_DIGEST}`);
    expect(io.out()).toMatch(/schema_pinning:\n\s+mode: enforce/);
  }, 60_000);

  it("refuses to pin a poisoned tool and exits 1", async () => {
    const io = captureIO();
    expect(await main(["pin", "--server", "fx", "--", process.execPath, ...fixtureArgs("--poison")], io)).toBe(1);
    expect(io.err()).toMatch(/TOOL_POISONING_DETECTED in "add"/);
    expect(io.out()).toContain("get_repo:");
    expect(io.out()).not.toMatch(/\badd:/);
  }, 60_000);

  it("--update pins into the policy; `gatezero run` then blocks a rug-pulled tool", async () => {
    const dir = await tempDir();
    const policyPath = join(dir, "policy.yaml");
    const auditPath = join(dir, "audit.jsonl");
    const policy = (description: string): string => `version: 1
name: pin-e2e
default: deny
# a comment that --update must keep
servers:
  fx:
    command: ${JSON.stringify(process.execPath)}
    args: ${JSON.stringify(fixtureArgs("--description", description))}
rules:
  - { id: allow-all, effect: allow, server: fx, tools: [get_repo, add], reason: ok }
audit:
  sink: file
  path: ${JSON.stringify(auditPath)}
  hash_chain: true
`;
    await writeFile(policyPath, policy(DEFAULT_DESCRIPTION));
    const io = captureIO();
    expect(await main(["pin", "--policy", policyPath, "--server", "fx", "--update"], io)).toBe(0);
    const updated = await readFile(policyPath, "utf8");
    expect(updated).toContain("# a comment that --update must keep");
    const loaded = await loadPolicyFromFile(policyPath);
    expect(loaded.ok).toBe(true);
    if (!loaded.ok) return;
    expect(loaded.value.policy.servers["fx"]?.schema_pins?.["get_repo"]).toBe(GET_REPO_DIGEST);
    expect(loaded.value.policy.schema_pinning?.mode).toBe("enforce");

    // Rug-pull: the server now serves a different description (one extra byte).
    await writeFile(policyPath, updated.replace(JSON.stringify(DEFAULT_DESCRIPTION), JSON.stringify(`${DEFAULT_DESCRIPTION}.`)));

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ["--import", "tsx", CLI_PATH, "run", "--policy", policyPath, "--server", "fx", "--approval-token-env", "GZ_PIN_TOKEN"],
      env: { GZ_PIN_TOKEN: "pin-e2e-token-".padEnd(48, "x") },
      cwd: REPO_ROOT,
      stderr: "pipe",
    });
    let stderr = "";
    transport.stderr?.on("data", (c: Buffer) => (stderr += c.toString("utf8")));
    const client = new Client({ name: "pin-e2e", version: "1.0.0" }, { capabilities: {} });
    try {
      await client.connect(transport);
      const listed = await client.listTools();
      expect(listed.tools.map((t) => t.name)).toEqual(["add"]);
      const result = await client.request({ method: "tools/call", params: { name: "get_repo", arguments: { owner: "o" } } }, CallToolResultSchema);
      expect(result.isError).toBe(true);
      expect(JSON.stringify(result.content)).toMatch(/TOOL_SCHEMA_DRIFT/);
      expect(stderr).toMatch(/tool schema pinning: enforce \| 2 pinned tool/);
    } finally {
      await client.close();
    }
    const entries = (await readFile(auditPath, "utf8")).trim().split("\n").map((l) => JSON.parse(l) as AuditEntry);
    const integrity = entries.filter((e) => e.eventType === "tool_integrity");
    expect(integrity.length).toBe(2); // the listing + the blocked call
    expect(integrity.every((e) => e.reason.startsWith("TOOL_SCHEMA_DRIFT") && e.effect === "deny")).toBe(true);

    // The chain (with the new event type) verifies.
    const verifyIo = captureIO();
    expect(await main(["verify-audit", "--file", auditPath], verifyIo)).toBe(0);
  }, 90_000);
});
