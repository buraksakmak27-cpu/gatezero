/**
 * End-to-end through the real `gatezero run` process: host-only GATEZERO_*
 * variables never reach the downstream stdio child, and credentials can come
 * from the encrypted vault or an ephemeral broker provider instead of the
 * MCP client config.
 */
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterEach, describe, expect, it } from "vitest";
import { Vault } from "../../src/broker/index.js";
import { CLI_PATH, MOCK_PATH, REPO_ROOT, startGateway, type MockEvent } from "../proxy/harness.js";

const HOST_SECRET = `host-only-secret-${"H7j8K9".repeat(4)}`;
const VAULT_SECRET = `vault-held-secret-${"V1b2N3".repeat(4)}`;
const PASSPHRASE = "zero standing secrets passphrase";

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })));
});

const sha = (v: string): string => createHash("sha256").update(v).digest("hex");

describe("zero standing env (real gatezero run)", () => {
  it("the downstream child never sees GATEZERO_SECRET_* or the vault passphrase", async () => {
    const gw = await startGateway({ extraEnv: { GATEZERO_SECRET_STRIPE: HOST_SECRET, GATEZERO_VAULT_PASSPHRASE: PASSPHRASE } });
    try {
      const startup = (await gw.mockEvents()).find((e) => e.event === "startup");
      expect(startup?.envKeys).toBeDefined();
      expect(startup?.envKeys?.some((k) => k.toUpperCase().startsWith("GATEZERO_"))).toBe(false);
      expect(startup?.envKeys).toContain("MOCK_API_TOKEN");
    } finally {
      await gw.close();
    }
  }, 60_000);

  it("injects a vault secret and an ephemeral broker secret into the child (and nothing else)", async () => {
    const dir = await mkdtemp(join(tmpdir(), "gatezero-zse-"));
    dirs.push(dir);
    const vaultPath = join(dir, "vault.enc");
    const vault = await Vault.openOrCreate(vaultPath, PASSPHRASE, { kdf: { N: 2 ** 10, r: 8, p: 1 } });
    vault.set("mock-token", VAULT_SECRET);
    await vault.save();

    const callsFile = join(dir, "calls.jsonl");
    const policyPath = join(dir, "policy.yaml");
    await writeFile(
      policyPath,
      `version: 1
name: zse
default: deny
broker:
  providers:
    payments:
      type: ephemeral_secret
      source: { from: host_env, name: STRIPE }
servers:
  mock:
    command: ${JSON.stringify(process.execPath)}
    args: ${JSON.stringify(["--import", "tsx", MOCK_PATH, "--calls-file", callsFile])}
    credentials:
      MOCK_API_TOKEN: { from: vault, name: mock-token }
      STRIPE_KEY: { from: broker, provider: payments }
rules:
  - { id: echo, effect: allow, server: mock, tools: [echo_env], reason: ok }
audit:
  sink: file
  path: ${JSON.stringify(join(dir, "audit.jsonl"))}
  hash_chain: true
`,
    );
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ["--import", "tsx", CLI_PATH, "run", "--policy", policyPath, "--server", "mock", "--approval-token-env", "GZ_ZSE_TOKEN"],
      env: { GZ_ZSE_TOKEN: "zse-approval-token-".padEnd(48, "q"), GATEZERO_VAULT_PATH: vaultPath, GATEZERO_VAULT_PASSPHRASE: PASSPHRASE, GATEZERO_SECRET_STRIPE: HOST_SECRET },
      cwd: REPO_ROOT,
      stderr: "pipe",
    });
    let stderr = "";
    transport.stderr?.on("data", (c: Buffer) => (stderr += c.toString("utf8")));
    const client = new Client({ name: "zse", version: "1.0.0" }, { capabilities: {} });
    try {
      await client.connect(transport);
      // The child echoes its env: GateZero must scrub both values before the agent sees them.
      const echoed = await client.callTool({ name: "echo_env", arguments: { name: "STRIPE_KEY" } });
      expect(JSON.stringify(echoed)).not.toContain(HOST_SECRET);
      expect(JSON.stringify(echoed)).toMatch(/REDACTED/);
    } finally {
      await client.close();
    }
    const events = (await readFile(callsFile, "utf8")).trim().split("\n").map((l) => JSON.parse(l) as MockEvent);
    const startup = events.find((e) => e.event === "startup");
    expect(startup?.credentialSha256).toBe(sha(VAULT_SECRET));
    expect(startup?.envKeys).toContain("STRIPE_KEY");
    expect(startup?.envKeys?.some((k) => k.toUpperCase().startsWith("GATEZERO_"))).toBe(false);
    expect(stderr).toMatch(/credential broker: payments \(ephemeral\)/);
    expect(stderr).not.toContain(HOST_SECRET);
    expect(stderr).not.toContain(VAULT_SECRET);
    const audit = await readFile(join(dir, "audit.jsonl"), "utf8");
    expect(audit).not.toContain(HOST_SECRET);
    expect(audit).not.toContain(VAULT_SECRET);
  }, 60_000);

  it("fails closed at startup when the vault passphrase is wrong", async () => {
    const dir = await mkdtemp(join(tmpdir(), "gatezero-zse-"));
    dirs.push(dir);
    const vaultPath = join(dir, "vault.enc");
    const vault = await Vault.openOrCreate(vaultPath, PASSPHRASE, { kdf: { N: 2 ** 10, r: 8, p: 1 } });
    vault.set("mock-token", VAULT_SECRET);
    await vault.save();
    const policyPath = join(dir, "policy.yaml");
    await writeFile(
      policyPath,
      `version: 1\nname: zse\ndefault: deny\nservers:\n  mock:\n    command: node\n    credentials:\n      MOCK_API_TOKEN: { from: vault, name: mock-token }\nrules: []\naudit: { sink: file, path: ${JSON.stringify(join(dir, "a.jsonl"))}, hash_chain: true }\n`,
    );
    const { main } = await import("../../src/cli.js");
    let err = "";
    const code = await main(["run", "--policy", policyPath, "--server", "mock"], {
      stdout: { write: () => true },
      stderr: { write: (s: string) => (err += s) },
      env: { GATEZERO_VAULT_PATH: vaultPath, GATEZERO_VAULT_PASSPHRASE: "the wrong passphrase" },
    });
    expect(code).toBe(1);
    expect(err).toMatch(/startup failed \(fail-closed\): vault: cannot decrypt/);
  }, 30_000);
});
