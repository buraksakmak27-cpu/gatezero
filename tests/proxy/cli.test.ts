import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ApprovalStore, startApprovalServer } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES } from "../../src/audit/index.js";
import { main, type CliIO } from "../../src/cli.js";
import { CLI_PATH, REPO_ROOT, policyYaml } from "./harness.js";

const TOKEN = "cli-test-token-".padEnd(48, "z");

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-cli-"));
  dirs.push(dir);
  return dir;
}
const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((c) => c()));
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

function captureIO(env: Record<string, string> = {}): CliIO & { out: () => string; err: () => string } {
  let out = "";
  let err = "";
  return {
    stdout: { write: (s: string) => (out += s) },
    stderr: { write: (s: string) => (err += s) },
    env,
    out: () => out,
    err: () => err,
  };
}

async function writePolicy(dir: string): Promise<string> {
  const path = join(dir, "policy.yaml");
  await writeFile(path, policyYaml({ mockArgs: ["unused.js"], auditPath: join(dir, "audit.jsonl") }));
  return path;
}

describe("gatezero run: fail-closed startup (exit 1, nothing on stdout)", () => {
  it.each<[string, (dir: string) => Promise<string[]>, Record<string, string>, RegExp]>([
    ["missing policy file", async (dir) => ["--policy", join(dir, "nope.yaml"), "--server", "mock"], {}, /Cannot read policy file/],
    [
      "invalid policy",
      async (dir) => {
        await writeFile(join(dir, "bad.yaml"), "version: 1\ndefault: allow\n");
        return ["--policy", join(dir, "bad.yaml"), "--server", "mock"];
      },
      {},
      /failed validation/,
    ],
    ["unknown server", async (dir) => ["--policy", await writePolicy(dir), "--server", "gitlab"], { GZ_TEST_MOCK_TOKEN: "x" }, /not defined/],
    ["missing credential env var", async (dir) => ["--policy", await writePolicy(dir), "--server", "mock"], {}, /GZ_TEST_MOCK_TOKEN is not set/],
    [
      "corrupted audit chain",
      async (dir) => {
        const policy = await writePolicy(dir);
        const logger = await AuditLogger.open({ path: join(dir, "audit.jsonl"), redaction: { keys: [], detectors: [...DETECTOR_NAMES] }, fsync: false });
        for (let i = 0; i < 3; i++) {
          await logger.log({ eventType: "decision", requestId: `r${i}`, server: "mock", tool: "t", policyHash: "h", reason: `entry ${i}`, arguments: {} });
        }
        const { readFile } = await import("node:fs/promises");
        const text = await readFile(join(dir, "audit.jsonl"), "utf8");
        await writeFile(join(dir, "audit.jsonl"), text.replace("entry 1", "entry X"));
        return ["--policy", policy, "--server", "mock"];
      },
      { GZ_TEST_MOCK_TOKEN: "x" },
      /audit log.*line 2/,
    ],
    [
      "approval token env missing",
      async (dir) => ["--policy", await writePolicy(dir), "--server", "mock", "--approval-token-env", "NOPE"],
      { GZ_TEST_MOCK_TOKEN: "x" },
      /NOPE is not set/,
    ],
    [
      "weak approval token",
      async (dir) => ["--policy", await writePolicy(dir), "--server", "mock", "--approval-token-env", "WEAK"],
      { GZ_TEST_MOCK_TOKEN: "x", WEAK: "short" },
      /at least 32/,
    ],
    [
      "plain-http webhook",
      async (dir) => ["--policy", await writePolicy(dir), "--server", "mock", "--webhook-url", "http://hooks.example.com"],
      { GZ_TEST_MOCK_TOKEN: "x" },
      /https/,
    ],
  ])("%s", async (_label, makeArgs, env, message) => {
    const io = captureIO(env);
    const code = await main(["run", ...(await makeArgs(await tempDir()))], io);
    expect(code).toBe(1);
    expect(io.err()).toMatch(message);
    expect(io.err()).toContain("fail-closed");
    expect(io.out()).toBe("");
  });

  it("the real binary exits 1 with stdout empty", () => {
    const result = spawnSync(process.execPath, ["--import", "tsx", CLI_PATH, "run", "--policy", "does-not-exist.yaml", "--server", "x"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(result.status).toBe(1);
    expect(result.stdout).toBe("");
    expect(result.stderr).toContain("startup failed (fail-closed)");
  }, 30_000);
});

describe("usage errors", () => {
  it.each([[[]], [["bogus"]], [["run"]], [["run", "--policy", "p.yaml", "--server", "s", "--approval-port", "99999"]], [["approve", "decide", "abc", "--allow", "--deny", "--approver", "a", "--url", "u"]]])(
    "exit 2 for %j",
    async (argv) => {
      const io = captureIO();
      expect(await main(argv, io)).toBe(2);
      expect(io.err()).toContain("Usage:");
    },
  );

  it("--version prints to stdout", async () => {
    const io = captureIO();
    expect(await main(["--version"], io)).toBe(0);
    expect(io.out()).toBe("0.3.1\n");
  });

  it("--help lists every subcommand, including a2a run and a2a pin", async () => {
    const io = captureIO();
    expect(await main(["--help"], io)).toBe(0);
    expect(io.out()).toContain("gatezero a2a run --policy");
    expect(io.out()).toContain("gatezero a2a pin <agent-url>");
    expect(io.out()).toContain("gatezero pin --policy");
    expect(io.err()).toBe("");
  });

  it.each([[["pin", "--help"]], [["pin", "-h"]], [["pin", "--server", "x", "--help"]]])("%j prints pin usage and exits 0 without an error", async (argv) => {
    const io = captureIO();
    expect(await main(argv, io)).toBe(0);
    expect(io.out()).toMatch(/^gatezero pin - /);
    expect(io.err()).toBe("");
  });

  it("pin: --help after -- belongs to the pinned command, not to pin", async () => {
    const io = captureIO();
    expect(await main(["pin", "--", "node", "--help"], io)).toBe(2); // --server is still required
    expect(io.out()).toBe("");
  });
});

describe("gatezero verify-audit", () => {
  async function makeLog(dir: string): Promise<string> {
    const path = join(dir, "audit.jsonl");
    const logger = await AuditLogger.open({ path, redaction: { keys: [], detectors: [] }, fsync: false });
    for (let i = 0; i < 3; i++) {
      await logger.log({ eventType: "decision", requestId: `r${i}`, server: "s", tool: "t", policyHash: "h", reason: `entry ${i}`, arguments: {} });
    }
    return path;
  }

  it("exit 0 with a summary for a valid log", async () => {
    const path = await makeLog(await tempDir());
    const io = captureIO();
    expect(await main(["verify-audit", "--file", path], io)).toBe(0);
    expect(io.out()).toMatch(/OK: audit log is valid[\s\S]*entries:\s+3/);
  });

  it("exit 1 naming the line for a tampered log", async () => {
    const path = await makeLog(await tempDir());
    const { readFile } = await import("node:fs/promises");
    await writeFile(path, (await readFile(path, "utf8")).replace("entry 1", "entry 9"));
    const io = captureIO();
    expect(await main(["verify-audit", "--file", path], io)).toBe(1);
    expect(io.out()).toMatch(/INVALID[\s\S]*line:\s+2/);
  });

  it("exit 1 for a missing file", async () => {
    const io = captureIO();
    expect(await main(["verify-audit", "--file", join(await tempDir(), "none.jsonl")], io)).toBe(1);
  });
});

describe("gatezero approve", () => {
  async function server() {
    const store = new ApprovalStore();
    const srv = await startApprovalServer({ store, token: TOKEN });
    cleanups.push(() => srv.close());
    const request = store.createRequest({
      server: "mock",
      tool: "create_issue",
      arguments: { title: "x", token: "raw-secret-value" },
      redactedArguments: { title: "x", token: "[REDACTED]" },
      ttlSeconds: 60,
      reason: "needs approval",
      ruleId: "approve-writes",
    });
    return { store, url: srv.url, id: request.approvalId };
  }

  it("list shows pending approvals with redacted arguments", async () => {
    const { url, id } = await server();
    const io = captureIO({ GATEZERO_APPROVAL_TOKEN: TOKEN });
    expect(await main(["approve", "list", "--url", url], io)).toBe(0);
    expect(io.out()).toContain(id);
    expect(io.out()).toContain("mock/create_issue");
    expect(io.out()).toContain("[REDACTED]");
    expect(io.out()).not.toContain("raw-secret-value");
  });

  it("decide --allow / --deny changes the request state", async () => {
    const { store, url, id } = await server();
    const io = captureIO({ MY_TOKEN: TOKEN });
    expect(await main(["approve", "decide", id, "--allow", "--approver", "alice", "--url", url, "--token-env", "MY_TOKEN", "--comment", "ok"], io)).toBe(0);
    expect(io.out()).toContain(`Approved ${id} as alice`);
    expect(store.get(id)?.status).toBe("approved");

    const again = captureIO({ MY_TOKEN: TOKEN });
    expect(await main(["approve", "decide", id, "--deny", "--approver", "bob", "--url", url, "--token-env", "MY_TOKEN"], again)).toBe(1);
    expect(again.err()).toContain("409");
  });

  it("fails cleanly with a wrong or missing token", async () => {
    const { url } = await server();
    const wrong = captureIO({ GATEZERO_APPROVAL_TOKEN: "w".repeat(40) });
    expect(await main(["approve", "list", "--url", url], wrong)).toBe(1);
    expect(wrong.err()).toContain("401");
    const missing = captureIO({});
    expect(await main(["approve", "list", "--url", url], missing)).toBe(1);
    expect(missing.err()).toContain("GATEZERO_APPROVAL_TOKEN is not set");
  });
});

describe("gatezero run --slack-webhook-env (fail-closed startup)", () => {
  it.each<[string, Record<string, string>, RegExp]>([
    ["env var not set", { GZ_TEST_MOCK_TOKEN: "x" }, /SLACK_URL \(Slack webhook URL\) is not set/],
    ["plain-http webhook", { GZ_TEST_MOCK_TOKEN: "x", SLACK_URL: "http://hooks.slack.com/services/T/B/SECRETPART" }, /https/],
  ])("%s -> exit 1", async (_label, env, message) => {
    const dir = await tempDir();
    const io = captureIO(env);
    const code = await main(["run", "--policy", await writePolicy(dir), "--server", "mock", "--slack-webhook-env", "SLACK_URL"], io);
    expect(code).toBe(1);
    expect(io.err()).toMatch(message);
    expect(io.err()).not.toContain("SECRETPART");
    expect(io.out()).toBe("");
  });
});

// ---------------------------------------------------------------------------
// v0.2: signing, checkpoints, proof bundles
// ---------------------------------------------------------------------------

describe("gatezero keygen", () => {
  it("writes the key pair, prints keyId + usage, and refuses to overwrite without --force", async () => {
    const { readFile: read, stat: statFile } = await import("node:fs/promises");
    const { loadPublicKey, signingKeyFromPem } = await import("../../src/audit/index.js");
    const dir = join(await tempDir(), "keys");
    const io = captureIO();
    expect(await main(["keygen", "--out-dir", dir], io)).toBe(0);
    const priv = await read(join(dir, "gatezero-signing.key"), "utf8");
    const pub = await read(join(dir, "gatezero-signing.pub"), "utf8");
    const keyId = signingKeyFromPem(priv).keyId;
    expect(loadPublicKey(pub).keyId).toBe(keyId);
    expect(io.out()).toContain(`keyId:       ${keyId}`);
    expect(io.out()).toContain("--signing-key-file");
    expect(io.out()).not.toContain(priv.split("\n")[1] ?? "never");
    if (process.platform !== "win32") expect((await statFile(join(dir, "gatezero-signing.key"))).mode & 0o777).toBe(0o600);

    const again = captureIO();
    expect(await main(["keygen", "--out-dir", dir], again)).toBe(1);
    expect(again.err()).toMatch(/already exists; refusing to overwrite/);
    expect(await read(join(dir, "gatezero-signing.key"), "utf8")).toBe(priv);

    expect(await main(["keygen", "--out-dir", dir, "--force"], captureIO())).toBe(0);
    expect(await read(join(dir, "gatezero-signing.key"), "utf8")).not.toBe(priv);
  });
});

describe("gatezero run: signing key flags (fail-closed)", () => {
  it.each<[string, (dir: string) => string[], Record<string, string>, RegExp]>([
    ["env var not set", () => ["--signing-key-env", "GZ_SIGNING"], {}, /GZ_SIGNING is not set/],
    ["invalid key in env", () => ["--signing-key-env", "GZ_SIGNING"], { GZ_SIGNING: "TOTALLY-SECRET-NOT-A-KEY" }, /not a valid unencrypted PEM/],
    ["missing key file", (dir) => ["--signing-key-file", join(dir, "nope.key")], {}, /cannot be read/],
  ])("%s -> exit 1, no key material in output", async (_l, flags, env, message) => {
    const dir = await tempDir();
    const io = captureIO({ GZ_TEST_MOCK_TOKEN: "x", ...env });
    const code = await main(["run", "--policy", await writePolicy(dir), "--server", "mock", ...flags(dir)], io);
    expect(code).toBe(1);
    expect(io.err()).toMatch(/startup failed \(fail-closed\)/);
    expect(io.err()).toMatch(message);
    expect(io.err()).not.toContain("TOTALLY-SECRET");
    expect(io.out()).toBe("");
  });

  it("both flags at once is a usage error (exit 2)", async () => {
    const dir = await tempDir();
    const io = captureIO({ GZ_TEST_MOCK_TOKEN: "x" });
    const code = await main(["run", "--policy", await writePolicy(dir), "--server", "mock", "--signing-key-env", "A", "--signing-key-file", "b"], io);
    expect(code).toBe(2);
  });

  it("an existing signed log cannot be continued without the key (no silent downgrade)", async () => {
    const { generateSigningKeyPair, signingKeyFromPem } = await import("../../src/audit/index.js");
    const dir = await tempDir();
    const key = signingKeyFromPem(generateSigningKeyPair().privateKeyPem);
    const logger = await AuditLogger.open({ path: join(dir, "audit.jsonl"), redaction: { keys: [], detectors: [...DETECTOR_NAMES] }, signer: key });
    await logger.log({ eventType: "decision", requestId: "r", server: "mock", tool: "t", policyHash: "p", reason: "x", arguments: {} });
    const io = captureIO({ GZ_TEST_MOCK_TOKEN: "x" });
    expect(await main(["run", "--policy", await writePolicy(dir), "--server", "mock"], io)).toBe(1);
    expect(io.err()).toMatch(/is signed .* no signing key is configured/);
  });
});

describe("verify-audit / checkpoint / export-proof / verify-proof", () => {
  async function signedSetup() {
    const { readFile: read, writeFile: write } = await import("node:fs/promises");
    const dir = await tempDir();
    const keys = join(dir, "keys");
    expect(await main(["keygen", "--out-dir", keys], captureIO())).toBe(0);
    const { loadSigningKey } = await import("../../src/audit/index.js");
    const signer = await loadSigningKey({ from: "file", key: join(keys, "gatezero-signing.key") });
    const log = join(dir, "audit.jsonl");
    const logger = await AuditLogger.open({ path: log, redaction: { keys: [], detectors: [...DETECTOR_NAMES] }, signer, fsync: false });
    for (let i = 1; i <= 5; i++) {
      await logger.log({ eventType: "decision", requestId: `r${i}`, server: "mock", tool: "t", policyHash: "p", effect: i === 3 ? "deny" : "allow", reason: "x", arguments: {} });
    }
    return { dir, log, priv: join(keys, "gatezero-signing.key"), pub: join(keys, "gatezero-signing.pub"), keyId: signer.keyId, read, write };
  }

  it("verify-audit --public-key --require-signatures reports verified signatures", async () => {
    const s = await signedSetup();
    const io = captureIO();
    expect(await main(["verify-audit", "--file", s.log, "--public-key", s.pub, "--require-signatures"], io)).toBe(0);
    expect(io.out()).toMatch(new RegExp(`signatures: verified \\(Ed25519 key ${s.keyId}\\)`));
    const noKey = captureIO();
    expect(await main(["verify-audit", "--file", s.log], noKey)).toBe(0);
    expect(noKey.out()).toMatch(/present but NOT verified/);
  });

  it("--require-signatures without --public-key is a usage error", async () => {
    const s = await signedSetup();
    expect(await main(["verify-audit", "--file", s.log, "--require-signatures"], captureIO())).toBe(2);
  });

  it("checkpoint -> truncation -> verify-audit --checkpoint fails with the exact line", async () => {
    const s = await signedSetup();
    const cp = join(s.dir, "checkpoint.json");
    expect(await main(["checkpoint", "--file", s.log, "--signing-key-file", s.priv, "--out", cp], captureIO())).toBe(0);
    const ok = captureIO();
    expect(await main(["verify-audit", "--file", s.log, "--public-key", s.pub, "--checkpoint", cp], ok)).toBe(0);
    expect(ok.out()).toMatch(/checkpoint: signed checkpoint at seq 5 matches/);

    const lines = (await s.read(s.log, "utf8")).split("\n").slice(0, -1);
    await s.write(s.log, lines.slice(0, 3).map((l) => `${l}\n`).join(""));
    const bad = captureIO();
    expect(await main(["verify-audit", "--file", s.log, "--public-key", s.pub, "--checkpoint", cp], bad)).toBe(1);
    expect(bad.out()).toMatch(/line:\s+4[\s\S]*newest entries were removed/);
  });

  it("checkpoint refuses an unsigned or tampered log", async () => {
    const s = await signedSetup();
    const text = await s.read(s.log, "utf8");
    await s.write(s.log, text.replace('"effect":"deny"', '"effect":"allow"'));
    const io = captureIO();
    expect(await main(["checkpoint", "--file", s.log, "--signing-key-file", s.priv], io)).toBe(1);
    expect(io.err()).toMatch(/refusing to checkpoint: line 3/);
  });

  it("export-proof + verify-proof round trip; one tampered byte -> INVALID; wrong pinned key -> INVALID", async () => {
    const s = await signedSetup();
    const out = join(s.dir, "proof.json");
    const exp = captureIO();
    expect(await main(["export-proof", "--file", s.log, "--out", out, "--public-key", s.pub], exp)).toBe(0);
    expect(exp.out()).toMatch(/decisions:\s+allow 4, deny 1, require_approval 0/);
    expect(exp.out()).toMatch(/signatures: verified/);

    const ok = captureIO();
    expect(await main(["verify-proof", "--bundle", out, "--public-key", s.pub], ok)).toBe(0);
    expect(ok.out()).toMatch(/trust:\s+pinned/);

    const other = join(s.dir, "other");
    expect(await main(["keygen", "--out-dir", other], captureIO())).toBe(0);
    const wrong = captureIO();
    expect(await main(["verify-proof", "--bundle", out, "--public-key", join(other, "gatezero-signing.pub")], wrong)).toBe(1);
    expect(wrong.out()).toMatch(/not the trusted key/);

    const bytes = await s.read(out, "utf8");
    await s.write(out, bytes.replace('"effect":"deny"', '"effect":"allo"'));
    const tampered = captureIO();
    expect(await main(["verify-proof", "--bundle", out], tampered)).toBe(1);
    expect(tampered.out()).toMatch(/INVALID/);
  });

  it("export-proof refuses a tampered log (exit 1, nothing written)", async () => {
    const s = await signedSetup();
    const text = await s.read(s.log, "utf8");
    await s.write(s.log, text.replace('"effect":"deny"', '"effect":"allow"'));
    const out = join(s.dir, "proof.json");
    const io = captureIO();
    expect(await main(["export-proof", "--file", s.log, "--out", out, "--public-key", s.pub], io)).toBe(1);
    expect(io.err()).toMatch(/Refusing to export/);
    await expect(s.read(out, "utf8")).rejects.toThrow();
  });
});

// ---------------------------------------------------------------------------
// v0.2: delegation (token mint / delegate / verify, run --delegation-root-key)
// ---------------------------------------------------------------------------

describe("gatezero token mint / delegate / verify", () => {
  async function keys(dir: string, name: string): Promise<{ key: string; pub: string }> {
    expect(await main(["keygen", "--out-dir", join(dir, name)], captureIO())).toBe(0);
    return { key: join(dir, name, "gatezero-signing.key"), pub: join(dir, name, "gatezero-signing.pub") };
  }

  async function chainSetup() {
    const dir = await tempDir();
    const root = await keys(dir, "root");
    const planner = await keys(dir, "planner");
    const coder = await keys(dir, "coder");
    const rootChain = join(dir, "root-chain.json");
    const chain = join(dir, "chain.json");
    const mint = captureIO();
    expect(
      await main(
        ["token", "mint", "--signing-key", root.key, "--principal", "user:alice", "--subject", "planner-agent", "--subject-key", planner.pub,
          "--servers", "github", "--tools", "get_*,create_issue", "--ttl", "3600", "--max-depth", "2", "--out", rootChain],
        mint,
      ),
    ).toBe(0);
    expect(mint.err()).toMatch(/user:alice -> planner-agent/);
    const delegate = captureIO();
    expect(
      await main(
        ["token", "delegate", "--chain", rootChain, "--signing-key", planner.key, "--subject", "coder-agent", "--subject-key", coder.pub,
          "--servers", "github", "--tools", "get_*", "--ttl", "600", "--out", chain],
        delegate,
      ),
    ).toBe(0);
    expect(delegate.err()).toMatch(/user:alice -> planner-agent -> coder-agent/);
    return { dir, root, planner, coder, rootChain, chain };
  }

  it("mint -> delegate -> verify round trip", async () => {
    const s = await chainSetup();
    const io = captureIO();
    expect(await main(["token", "verify", "--chain", s.chain, "--delegation-root-key", s.root.pub, "--server", "github", "--tool", "get_repo"], io)).toBe(0);
    expect(io.out()).toMatch(/chain:\s+user:alice -> planner-agent -> coder-agent/);
    expect(io.out()).toMatch(/depth:\s+1/);
  });

  it("verify reports SCOPE_DENIED / UNTRUSTED_ROOT with exit 1", async () => {
    const s = await chainSetup();
    const scope = captureIO();
    expect(await main(["token", "verify", "--chain", s.chain, "--delegation-root-key", s.root.pub, "--server", "github", "--tool", "create_issue"], scope)).toBe(1);
    expect(scope.out()).toMatch(/INVALID: SCOPE_DENIED at token 1/);
    const untrusted = captureIO();
    expect(await main(["token", "verify", "--chain", s.chain, "--delegation-root-key", s.planner.pub, "--server", "github", "--tool", "get_repo"], untrusted)).toBe(1);
    expect(untrusted.out()).toMatch(/UNTRUSTED_ROOT/);
  });

  it("delegate refuses to widen scope or use the wrong key (exit 1)", async () => {
    const s = await chainSetup();
    const wide = captureIO();
    expect(
      await main(["token", "delegate", "--chain", s.rootChain, "--signing-key", s.planner.key, "--subject", "coder-agent", "--subject-key", s.coder.pub, "--servers", "github", "--tools", "delete_*"], wide),
    ).toBe(1);
    expect(wide.err()).toMatch(/PRIVILEGE_ESCALATION/);
    const wrongKey = captureIO();
    expect(
      await main(["token", "delegate", "--chain", s.rootChain, "--signing-key", s.coder.key, "--subject", "x", "--subject-key", s.coder.pub, "--servers", "github", "--tools", "get_*"], wrongKey),
    ).toBe(1);
    expect(wrongKey.err()).toMatch(/ISSUER_KEY_MISMATCH/);
  });

  it("verify without a root key is a usage error", async () => {
    const s = await chainSetup();
    expect(await main(["token", "verify", "--chain", s.chain, "--server", "github", "--tool", "get_repo"], captureIO())).toBe(2);
  });

  it("run: require_delegation without --delegation-root-key fails startup; a bad root key file fails too", async () => {
    const dir = await tempDir();
    const policy = join(dir, "policy.yaml");
    await writeFile(
      policy,
      policyYaml({ mockArgs: ["unused.js"], auditPath: join(dir, "audit.jsonl") }).replace(
        "      MOCK_API_TOKEN: { from: env, key: GZ_TEST_MOCK_TOKEN }",
        "      MOCK_API_TOKEN: { from: env, key: GZ_TEST_MOCK_TOKEN }\n    require_delegation: true",
      ),
    );
    const missing = captureIO({ GZ_TEST_MOCK_TOKEN: "x" });
    expect(await main(["run", "--policy", policy, "--server", "mock"], missing)).toBe(1);
    expect(missing.err()).toMatch(/require_delegation: true but no --delegation-root-key/);

    await writeFile(join(dir, "bad.pub"), "not a key");
    const bad = captureIO({ GZ_TEST_MOCK_TOKEN: "x" });
    expect(await main(["run", "--policy", policy, "--server", "mock", "--delegation-root-key", join(dir, "bad.pub")], bad)).toBe(1);
    expect(bad.err()).toMatch(/--delegation-root-key: .*not a valid PEM/);
    expect(bad.out()).toBe("");
  });
});

// ---------------------------------------------------------------------------
// v0.2: kill-switch CLI
// ---------------------------------------------------------------------------

describe("gatezero kill-switch status | trip | reset", () => {
  it("drives the kill-switch API end to end", async () => {
    const { CircuitBreaker } = await import("../../src/limits/index.js");
    const breaker = new CircuitBreaker({});
    const server = await startApprovalServer({ store: new ApprovalStore(), token: TOKEN, killSwitch: breaker });
    cleanups.push(() => server.close());
    const env = { GATEZERO_APPROVAL_TOKEN: TOKEN };

    const status = captureIO(env);
    expect(await main(["kill-switch", "status", "--url", server.url], status)).toBe(0);
    expect(status.out()).toMatch(/state:\s+OPEN FOR TRAFFIC/);

    const trip = captureIO(env);
    expect(await main(["kill-switch", "trip", "--reason", "runaway agent", "--actor", "alice", "--url", server.url], trip)).toBe(0);
    expect(trip.out()).toMatch(/Kill-switch TRIPPED/);
    expect(trip.out()).toMatch(/reason:\s+runaway agent/);
    expect(breaker.check("anything")).toMatchObject({ allowed: false, code: "KILL_SWITCH_ACTIVE" });

    const reset = captureIO(env);
    expect(await main(["kill-switch", "reset", "--actor", "bob", "--url", server.url], reset)).toBe(0);
    expect(breaker.check("anything")).toEqual({ allowed: true });
  });

  it("errors: wrong token -> exit 1; missing --reason/--actor or unknown action -> exit 2", async () => {
    const { CircuitBreaker } = await import("../../src/limits/index.js");
    const server = await startApprovalServer({ store: new ApprovalStore(), token: TOKEN, killSwitch: new CircuitBreaker({}) });
    cleanups.push(() => server.close());
    const wrong = captureIO({ GATEZERO_APPROVAL_TOKEN: "w".repeat(40) });
    expect(await main(["kill-switch", "status", "--url", server.url], wrong)).toBe(1);
    expect(wrong.err()).toMatch(/HTTP 401/);
    const env = { GATEZERO_APPROVAL_TOKEN: TOKEN };
    expect(await main(["kill-switch", "trip", "--actor", "a", "--url", server.url], captureIO(env))).toBe(2);
    expect(await main(["kill-switch", "reset", "--url", server.url], captureIO(env))).toBe(2);
    expect(await main(["kill-switch", "explode", "--url", server.url], captureIO(env))).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// v0.2: gatezero serve (startup is fail-closed)
// ---------------------------------------------------------------------------

describe("gatezero serve: fail-closed startup", () => {
  const base = ["serve", "--policy", "unused.yaml", "--server", "mock"];
  const strong = "s".repeat(40);

  it("usage errors (exit 2): missing --port, missing --auth-token-env, invalid port", async () => {
    expect(await main([...base, "--auth-token-env", "T"], captureIO({ T: strong }))).toBe(2);
    expect(await main([...base, "--port", "8080"], captureIO({ T: strong }))).toBe(2);
    expect(await main([...base, "--port", "99999", "--auth-token-env", "T"], captureIO({ T: strong }))).toBe(2);
  });

  it("refuses to start (exit 1) without a strong, distinct client token", async () => {
    const missing = captureIO({});
    expect(await main([...base, "--port", "0", "--auth-token-env", "T"], missing)).toBe(1);
    expect(missing.err()).toMatch(/T \(MCP client Bearer token\) is not set/);

    const weak = captureIO({ T: "too-short" });
    expect(await main([...base, "--port", "0", "--auth-token-env", "T"], weak)).toBe(1);
    expect(weak.err()).toMatch(/at least 32 characters/);
    expect(weak.err()).not.toContain("too-short");

    const same = captureIO({ T: strong, A: strong });
    expect(await main([...base, "--port", "0", "--auth-token-env", "T", "--approval-token-env", "A"], same)).toBe(1);
    expect(same.err()).toMatch(/must be different/);
  });

  it("refuses a policy whose http downstream is plaintext to a public host", async () => {
    const dir = await mkdtemp(join(tmpdir(), "gatezero-serve-"));
    dirs.push(dir);
    const policyPath = join(dir, "policy.yaml");
    await writeFile(policyPath, `version: 1\nname: t\ndefault: deny\nservers:\n  mock:\n    transport: http\n    url: http://example.com/mcp\nrules: []\naudit: { sink: file, path: ./a.jsonl, hash_chain: true }\n`);
    const io = captureIO({ T: strong });
    expect(await main(["serve", "--policy", policyPath, "--server", "mock", "--port", "0", "--auth-token-env", "T"], io)).toBe(1);
    expect(io.err()).toMatch(/startup failed \(fail-closed\).*loopback/s);
  });
});

// ---------------------------------------------------------------------------
// Step 13: gatezero verify-receipt
// ---------------------------------------------------------------------------

describe("gatezero verify-receipt", () => {
  async function fixture() {
    const { generateSigningKeyPair, signingKeyFromPem } = await import("../../src/audit/index.js");
    const { issueActionReceipt, receiptHash } = await import("../../src/receipts/index.js");
    const keys = generateSigningKeyPair();
    const other = generateSigningKeyPair();
    const args = { owner: "my-org", title: "Fix bug" };
    const result = { content: [{ type: "text", text: "created" }] };
    const argsHash = receiptHash(args);
    const receipt = issueActionReceipt(
      {
        receiptId: "0b5f9d7e-2c4a-4b8e-9f1d-3a6c8e2b7d40",
        requestId: "6e1c2a9b-7d3f-4e5a-8b0c-1f2d3e4a5b6c",
        issuedAt: "2026-12-08T10:00:00.000Z",
        server: "github",
        tool: "create_issue",
        argsHash,
        resultHash: receiptHash(result),
        isError: false,
        policyHash: "a".repeat(64),
        matchedRuleId: "approve-writes",
        effect: "require_approval",
        approval: { approvalId: "b".repeat(32), approverId: "alice", approvedAt: "2026-12-08T09:59:00.000Z", argsHash },
        delegation: { rootPrincipal: "user:alice", subject: "coder", depth: 0, chainPath: ["user:alice", "coder"] },
        auditSeq: 9,
        auditEntryHash: "c".repeat(64),
      },
      signingKeyFromPem(keys.privateKeyPem),
    );
    const dir = await mkdtemp(join(tmpdir(), "gatezero-receipt-"));
    dirs.push(dir);
    const write = async (name: string, content: string) => {
      const path = join(dir, name);
      await writeFile(path, content);
      return path;
    };
    return {
      args,
      receiptPath: await write("receipt.json", JSON.stringify(receipt, null, 2)),
      resultPath: await write("result.json", JSON.stringify({ ...result, _meta: { gatezero: { receipt } } })),
      tamperedPath: await write("tampered.json", JSON.stringify({ ...receipt, approval: { ...receipt.approval, approverId: "mallory" } })),
      pub: await write("pub.pem", keys.publicKeyPem),
      otherPub: await write("other.pem", other.publicKeyPem),
    };
  }

  it("valid receipt -> exit 0 with a verification report", async () => {
    const f = await fixture();
    const io = captureIO();
    expect(await main(["verify-receipt", "--file", f.receiptPath, "--public-key", f.pub, "--args-json", JSON.stringify(f.args)], io)).toBe(0);
    const out = io.out();
    expect(out).toMatch(/^OK: action receipt is valid/);
    expect(out).toMatch(/call:\s+github\/create_issue/);
    expect(out).toMatch(/policy:\s+a{64} \(rule approve-writes, effect require_approval\)/);
    expect(out).toMatch(/approval:\s+alice at 2026-12-08T09:59:00.000Z/);
    expect(out).toMatch(/delegation: user:alice -> coder/);
    expect(out).toMatch(/audit link: seq 9, entryHash c{64}/);
    expect(out).toMatch(/arguments:\s+MATCH/);
    expect(out).toMatch(/signature:\s+verified \(Ed25519 key [0-9a-f]{16}\)/);
  });

  it("accepts a whole tool result (receipt in _meta.gatezero) and checks the result too", async () => {
    const f = await fixture();
    const io = captureIO();
    expect(await main(["verify-receipt", "--file", f.resultPath, "--public-key", f.pub], io)).toBe(0);
    expect(io.out()).toMatch(/result:\s+MATCH/);
  });

  it("tampered receipt, wrong key or mismatching --args-json -> exit 1", async () => {
    const f = await fixture();
    const tampered = captureIO();
    expect(await main(["verify-receipt", "--file", f.tamperedPath, "--public-key", f.pub], tampered)).toBe(1);
    expect(tampered.out()).toMatch(/INVALID[\s\S]*BAD_SIGNATURE/);
    const wrongKey = captureIO();
    expect(await main(["verify-receipt", "--file", f.receiptPath, "--public-key", f.otherPub], wrongKey)).toBe(1);
    expect(wrongKey.out()).toMatch(/KEY_MISMATCH/);
    const wrongArgs = captureIO();
    expect(await main(["verify-receipt", "--file", f.receiptPath, "--public-key", f.pub, "--args-json", JSON.stringify({ ...f.args, title: "Fix bug!" })], wrongArgs)).toBe(1);
    expect(wrongArgs.out()).toMatch(/ARGS_MISMATCH/);
  });

  it("usage errors -> exit 2", async () => {
    const f = await fixture();
    expect(await main(["verify-receipt", "--file", f.receiptPath], captureIO())).toBe(2);
    expect(await main(["verify-receipt", "--file", f.receiptPath, "--public-key", f.pub, "--args-json", "{nope"], captureIO())).toBe(2);
  });
});
