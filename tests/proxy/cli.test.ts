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
  });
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
    expect(io.out()).toBe("0.1.0\n");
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
    expect(io.out()).toMatch(/OK: audit log is valid[\s\S]*entries: 3/);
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
