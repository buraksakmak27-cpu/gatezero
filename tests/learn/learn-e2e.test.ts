import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterEach, describe, expect, it } from "vitest";
import { loadPolicyFromFile } from "../../src/policy/index.js";
import { main } from "../../src/cli.js";
import { CLI_PATH, MOCK_PATH, REPO_ROOT } from "../proxy/harness.js";

const SECRET_ARG = "sk-learn-SECRET-ARGUMENT-VALUE-42";
const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })));
});

/** Wait until the CLI reports the file as written (it logs only after the write completed). */
async function waitFor(probe: () => boolean, what: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!probe()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

interface LearnRun {
  readonly out: string;
  readonly callsFile: string;
  readonly client: Client;
  readonly stderr: () => string;
}

async function startLearn(extraFlags: string[]): Promise<LearnRun> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-learn-"));
  dirs.push(dir);
  const out = join(dir, "learned.yaml");
  const callsFile = join(dir, "calls.jsonl");
  let stderr = "";
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ["--import", "tsx", CLI_PATH, "learn", "--server", "mock", "--out", out, "--credential-env", "MOCK_API_TOKEN", ...extraFlags, "--",
      process.execPath, "--import", "tsx", MOCK_PATH, "--calls-file", callsFile],
    env: { MOCK_API_TOKEN: "mock-token-value", UNRELATED_SECRET: "nope" },
    cwd: REPO_ROOT,
    stderr: "pipe",
  });
  transport.stderr?.on("data", (c: Buffer) => (stderr += c.toString("utf8")));
  const client = new Client({ name: "learn-e2e", version: "1.0.0" }, { capabilities: {} });
  await client.connect(transport);
  return { out, callsFile, client, stderr: () => stderr };
}

async function finish(run: LearnRun) {
  await run.client.close(); // client disconnect ends the session
  await waitFor(() => /draft policy written to/.test(run.stderr()), "the learn summary on stderr");
  const yaml = await readFile(run.out, "utf8");
  const loaded = await loadPolicyFromFile(run.out);
  if (!loaded.ok) throw new Error(loaded.error.message);
  const events = (await readFile(run.callsFile, "utf8")).split("\n").filter(Boolean).map((l) => JSON.parse(l) as { event: string; tool?: string; envKeys?: string[] });
  return { yaml, policy: loaded.value.policy, events };
}

describe("e2e: gatezero learn", () => {
  it("DEFAULT (observe-only): tools/list is proxied, tools/call is denied fail-closed, names still recorded", async () => {
    const run = await startLearn([]);
    const listed = await run.client.listTools();
    expect(listed.tools.map((t) => t.name)).toEqual(expect.arrayContaining(["get_repo", "create_issue", "delete_repository"]));
    const denied = await run.client.callTool({ name: "get_repo", arguments: { owner: "my-org", repo: "x", token: SECRET_ARG } });
    expect(denied.isError).toBe(true);
    expect(JSON.stringify(denied.content)).toMatch(/observe-only.*denied.*--passthrough/);
    await run.client.callTool({ name: "not_in_list_tool", arguments: { body: SECRET_ARG } });

    const { yaml, policy, events } = await finish(run);
    expect(events.filter((e) => e.event === "call")).toEqual([]); // nothing reached the downstream server
    expect(yaml).not.toContain(SECRET_ARG);
    const rules = Object.fromEntries(policy.rules.map((r) => [r.id, r.tools]));
    expect(rules["allow-reads"]).toEqual(expect.arrayContaining(["get_repo"]));
    expect(rules["approve-writes"]).toEqual(expect.arrayContaining(["create_issue", "not_in_list_tool"]));
    expect(run.stderr()).toContain("observe-only");
    expect(run.stderr()).not.toContain("NO POLICY IS ENFORCED");
  }, 60_000);

  it("--passthrough (dev only): forwards calls with the warning banner, and still writes a valid draft without argument values", async () => {
    const run = await startLearn(["--passthrough"]);
    await run.client.listTools();
    const repo = await run.client.callTool({ name: "get_repo", arguments: { owner: "my-org", repo: "x" } });
    expect(repo.isError).not.toBe(true);
    await run.client.callTool({ name: "create_issue", arguments: { owner: "my-org", repo: "x", title: SECRET_ARG, body: SECRET_ARG } });

    const { yaml, policy, events } = await finish(run);
    expect(events.filter((e) => e.event === "call").map((e) => e.tool)).toEqual(["get_repo", "create_issue"]);
    expect(yaml).not.toContain(SECRET_ARG);
    expect(yaml).not.toContain("mock-token-value");
    const rules = Object.fromEntries(policy.rules.map((r) => [r.id, r.tools]));
    expect(rules["allow-reads"]).toEqual(expect.arrayContaining(["get_repo"]));
    expect(rules["approve-writes"]).toEqual(expect.arrayContaining(["create_issue"]));
    expect(rules["deny-destructive"]).toEqual(expect.arrayContaining(["delete_*"]));
    expect(policy.servers["mock"]).toMatchObject({ transport: "stdio", credentials: { MOCK_API_TOKEN: { from: "env", key: "MOCK_API_TOKEN" } } });
    expect(run.stderr()).toContain("LEARN MODE --passthrough: NO POLICY IS ENFORCED");
    // Downstream got only the passed-through credential, not unrelated env.
    const startup = events.find((e) => e.event === "startup");
    expect(startup?.envKeys).toContain("MOCK_API_TOKEN");
    expect(startup?.envKeys).not.toContain("UNRELATED_SECRET");
  }, 60_000);

  it("refuses to overwrite an existing --out without --force, before starting anything", async () => {
    const dir = await mkdtemp(join(tmpdir(), "gatezero-learn-"));
    dirs.push(dir);
    const out = join(dir, "exists.yaml");
    await writeFile(out, "keep me");
    let err = "";
    const io = { stdout: { write: () => true }, stderr: { write: (s: string) => (err += s) }, env: {} };
    expect(await main(["learn", "--server", "mock", "--out", out, "--", "node", "x.js"], io)).toBe(1);
    expect(err).toMatch(/refusing to overwrite/);
    expect(await readFile(out, "utf8")).toBe("keep me");
  });

  it("usage errors: missing command, bad --credential-env name", async () => {
    const io = { stdout: { write: () => true }, stderr: { write: () => true }, env: {} };
    expect(await main(["learn", "--server", "mock", "--out", "x.yaml"], io)).toBe(2);
    expect(await main(["learn", "--server", "mock", "--out", "x.yaml", "--credential-env", "BAD-NAME", "--", "node"], io)).toBe(2);
  });

  it("a missing --credential-env variable fails closed (exit 1)", async () => {
    const dir = await mkdtemp(join(tmpdir(), "gatezero-learn-"));
    dirs.push(dir);
    let err = "";
    const io = { stdout: { write: () => true }, stderr: { write: (s: string) => (err += s) }, env: {} };
    expect(await main(["learn", "--server", "mock", "--out", join(dir, "o.yaml"), "--credential-env", "NOT_SET_VAR", "--", "node", "x.js"], io)).toBe(1);
    expect(err).toMatch(/NOT_SET_VAR/);
  });
});
