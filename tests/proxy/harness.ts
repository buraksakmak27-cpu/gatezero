/**
 * End-to-end harness: spawns the real `gatezero run` CLI as a child process
 * (via tsx), which in turn spawns the mock downstream MCP server. The test
 * talks to GateZero exactly like an agent would: MCP over stdio.
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CallToolResultSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import type { AuditEntry } from "../../src/audit/index.js";

export const REPO_ROOT = fileURLToPath(new URL("../..", import.meta.url));
export const CLI_PATH = join(REPO_ROOT, "src", "cli.ts");
export const MOCK_PATH = join(REPO_ROOT, "tests", "fixtures", "mock-mcp-server.ts");

export const MOCK_SECRET = `mock-credential-${"Q7w8E9r0T1".repeat(3)}`;
export const APPROVAL_TOKEN = `approval-token-${"A1s2D3f4G5".repeat(4)}`;
export const UNRELATED_SECRET = "unrelated-parent-secret-value-0123456789";

const q = (value: string): string => JSON.stringify(value);

export function policyYaml(opts: { mockArgs: string[]; auditPath: string }): string {
  return `version: 1
name: e2e-policy
default: deny
servers:
  mock:
    command: ${q(process.execPath)}
    args: [${opts.mockArgs.map(q).join(", ")}]
    credentials:
      MOCK_API_TOKEN: { from: env, key: GZ_TEST_MOCK_TOKEN }
rules:
  - id: deny-destructive
    effect: deny
    server: mock
    tools: ["delete_*"]
    reason: Destructive operations are prohibited
  - id: approve-short-ttl
    effect: require_approval
    server: mock
    tools: [create_issue]
    conditions:
      - { arg: title, starts_with: "[short]" }
    approval: { ttl_seconds: 1 }
    reason: Short-lived approval for tests
  - id: approve-writes
    effect: require_approval
    server: mock
    tools: [create_issue]
    approval: { ttl_seconds: 60 }
    reason: Write operations require a human approval
  - id: allow-reads
    effect: allow
    server: mock
    tools: [get_repo]
    conditions:
      - { arg: owner, in: [my-org] }
    reason: Read-only access to my-org
  - id: allow-echo
    effect: allow
    server: mock
    tools: [echo_env]
    reason: Test tool
audit:
  sink: file
  path: ${q(opts.auditPath)}
  hash_chain: true
  redact:
    keys: [token, authorization, password, secret, api_key]
    detectors: [github_token, openai_key, anthropic_key, aws_access_key, jwt, private_key, email]
`;
}

export interface MockEvent {
  event: "startup" | "call";
  envKeys?: string[];
  credentialSha256?: string | null;
  tool?: string;
  arguments?: Record<string, unknown>;
}

export interface Gateway {
  readonly client: Client;
  readonly dir: string;
  readonly auditPath: string;
  readonly callsFile: string;
  readonly approvalUrl: string;
  readonly stderr: () => string;
  readonly protocolErrors: Error[];
  call(name: string, args: Record<string, unknown>): Promise<CallToolResult>;
  mockEvents(): Promise<MockEvent[]>;
  auditEntries(): Promise<AuditEntry[]>;
  close(): Promise<void>;
}

async function waitFor<T>(probe: () => T | undefined, timeoutMs: number, what: string): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = probe();
    if (value !== undefined) return value;
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

const readJsonLines = async <T>(path: string): Promise<T[]> => {
  try {
    return (await readFile(path, "utf8"))
      .split("\n")
      .filter((l) => l.length > 0)
      .map((l) => JSON.parse(l) as T);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
};

export interface StartGatewayOptions {
  /** Extra `gatezero run` arguments (e.g. signing flags). */
  readonly extraArgs?: readonly string[];
  /** Extra environment variables for the gateway process. */
  readonly extraEnv?: Readonly<Record<string, string>>;
}

export async function startGateway(options: StartGatewayOptions = {}): Promise<Gateway> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-e2e-"));
  const auditPath = join(dir, "logs", "audit.jsonl");
  const callsFile = join(dir, "mock-calls.jsonl");
  const policyPath = join(dir, "policy.yaml");
  await writeFile(policyPath, policyYaml({ mockArgs: ["--import", "tsx", MOCK_PATH, "--calls-file", callsFile], auditPath }));

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ["--import", "tsx", CLI_PATH, "run", "--policy", policyPath, "--server", "mock", "--approval-token-env", "GZ_E2E_APPROVAL_TOKEN", ...(options.extraArgs ?? [])],
    env: {
      GZ_E2E_APPROVAL_TOKEN: APPROVAL_TOKEN,
      GATEZERO_APPROVAL_TOKEN: APPROVAL_TOKEN,
      GZ_TEST_MOCK_TOKEN: MOCK_SECRET,
      UNRELATED_PARENT_SECRET: UNRELATED_SECRET,
      ...options.extraEnv,
    },
    cwd: REPO_ROOT,
    stderr: "pipe",
  });
  let stderrText = "";
  transport.stderr?.on("data", (chunk: Buffer) => {
    stderrText += chunk.toString("utf8");
  });

  const client = new Client({ name: "e2e-agent", version: "1.0.0" }, { capabilities: {} });
  const protocolErrors: Error[] = [];
  client.onerror = (err) => protocolErrors.push(err);
  try {
    await client.connect(transport);
  } catch (err: unknown) {
    throw new Error(`Gateway failed to start: ${String(err)}\nstderr:\n${stderrText}`);
  }
  const approvalUrl = await waitFor(
    () => /approval server: (http:\/\/127\.0\.0\.1:\d+)/.exec(stderrText)?.[1],
    10_000,
    "approval server URL on stderr",
  );

  return {
    client,
    dir,
    auditPath,
    callsFile,
    approvalUrl,
    stderr: () => stderrText,
    protocolErrors,
    call: (name, args) => client.request({ method: "tools/call", params: { name, arguments: args } }, CallToolResultSchema, { timeout: 30_000 }),
    mockEvents: () => readJsonLines<MockEvent>(callsFile),
    auditEntries: () => readJsonLines<AuditEntry>(auditPath),
    close: async () => {
      await client.close();
      await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };
}

export const textOf = (result: CallToolResult): string =>
  result.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");

export const authHeaders = { Authorization: `Bearer ${APPROVAL_TOKEN}` };

/** Poll the approval server until a pending request for `tool` with `title` shows up. */
export async function waitForPending(gw: Gateway, title: string): Promise<string> {
  const deadline = Date.now() + 15_000;
  for (;;) {
    const res = await fetch(`${gw.approvalUrl}/approvals/pending`, { headers: authHeaders });
    const body = (await res.json()) as { approvals: { approvalId: string; arguments: { title?: string } }[] };
    const match = body.approvals.find((a) => a.arguments.title === title);
    if (match !== undefined) return match.approvalId;
    if (Date.now() > deadline) throw new Error(`No pending approval for ${title}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

export async function decideOverHttp(gw: Gateway, id: string, decision: "approve" | "deny"): Promise<number> {
  const res = await fetch(`${gw.approvalUrl}/approvals/${id}/decide`, {
    method: "POST",
    headers: { ...authHeaders, "Content-Type": "application/json" },
    body: JSON.stringify({ decision, approverId: "e2e-operator" }),
  });
  return res.status;
}
