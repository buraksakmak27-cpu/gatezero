#!/usr/bin/env node
/**
 * GateZero CLI.
 *
 *   gatezero run --policy <path> --server <serverId> [--approval-port <port>]
 *                [--approval-token-env <ENV>] [--webhook-url <url>]
 *                [--slack-webhook-env <ENV>]
 *   gatezero verify-audit --file <path> [--expected-last-hash <hex>]
 *   gatezero approve list --url <url> [--token-env <ENV>]
 *   gatezero approve decide <id> (--allow | --deny) --approver <name> --url <url>
 *                [--token-env <ENV>] [--comment <text>]
 *
 * `run` speaks MCP over stdio: stdout carries ONLY JSON-RPC frames; every
 * human-readable message goes to stderr.
 */
import { realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createJsonWebhookNotifier, generateApprovalToken, MIN_TOKEN_LENGTH, startApprovalServer, type ApprovalServer } from "./approval/http-server.js";
import { createSlackWebhookNotifier } from "./approval/slack.js";
import { ApprovalStore, type ApprovalView } from "./approval/store.js";
import { DETECTOR_NAMES } from "./audit/detectors.js";
import { AuditLogger } from "./audit/logger.js";
import type { RedactionConfig } from "./audit/redactor.js";
import { verifyAuditLog } from "./audit/verifier.js";
import { resolveServerCredentials, SecretResolutionError } from "./config/secrets.js";
import { loadPolicyFromFile } from "./policy/loader.js";
import type { Policy } from "./policy/schema.js";
import { connectDownstream, type DownstreamConnection } from "./proxy/downstream.js";
import { createGatewayServer, Gateway } from "./proxy/gateway.js";

export const VERSION = "0.1.0";
const DEFAULT_TOKEN_ENV = "GATEZERO_APPROVAL_TOKEN";

export interface CliIO {
  readonly stdout: { write(text: string): unknown };
  readonly stderr: { write(text: string): unknown };
  readonly env: Readonly<Record<string, string | undefined>>;
}

const defaultIO = (): CliIO => ({ stdout: process.stdout, stderr: process.stderr, env: process.env });

const USAGE = `GateZero Core ${VERSION} - deterministic MCP authorization gateway

Usage:
  gatezero run --policy <path> --server <serverId> [--approval-port <port>]
               [--approval-token-env <ENV>] [--webhook-url <url>]
               [--slack-webhook-env <ENV>]
  gatezero verify-audit --file <path> [--expected-last-hash <hex>]
  gatezero approve list --url <url> [--token-env <ENV>]
  gatezero approve decide <id> (--allow | --deny) --approver <name> --url <url>
               [--token-env <ENV>] [--comment <text>]

The approval token is read from --token-env / --approval-token-env
(default ${DEFAULT_TOKEN_ENV}).
`;

class UsageError extends Error {}

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err));

function parse<T extends Record<string, { type: "string" | "boolean" }>>(
  args: readonly string[],
  options: T,
  allowPositionals = false,
): { values: { [K in keyof T]?: T[K]["type"] extends "string" ? string : boolean }; positionals: string[] } {
  try {
    const { values, positionals } = parseArgs({ args: [...args], options, strict: true, allowPositionals });
    return { values: values as { [K in keyof T]?: T[K]["type"] extends "string" ? string : boolean }, positionals };
  } catch (err: unknown) {
    throw new UsageError(errorMessage(err));
  }
}

function required(value: string | undefined, flag: string): string {
  if (value === undefined || value.length === 0) throw new UsageError(`Missing required option ${flag}`);
  return value;
}

function readToken(io: CliIO, envName: string): string {
  const token = io.env[envName];
  if (token === undefined || token.length === 0) throw new Error(`Environment variable ${envName} is not set`);
  return token;
}

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

function redactionFrom(policy: Policy): RedactionConfig {
  const redact = policy.audit?.redact;
  // No redact block: fail safe with every detector and common sensitive keys.
  if (redact === undefined) {
    return { keys: ["token", "authorization", "password", "secret", "api_key", "cookie"], detectors: [...DETECTOR_NAMES] };
  }
  return { keys: redact.keys, detectors: redact.detectors };
}

async function runCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    policy: { type: "string" },
    server: { type: "string" },
    "approval-port": { type: "string" },
    "approval-token-env": { type: "string" },
    "webhook-url": { type: "string" },
    "slack-webhook-env": { type: "string" },
  });
  const policyPath = resolve(required(values.policy, "--policy"));
  const serverId = required(values.server, "--server");
  const portText = values["approval-port"] ?? "0";
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port > 65535) throw new UsageError(`Invalid --approval-port: ${portText}`);

  const log = (message: string): void => void io.stderr.write(`[gatezero] ${message}\n`);
  const fail = (message: string): number => {
    log(`startup failed (fail-closed): ${message}`);
    return 1;
  };

  // 1. Policy
  const loadResult = await loadPolicyFromFile(policyPath);
  if (!loadResult.ok) return fail(loadResult.error.message);
  const loaded = loadResult.value;
  const { policy } = loaded;
  const server = Object.hasOwn(policy.servers, serverId) ? policy.servers[serverId] : undefined;
  if (server === undefined) return fail(`server "${serverId}" is not defined in the policy`);
  if (policy.audit === undefined) return fail("the policy must define an `audit` section");
  const baseDir = dirname(policyPath);

  // 2. Credentials (resolved before anything starts; never logged)
  let secrets;
  try {
    secrets = await resolveServerCredentials(policy, serverId, { baseDir, env: io.env });
  } catch (err: unknown) {
    return fail(err instanceof SecretResolutionError ? err.message : `cannot resolve credentials: ${errorMessage(err)}`);
  }

  // 3. Audit log (full chain verification on startup)
  const redaction = redactionFrom(policy);
  let audit: AuditLogger;
  try {
    audit = await AuditLogger.open({ path: resolve(baseDir, policy.audit.path), redaction, verifyOnOpen: true });
  } catch (err: unknown) {
    return fail(`audit log: ${errorMessage(err)}`);
  }

  // 4. Approval token
  const tokenEnv = values["approval-token-env"];
  let token: string;
  if (tokenEnv !== undefined) {
    try {
      token = readToken(io, tokenEnv);
    } catch (err: unknown) {
      return fail(errorMessage(err));
    }
    if (token.length < MIN_TOKEN_LENGTH) return fail(`approval token in ${tokenEnv} must be at least ${MIN_TOKEN_LENGTH} characters`);
  } else {
    token = generateApprovalToken();
  }

  // 5. Approval server (+ optional notifiers). With any notifier configured,
  //    a failed notification denies the request (fail-closed).
  const approvals = new ApprovalStore();
  type Notifier = (approval: ApprovalView, signal: AbortSignal) => Promise<void>;
  const notifiers: Notifier[] = [];
  let approvalServer: ApprovalServer | undefined;
  if (values["webhook-url"] !== undefined) {
    try {
      notifiers.push(createJsonWebhookNotifier(values["webhook-url"]));
    } catch (err: unknown) {
      return fail(`--webhook-url: ${errorMessage(err)}`);
    }
  }
  const slackEnv = values["slack-webhook-env"];
  if (slackEnv !== undefined) {
    // Read from the environment so the webhook URL (which embeds its own secret) never shows up in argv / ps.
    const slackUrl = io.env[slackEnv];
    if (slackUrl === undefined || slackUrl.length === 0) return fail(`environment variable ${slackEnv} (Slack webhook URL) is not set`);
    try {
      notifiers.push(
        createSlackWebhookNotifier(slackUrl, {
          approvalUrl: () => approvalServer?.url,
          tokenEnv: tokenEnv ?? DEFAULT_TOKEN_ENV,
        }),
      );
    } catch (err: unknown) {
      return fail(`--slack-webhook-env ${slackEnv}: ${errorMessage(err)}`);
    }
  }
  const onRequestCreated: Notifier | undefined =
    notifiers.length === 0 ? undefined : async (approval, signal) => void (await Promise.all(notifiers.map((n) => n(approval, signal))));

  try {
    approvalServer = await startApprovalServer({
      store: approvals,
      token,
      port,
      ...(onRequestCreated !== undefined ? { onRequestCreated, notifyFailurePolicy: "deny" as const } : {}),
      onNotifyError: (id, err) => log(`approval notification failed for ${id}: ${errorMessage(err)}`),
    });
  } catch (err: unknown) {
    return fail(`approval server: ${errorMessage(err)}`);
  }
  const approvalApi: ApprovalServer = approvalServer;

  // 6. Downstream MCP server (minimal env + this server's credentials only)
  let downstream: DownstreamConnection;
  try {
    downstream = await connectDownstream({
      config: server,
      secrets,
      parentEnv: io.env,
      onClose: () => log(`downstream server "${serverId}" disconnected; tool calls will fail closed`),
    });
  } catch (err: unknown) {
    await approvalApi.close();
    return fail(`cannot start downstream server "${serverId}": ${errorMessage(err)}`);
  }

  // 7. Gateway over stdio
  const gateway = new Gateway({ loaded, serverId, audit, approvals, downstream, redaction, secrets, log });
  const mcpServer = createGatewayServer(gateway);

  log(`GateZero ${VERSION} | policy ${policy.name} (sha256 ${loaded.policyHash.slice(0, 16)}...) | server ${serverId}`);
  log(`audit log: ${audit.path} (resuming at seq ${audit.seq})`);
  log(`approval server: ${approvalApi.url}`);
  if (tokenEnv === undefined) {
    log(`ephemeral approval token (valid until exit): ${token}`);
    log(`  in another terminal:  export ${DEFAULT_TOKEN_ENV}=<token above>`);
    log(`  then:                 gatezero approve list --url ${approvalApi.url}`);
  } else {
    log(`  approve from another terminal: gatezero approve list --url ${approvalApi.url} --token-env ${tokenEnv}`);
  }

  let finish: (() => void) | undefined;
  const stopped = new Promise<void>((resolveStop) => {
    finish = resolveStop;
  });
  const stop = (): void => finish?.();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  process.stdin.once("end", stop);
  mcpServer.onclose = stop;

  await mcpServer.connect(new StdioServerTransport());
  await stopped;

  log("shutting down");
  process.off("SIGINT", stop);
  process.off("SIGTERM", stop);
  const steps: [string, () => Promise<void>][] = [
    ["mcp server", () => mcpServer.close()],
    ["downstream", () => downstream.close()],
    ["approval server", () => approvalApi.close()],
    ["audit log", () => audit.flush()],
  ];
  for (const [name, step] of steps) {
    try {
      await step();
    } catch (err: unknown) {
      log(`error closing ${name}: ${errorMessage(err)}`);
    }
  }
  return 0;
}

// ---------------------------------------------------------------------------
// verify-audit
// ---------------------------------------------------------------------------

async function verifyCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, { file: { type: "string" }, "expected-last-hash": { type: "string" } });
  const file = resolve(required(values.file, "--file"));
  const expected = values["expected-last-hash"];
  const result = await verifyAuditLog(file, expected !== undefined ? { expectedLastHash: expected } : {});
  if (result.valid) {
    io.stdout.write(`OK: audit log is valid\n  file:    ${file}\n  entries: ${result.entryCount}\n  last:    ${result.lastHash}\n`);
    return 0;
  }
  io.stdout.write(`INVALID: audit log failed verification\n  file:   ${file}\n  line:   ${result.failedLine}\n  reason: ${result.reason}\n`);
  return 1;
}

// ---------------------------------------------------------------------------
// approve
// ---------------------------------------------------------------------------

interface PresentedApproval {
  approvalId: string;
  server: string;
  tool: string;
  arguments: unknown;
  reason: string;
  ruleId: string;
  agentId?: string;
  expiresAt: string;
}

async function callApprovalApi(url: string, token: string, init: RequestInit = {}): Promise<{ status: number; body: unknown }> {
  const response = await fetch(url, {
    ...init,
    headers: { Authorization: `Bearer ${token}`, ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}) },
  });
  const text = await response.text();
  let body: unknown = text;
  try {
    body = JSON.parse(text) as unknown;
  } catch {
    // keep raw text
  }
  return { status: response.status, body };
}

const apiError = (status: number, body: unknown): string => {
  const message = typeof body === "object" && body !== null && "error" in body ? String((body as { error: unknown }).error) : String(body);
  return `HTTP ${status}: ${message}`;
};

async function approveCommand(args: readonly string[], io: CliIO): Promise<number> {
  const [action, ...rest] = args;

  if (action === "list") {
    const { values } = parse(rest, { url: { type: "string" }, "token-env": { type: "string" } });
    const base = required(values.url, "--url").replace(/\/+$/, "");
    const token = readToken(io, values["token-env"] ?? DEFAULT_TOKEN_ENV);
    const { status, body } = await callApprovalApi(`${base}/approvals/pending`, token);
    if (status !== 200) {
      io.stderr.write(`error: ${apiError(status, body)}\n`);
      return 1;
    }
    const approvals = (body as { approvals: PresentedApproval[] }).approvals;
    if (approvals.length === 0) {
      io.stdout.write("No pending approvals.\n");
      return 0;
    }
    for (const a of approvals) {
      io.stdout.write(
        [
          `${a.approvalId}`,
          `  tool:      ${a.server}/${a.tool}`,
          `  rule:      ${a.ruleId} - ${a.reason}`,
          ...(a.agentId !== undefined ? [`  agent:     ${a.agentId}`] : []),
          `  expires:   ${a.expiresAt}`,
          `  arguments: ${JSON.stringify(a.arguments)}`,
          "",
        ].join("\n"),
      );
    }
    io.stdout.write(`${approvals.length} pending approval(s). Decide with: gatezero approve decide <id> --allow|--deny --approver <name> --url ${base}\n`);
    return 0;
  }

  if (action === "decide") {
    const { values, positionals } = parse(
      rest,
      {
        url: { type: "string" },
        "token-env": { type: "string" },
        approver: { type: "string" },
        comment: { type: "string" },
        allow: { type: "boolean" },
        deny: { type: "boolean" },
      },
      true,
    );
    const [id, ...extra] = positionals;
    if (id === undefined || extra.length > 0) throw new UsageError("approve decide takes exactly one approval id");
    if ((values.allow === true) === (values.deny === true)) throw new UsageError("Specify exactly one of --allow or --deny");
    const base = required(values.url, "--url").replace(/\/+$/, "");
    const approver = required(values.approver, "--approver");
    const token = readToken(io, values["token-env"] ?? DEFAULT_TOKEN_ENV);
    const decision = values.allow === true ? "approve" : "deny";
    const { status, body } = await callApprovalApi(`${base}/approvals/${encodeURIComponent(id)}/decide`, token, {
      method: "POST",
      body: JSON.stringify({ decision, approverId: approver, ...(values.comment !== undefined ? { comment: values.comment } : {}) }),
    });
    if (status !== 200) {
      io.stderr.write(`error: ${apiError(status, body)}\n`);
      return 1;
    }
    io.stdout.write(`${decision === "approve" ? "Approved" : "Denied"} ${id} as ${approver}.\n`);
    return 0;
  }

  throw new UsageError(`Unknown approve action: ${action ?? "(none)"} (expected list or decide)`);
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

export async function main(argv: readonly string[], io: CliIO = defaultIO()): Promise<number> {
  const [command, ...args] = argv;
  try {
    switch (command) {
      case "run":
        return await runCommand(args, io);
      case "verify-audit":
        return await verifyCommand(args, io);
      case "approve":
        return await approveCommand(args, io);
      case "--version":
      case "version":
        io.stdout.write(`${VERSION}\n`);
        return 0;
      case undefined:
      case "help":
      case "--help":
      case "-h":
        io.stderr.write(USAGE);
        return command === undefined ? 2 : 0;
      default:
        throw new UsageError(`Unknown command: ${command}`);
    }
  } catch (err: unknown) {
    if (err instanceof UsageError) {
      io.stderr.write(`error: ${err.message}\n\n${USAGE}`);
      return 2;
    }
    io.stderr.write(`error: ${errorMessage(err)}\n`);
    return 1;
  }
}

function isEntryPoint(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  const argv = process.argv.slice(2);
  if (argv[0] === "run") {
    // stdout is reserved for MCP frames: route any stray console output to stderr.
    console.log = console.error;
    console.info = console.error;
    console.debug = console.error;
  }
  main(argv).then(
    (code) => {
      if (argv[0] === "run") process.exit(code);
      process.exitCode = code;
    },
    (err: unknown) => {
      process.stderr.write(`fatal: ${errorMessage(err)}\n`);
      process.exit(1);
    },
  );
}
