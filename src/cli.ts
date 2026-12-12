#!/usr/bin/env node
/**
 * GateZero CLI.
 *
 *   gatezero run --policy <path> --server <serverId> [--approval-port <port>]
 *                [--approval-token-env <ENV>] [--webhook-url <url>]
 *                [--slack-webhook-env <ENV>] [--slack-signing-secret-env <ENV>]
 *                [--signing-key-env <ENV> | --signing-key-file <path>]
 *                [--delegation-root-key <root.pub>]...
 *   gatezero serve --policy <path> --server <serverId> --port <port> --auth-token-env <ENV>
 *                [--host 127.0.0.1] [...all gatezero run options]
 *   gatezero keygen --out-dir <dir> [--force]
 *   gatezero verify-audit --file <path> [--public-key <path>] [--require-signatures]
 *                [--checkpoint <path>] [--expected-last-hash <hex>]
 *   gatezero checkpoint --file <path> (--signing-key-env <ENV> | --signing-key-file <path>)
 *                [--out <path>]
 *   gatezero export-proof --file <path> --out <path> [--public-key <path>]
 *                [--checkpoint <path>]
 *   gatezero verify-proof --bundle <path> [--public-key <path>] [--key-id <id>]
 *   gatezero verify-receipt --file <receipt.json> --public-key <pub.pem> [--args-json <json>]
 *   gatezero rollback --receipt <receipt.json> --public-key <pub.pem> --policy <path> --server <id>
 *                (--signing-key-env <ENV> | --signing-key-file <path>) --actor <name> --reason <text>
 *                --ledger-dir <dir> [--audit-log <path>] [--out <reversal.json>]
 *   gatezero claim --receipt <receipt.json> --public-key <pub.pem>
 *                (--signing-key-env <ENV> | --signing-key-file <path>) --claimant <name>
 *                --kind <irreversible_action|compensation_failed|dispute> --reason <text>
 *                [--amount-minor <n> --currency <CUR>] [--reversal <reversal.json>] [--out <claim.json>]
 *   gatezero verify-reversal --file <reversal.json> --public-key <pub.pem> [--receipt <receipt.json>]
 *   gatezero verify-claim --file <claim.json> --public-key <pub.pem> [--receipt-public-key <pub.pem>]
 *   gatezero compliance export --policy <path> [--audit <path>] [--receipts <dir>] [--key <private.pem>]
 *                [--framework all|aiuc-1,dora,soc2] [--out <bundle.json>] [--markdown <report.md>] [--strict]
 *   gatezero compliance verify <bundle.json> [--public-key <pub.pem>] [--allow-unsigned]
  gatezero a2a run --policy <path> [--port <n>] [--host 127.0.0.1]
               [--signing-key-env <ENV> | --signing-key-file <path>] [--approval-token-env <ENV>] [--approval-port <n>]
               Agent-to-Agent gateway: POST /a2a/<peerId> (JSON-RPC) is authorized, card-pinned, taint-checked,
               metered, scrubbed, audited and receipted before it reaches the peer
  gatezero a2a pin <agent-url> [--update --policy <path> --peer <id>]
               Fetch /.well-known/agent.json, screen it for poisoning and print (or write) its sha256 card_pin
 *   gatezero token mint --signing-key <root.key> --principal <id> --subject <agent>
 *                --subject-key <agent.pub> --servers <a,b> --tools <x,y>
 *                (--ttl <seconds> | --expires-at <iso>) [--max-depth <n>] [--out <chain.json>]
 *   gatezero token delegate --chain <chain.json> --signing-key <issuer.key> --subject <agent>
 *                --subject-key <agent.pub> --servers <a,b> --tools <x,y>
 *                [--ttl <seconds> | --expires-at <iso>] [--max-depth <n>] [--out <chain.json>]
 *   gatezero token verify --chain <chain.json> --delegation-root-key <root.pub>...
 *                --server <id> --tool <name>
 *   gatezero kill-switch status --url <url> [--token-env <ENV>]
 *   gatezero kill-switch trip --reason <text> --actor <name> --url <url> [--token-env <ENV>]
 *   gatezero kill-switch reset --actor <name> --url <url> [--token-env <ENV>]
 *   gatezero learn --server <serverId> --out <policy.yaml> [--force] [--passthrough]
 *                [--credential-env <ENV>]... -- <command> [args...]
 *   gatezero scan [path] [--config <file>]... [--json] [--strict] [--probe]
 *                [--fix [--out-dir <dir>] [--force]]
 *   gatezero pin (--policy <path> --server <id> [--update] | --server <id> [--credential-env <ENV>]... -- <command> [args...])
 *   gatezero vault (set <name> [--from-env <VAR>] | list | remove <name>) [--vault <path>] [--passphrase-env <ENV>]
 *   gatezero approve list --url <url> [--token-env <ENV>]
 *   gatezero approve decide <id> (--allow | --deny) --approver <name> --url <url>
 *                [--token-env <ENV>] [--comment <text>]
 *
 * `run` and `learn` speak MCP over stdio: stdout carries ONLY JSON-RPC
 * frames; every human-readable message goes to stderr.
 */
import { randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { chmod, mkdir, open, readFile, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createJsonWebhookNotifier, generateApprovalToken, MIN_TOKEN_LENGTH, startApprovalServer, type ApprovalServer } from "./approval/http-server.js";
import { createSlackWebhookNotifier } from "./approval/slack.js";
import { ApprovalStore, type ApprovalView } from "./approval/store.js";
import { DETECTOR_NAMES } from "./audit/detectors.js";
import { AuditLogger } from "./audit/logger.js";
import type { RedactionConfig } from "./audit/redactor.js";
import { checkEntryLine } from "./audit/entry.js";
import { exportProofBundle, readAuditLogLines, serializeProofBundle, verifyProofBundle } from "./audit/proof.js";
import {
  createSignedCheckpoint,
  generateSigningKeyPair,
  loadPublicKey,
  loadSigningKey,
  SigningKeyError,
  type PublicVerificationKey,
  type SigningKey,
} from "./audit/signing.js";
import { createRootDelegation, DelegationError, delegateToken, type DelegationToken } from "./delegation/token.js";
import { verifyDelegationChain } from "./delegation/verifier.js";
import { generateDraftPolicy } from "./learn/generator.js";
import { startLearnSession } from "./learn/session.js";
import { CircuitBreaker } from "./limits/breaker.js";
import { verifyAuditLines, verifyAuditLog, type VerifyOptions } from "./audit/verifier.js";
import { resolveServerCredentials, SecretResolutionError } from "./config/secrets.js";
import { loadPolicyFromFile } from "./policy/loader.js";
import type { Policy } from "./policy/schema.js";
import { connectDownstream, type DownstreamConnection } from "./proxy/downstream.js";
import { IsolationError } from "./proxy/isolation.js";
import type { AuditEvent } from "./audit/entry.js";
import { createGatewayServer, Gateway } from "./proxy/gateway.js";
import { Document, parseDocument } from "yaml";
import { resolveCredentials } from "./config/secrets.js";
import { parsePolicy } from "./policy/loader.js";
import { StdioServerSchema, ToolPinsSchema } from "./policy/schema.js";
import { detectToolPoisoning, summarizePoisoning } from "./policy/poisoning.js";
import { toolSchemaDigest } from "./policy/toolpin.js";
import {
  FIX_POLICY_FILE,
  FIX_WRAPPER_FILE,
  FixFileExistsError,
  generateFix,
  hasBlockingFindings,
  renderJson,
  renderText,
  runScan,
  writeFix,
} from "./scan/index.js";
import { homedir } from "node:os";
import {
  CredentialBroker,
  policyNeedsVault,
  Vault,
  VAULT_PASSPHRASE_ENV,
  VaultError,
  VaultSecretNameSchema,
  vaultPassphraseFrom,
  vaultPathFrom,
} from "./broker/index.js";
import { VERSION } from "./version.js";
import { A2AGateway, agentCardUrl, detectAgentCardPoisoning, fetchAgentCard, resolvePeerSecrets, startA2AServer, verifyAgentCard, AgentCardSchema } from "./a2a/index.js";
import { DownstreamUrlSchema } from "./policy/schema.js";
import {
  ComplianceError,
  formatComplianceMarkdown,
  generateComplianceBundle,
  parseFrameworkList,
  serializeComplianceBundle,
  verifyComplianceBundle,
  MAX_COMPLIANCE_BUNDLE_BYTES,
} from "./compliance/index.js";
import { isLoopbackHost, startHttpGateway, type HttpGateway } from "./proxy/http-gateway.js";
import { verifyActionReceipt } from "./receipts/receipt.js";
import { BudgetLedger, formatMinor } from "./budget/ledger.js";
import { CLAIM_KINDS, createRemediationClaim, verifyRemediationClaim, verifyReversalReceipt, type ClaimKind, type ReversalReceipt } from "./accountability/records.js";
import { executeRollback, FileReversalLedger } from "./accountability/rollback.js";

export { VERSION };
const DEFAULT_TOKEN_ENV = "GATEZERO_APPROVAL_TOKEN";

export interface CliIO {
  readonly stdout: { write(text: string): unknown };
  readonly stderr: { write(text: string): unknown };
  readonly env: Readonly<Record<string, string | undefined>>;
  /** Reads all of stdin (used by `vault set`). Default: process.stdin (refused when it is a terminal). */
  readonly readStdin?: () => Promise<string>;
}

async function readProcessStdin(): Promise<string> {
  if (process.stdin.isTTY === true) throw new UsageError("pipe the secret on stdin (e.g. `printf %s \"$KEY\" | gatezero vault set name`) or use --from-env <VAR>");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    size += buf.length;
    if (size > 64 * 1024) throw new Error("secret on stdin is larger than 64 KiB");
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

const defaultIO = (): CliIO => ({ stdout: process.stdout, stderr: process.stderr, env: process.env, readStdin: readProcessStdin });

const USAGE = `GateZero Core ${VERSION} - deterministic MCP authorization gateway

Usage:
  gatezero run --policy <path> --server <serverId> [--approval-port <port>]
               [--approval-token-env <ENV>] [--webhook-url <url>]
               [--slack-webhook-env <ENV>] [--slack-signing-secret-env <ENV>]
               [--signing-key-env <ENV> | --signing-key-file <path>]
               [--delegation-root-key <root.pub>]...
  gatezero serve --policy <path> --server <serverId> --port <port> --auth-token-env <ENV>
               [--host 127.0.0.1] [...all gatezero run options]
               MCP over Streamable HTTP at http://<host>:<port>/mcp (Bearer auth)
  gatezero keygen --out-dir <dir> [--force]
  gatezero verify-audit --file <path> [--public-key <path>] [--require-signatures]
               [--checkpoint <path>] [--expected-last-hash <hex>]
  gatezero checkpoint --file <path> (--signing-key-env <ENV> | --signing-key-file <path>)
               [--out <path>]
  gatezero export-proof --file <path> --out <path> [--public-key <path>]
               [--checkpoint <path>]
  gatezero verify-proof --bundle <path> [--public-key <path>] [--key-id <id>]
  gatezero verify-receipt --file <receipt.json> --public-key <pub.pem> [--args-json <json>]
  gatezero rollback --receipt <receipt.json> --public-key <pub.pem> --policy <path> --server <id>
               (--signing-key-env <ENV> | --signing-key-file <path>) --actor <name> --reason <text>
               --ledger-dir <dir> [--audit-log <path>] [--out <reversal.json>]
  gatezero claim --receipt <receipt.json> --public-key <pub.pem>
               (--signing-key-env <ENV> | --signing-key-file <path>) --claimant <name>
               --kind <irreversible_action|compensation_failed|dispute> --reason <text>
               [--amount-minor <n> --currency <CUR>] [--reversal <reversal.json>] [--out <claim.json>]
  gatezero verify-reversal --file <reversal.json> --public-key <pub.pem> [--receipt <receipt.json>]
  gatezero verify-claim --file <claim.json> --public-key <pub.pem> [--receipt-public-key <pub.pem>]
  gatezero token mint --signing-key <root.key> --principal <id> --subject <agent>
               --subject-key <agent.pub> --servers <a,b> --tools <x,y>
               (--ttl <seconds> | --expires-at <iso>) [--max-depth <n>] [--out <chain.json>]
  gatezero token delegate --chain <chain.json> --signing-key <issuer.key> --subject <agent>
               --subject-key <agent.pub> --servers <a,b> --tools <x,y>
               [--ttl <seconds> | --expires-at <iso>] [--max-depth <n>] [--out <chain.json>]
  gatezero token verify --chain <chain.json> --delegation-root-key <root.pub>...
               --server <id> --tool <name>
  gatezero kill-switch status --url <url> [--token-env <ENV>]
  gatezero kill-switch trip --reason <text> --actor <name> --url <url> [--token-env <ENV>]
  gatezero kill-switch reset --actor <name> --url <url> [--token-env <ENV>]
  gatezero learn --server <serverId> --out <policy.yaml> [--force] [--passthrough]
               [--credential-env <ENV>]... -- <command> [args...]
  gatezero approve list --url <url> [--token-env <ENV>]
  gatezero approve decide <id> (--allow | --deny) --approver <name> --url <url>
               [--token-env <ENV>] [--comment <text>]
  gatezero scan [path] [--config <file>]... [--json] [--strict] [--probe]
               [--fix [--out-dir <dir>] [--force]]
               Read-only security scan of local MCP client configs (see gatezero scan --help)
  gatezero pin --policy <path> --server <id> [--update]
  gatezero pin --server <id> [--credential-env <ENV>]... -- <command> [args...]
               Print (or write) exact sha256 tool schema pins for a downstream server
  gatezero vault set <name> [--from-env <VAR>] [--vault <path>] [--passphrase-env <ENV>]
  gatezero vault list | remove <name> [--vault <path>] [--passphrase-env <ENV>]
               Encrypted local secret vault (AES-256-GCM + scrypt, default ~/.gatezero/vault.enc).
               The value is read from stdin (or --from-env) and never printed. Passphrase from
               ${VAULT_PASSPHRASE_ENV}; reference secrets as { from: vault, name: <name> }.
  gatezero compliance export --policy <path> [--audit <audit.jsonl>] [--receipts <dir>]
               [--key <private.pem> | --key-env <ENV>] [--public-key <pub.pem>]
               [--framework all|aiuc-1,dora,soc2] [--out <bundle.json>] [--markdown <report.md>] [--strict]
               Ed25519-signed AIUC-1 / EU DORA / SOC 2 evidence bundle (technical controls only)
  gatezero compliance verify <bundle.json> [--public-key <pub.pem>] [--allow-unsigned]
  gatezero a2a run --policy <path> [--port <n>] [--host 127.0.0.1]
               [--signing-key-env <ENV> | --signing-key-file <path>] [--approval-token-env <ENV>] [--approval-port <n>]
               Agent-to-Agent (A2A) gateway: POST /a2a/<peerId> JSON-RPC is authorized, card-pinned,
               taint-checked, metered, scrubbed, audited and receipted (see gatezero a2a --help)
  gatezero a2a pin <agent-url> [--update --policy <path> --peer <id>]
               Print (or write) the sha256 card_pin of an A2A Agent Card after a poisoning check

The approval token is read from --token-env / --approval-token-env
(default ${DEFAULT_TOKEN_ENV}).
`;

class UsageError extends Error {}

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err));

type OptionSpec = { type: "string" | "boolean"; multiple?: boolean };
type ParsedValues<T extends Record<string, OptionSpec>> = {
  [K in keyof T]?: T[K] extends { multiple: true } ? string[] : T[K]["type"] extends "string" ? string : boolean;
};

function parse<T extends Record<string, OptionSpec>>(
  args: readonly string[],
  options: T,
  allowPositionals = false,
): { values: ParsedValues<T>; positionals: string[] } {
  try {
    const { values, positionals } = parseArgs({ args: [...args], options, strict: true, allowPositionals });
    return { values: values as ParsedValues<T>, positionals };
  } catch (err: unknown) {
    throw new UsageError(errorMessage(err));
  }
}

function required(value: string | undefined, flag: string): string {
  if (value === undefined || value.length === 0) throw new UsageError(`Missing required option ${flag}`);
  return value;
}

/** Read a small text file given on the command line (keys, checkpoints). */
async function readTextFile(path: string, label: string, maxBytes = 1024 * 1024): Promise<string> {
  let info;
  try {
    info = await stat(path);
  } catch {
    throw new Error(`cannot read ${label} ${path}`);
  }
  if (!info.isFile()) throw new Error(`${label} ${path} is not a regular file`);
  if (info.size > maxBytes) throw new Error(`${label} ${path} is larger than ${maxBytes} bytes`);
  return readFile(path, "utf8");
}

async function readJsonFile(path: string, label: string): Promise<unknown> {
  const text = await readTextFile(path, label);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new Error(`${label} ${path} is not valid JSON`);
  }
}

async function loadPublicKeys(paths: readonly string[]): Promise<PublicVerificationKey[]> {
  const keys: PublicVerificationKey[] = [];
  for (const path of paths) {
    const pem = await readTextFile(resolve(path), "public key", 16 * 1024);
    try {
      keys.push(loadPublicKey(pem));
    } catch (err: unknown) {
      throw new Error(`${resolve(path)}: ${errorMessage(err)}`);
    }
  }
  return keys;
}

/** --signing-key-env / --signing-key-file (mutually exclusive); undefined if neither. */
async function signingKeyFrom(values: { "signing-key-env"?: string | boolean; "signing-key-file"?: string | boolean }, io: CliIO): Promise<SigningKey | undefined> {
  const env = values["signing-key-env"];
  const file = values["signing-key-file"];
  if (typeof env === "string" && typeof file === "string") throw new UsageError("Use only one of --signing-key-env or --signing-key-file");
  if (typeof env === "string") return loadSigningKey({ from: "env", key: env }, { env: io.env });
  if (typeof file === "string") return loadSigningKey({ from: "file", key: resolve(file) });
  return undefined;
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

/** Flags shared by `run` (stdio) and `serve` (Streamable HTTP). */
const GATEWAY_FLAGS = {
  policy: { type: "string" },
  server: { type: "string" },
  "approval-port": { type: "string" },
  "approval-token-env": { type: "string" },
  "webhook-url": { type: "string" },
  "slack-webhook-env": { type: "string" },
  "slack-signing-secret-env": { type: "string" },
  "signing-key-env": { type: "string" },
  "signing-key-file": { type: "string" },
  "delegation-root-key": { type: "string", multiple: true },
} as const satisfies Record<string, OptionSpec>;

type GatewayFlagValues = ParsedValues<typeof GATEWAY_FLAGS>;

/** Everything `run` and `serve` share: one Gateway and the services around it. */
interface GatewayStack {
  readonly gateway: Gateway;
  readonly audit: AuditLogger;
  readonly downstream: DownstreamConnection;
  readonly approvalApi: ApprovalServer;
}

/**
 * Build the complete enforcement stack (policy, secrets, signed audit log,
 * approvals, breaker, delegation keys, downstream connection, Gateway).
 * Returns an exit code on any failure (fail-closed: nothing is served).
 */
async function startGatewayStack(values: GatewayFlagValues, io: CliIO, log: (message: string) => void): Promise<GatewayStack | number> {
  const fail = (message: string): number => {
    log(`startup failed (fail-closed): ${message}`);
    return 1;
  };
  if (values["signing-key-env"] !== undefined && values["signing-key-file"] !== undefined) {
    throw new UsageError("Use only one of --signing-key-env or --signing-key-file");
  }
  const policyPath = resolve(required(values.policy, "--policy"));
  const serverId = required(values.server, "--server");
  const portText = values["approval-port"] ?? "0";
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port > 65535) throw new UsageError(`Invalid --approval-port: ${portText}`);


  // 1. Policy
  const loadResult = await loadPolicyFromFile(policyPath);
  if (!loadResult.ok) return fail(loadResult.error.message);
  const loaded = loadResult.value;
  const { policy } = loaded;
  const server = Object.hasOwn(policy.servers, serverId) ? policy.servers[serverId] : undefined;
  if (server === undefined) return fail(`server "${serverId}" is not defined in the policy`);
  if (server.transport === "http") log(`downstream "${serverId}" is a remote Streamable HTTP server: ${new URL(server.url).origin}`);
  if (policy.audit === undefined) return fail("the policy must define an `audit` section");
  const baseDir = dirname(policyPath);

  // 1b. Delegation root keys (public). A server that requires delegation needs at least one.
  let rootKeys: PublicVerificationKey[];
  try {
    rootKeys = await loadPublicKeys(values["delegation-root-key"] ?? []);
  } catch (err: unknown) {
    return fail(`--delegation-root-key: ${errorMessage(err)}`);
  }
  if (server.require_delegation && rootKeys.length === 0) {
    return fail(`server "${serverId}" has require_delegation: true but no --delegation-root-key was given`);
  }

  // 2a. Encrypted vault (only if the policy references it) + credential broker
  let vault: Vault | undefined;
  if (policyNeedsVault(policy)) {
    try {
      vault = await Vault.open(vaultPathFrom(io.env), vaultPassphraseFrom(io.env));
    } catch (err: unknown) {
      return fail(`vault: ${err instanceof VaultError ? err.message : "cannot open the vault"}`);
    }
  }
  let broker: CredentialBroker | undefined;
  if (policy.broker !== undefined) {
    try {
      broker = await CredentialBroker.fromPolicy(policy, { baseDir, env: io.env, vault });
    } catch (err: unknown) {
      return fail(`credential broker: ${errorMessage(err)}`);
    }
  }

  // 2b. Credentials (resolved before anything starts; never logged)
  let secrets;
  try {
    secrets = await resolveServerCredentials(policy, serverId, { baseDir, env: io.env, vault, broker });
  } catch (err: unknown) {
    return fail(err instanceof SecretResolutionError ? err.message : `cannot resolve credentials: ${errorMessage(err)}`);
  }

  // 3. Audit log (full chain + signature verification on startup)
  let signer: SigningKey | undefined;
  try {
    signer = await signingKeyFrom(values, io);
  } catch (err: unknown) {
    if (err instanceof UsageError) throw err;
    return fail(err instanceof SigningKeyError ? err.message : "cannot load the signing key");
  }
  const redaction = redactionFrom(policy);
  let audit: AuditLogger;
  try {
    audit = await AuditLogger.open({
      path: resolve(baseDir, policy.audit.path),
      redaction,
      verifyOnOpen: true,
      ...(signer !== undefined ? { signer } : {}),
    });
  } catch (err: unknown) {
    return fail(`audit log: ${errorMessage(err)}`);
  }
  log(signer !== undefined ? `audit entries are signed with Ed25519 key ${signer.keyId}` : "audit entries are NOT signed (pass --signing-key-file to enable)");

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
  // Circuit breaker / kill-switch, shared by the gateway and the /kill-switch API.
  const breaker = new CircuitBreaker(policy.limits ?? {});
  // Budget envelope (if the policy has one), shared by the gateway and GET /budget.
  const ledger = policy.budget !== undefined ? new BudgetLedger(policy.budget) : undefined;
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
  // Slack app signing secret (from env, never argv): enables signed one-click buttons.
  let slackSigningSecret: string | undefined;
  const signingSecretEnv = values["slack-signing-secret-env"];
  if (signingSecretEnv !== undefined) {
    const secret = io.env[signingSecretEnv];
    if (secret === undefined || secret.trim().length === 0) {
      return fail(`environment variable ${signingSecretEnv} (Slack signing secret) is not set`);
    }
    slackSigningSecret = secret.trim();
  }
  const slackEnv = values["slack-webhook-env"];
  if (slackSigningSecret !== undefined && slackEnv === undefined) {
    log("warning: --slack-signing-secret-env without --slack-webhook-env: the interactions endpoint is mounted but no messages with buttons are sent");
  }
  if (slackEnv !== undefined) {
    // Read from the environment so the webhook URL (which embeds its own secret) never shows up in argv / ps.
    const slackUrl = io.env[slackEnv];
    if (slackUrl === undefined || slackUrl.length === 0) return fail(`environment variable ${slackEnv} (Slack webhook URL) is not set`);
    try {
      notifiers.push(
        createSlackWebhookNotifier(slackUrl, {
          approvalUrl: () => approvalServer?.url,
          tokenEnv: tokenEnv ?? DEFAULT_TOKEN_ENV,
          interactive: slackSigningSecret !== undefined,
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
      killSwitch: breaker,
      ...(ledger !== undefined ? { budget: ledger } : {}),
      ...(slackSigningSecret !== undefined ? { slackSigningSecret } : {}),
      ...(onRequestCreated !== undefined ? { onRequestCreated, notifyFailurePolicy: "deny" as const } : {}),
      onNotifyError: (id, err) => log(`approval notification failed for ${id}: ${errorMessage(err)}`),
    });
  } catch (err: unknown) {
    return fail(`approval server: ${errorMessage(err)}`);
  }
  const approvalApi: ApprovalServer = approvalServer;

  // 6. Downstream MCP server (minimal env + this server's credentials only)
  let downstream: DownstreamConnection;
  const isolationConfig = server.transport !== "http" ? server.isolation : undefined;
  const auditIsolation = async (eventType: "process_isolation_applied" | "isolation_degraded" | "isolation_violation", reason: string, details: AuditEvent["isolation"]): Promise<void> => {
    await audit.log({
      eventType,
      requestId: randomUUID(),
      server: serverId,
      tool: "",
      policyHash: loaded.policyHash,
      reason,
      arguments: {},
      ...(eventType === "isolation_violation" ? { effect: "deny" as const } : {}),
      isolation: details,
    });
  };
  const isolationBase = (code?: string): AuditEvent["isolation"] => ({
    envMode: isolationConfig?.env_mode ?? "minimal",
    sandbox: "none",
    osSandbox: isolationConfig?.os_sandbox ?? "off",
    cwdConfined: isolationConfig?.allowed_cwd !== undefined,
    ...(code !== undefined ? { code } : {}),
  });
  try {
    downstream = await connectDownstream({
      config: server,
      secrets,
      parentEnv: io.env,
      baseDir,
      onClose: () => log(`downstream server "${serverId}" disconnected; tool calls will fail closed`),
      onIsolationViolation: (event) => {
        log(`isolation violation on "${serverId}": ${event.message}; tool calls will fail closed`);
        auditIsolation("isolation_violation", event.message, isolationBase(event.code)).catch((err: unknown) => log(`could not audit isolation violation: ${errorMessage(err)}`));
      },
    });
  } catch (err: unknown) {
    await approvalApi.close();
    if (err instanceof IsolationError) {
      try {
        await auditIsolation("isolation_violation", err.message, isolationBase(err.code));
      } catch (auditErr: unknown) {
        log(`could not audit isolation violation: ${errorMessage(auditErr)}`);
      }
    }
    return fail(`cannot ${server.transport === "http" ? "connect to" : "start"} downstream server "${serverId}": ${errorMessage(err)}`);
  }
  const plan = downstream.isolation;
  if (plan !== undefined) {
    const details: AuditEvent["isolation"] = {
      envMode: plan.envMode,
      sandbox: plan.sandbox,
      osSandbox: plan.osSandbox,
      cwdConfined: plan.cwd !== undefined,
      maxOutputBytes: plan.maxOutputBytes,
      ...(plan.callTimeoutMs !== undefined ? { callTimeoutMs: plan.callTimeoutMs } : {}),
    };
    try {
      if (plan.degraded) {
        await auditIsolation("isolation_degraded", `OS sandbox unavailable (${plan.degradedReason ?? "unknown"}): cross-platform isolation only`, details);
        log(`WARNING: os_sandbox auto degraded for "${serverId}": ${plan.degradedReason ?? "unknown"}; strict env, cwd confinement, output cap and timeout still apply`);
      }
      await auditIsolation("process_isolation_applied", `stdio isolation: env ${plan.envMode}, sandbox ${plan.sandbox}${plan.cwd !== undefined ? ", cwd confined" : ""}`, details);
    } catch (err: unknown) {
      await downstream.close().catch(() => undefined);
      await approvalApi.close();
      return fail(`audit log write failed: ${errorMessage(err)}`);
    }
    log(`process isolation: env ${plan.envMode}, OS sandbox ${plan.sandbox}${plan.degraded ? " (degraded)" : ""}, max output ${plan.maxOutputBytes} bytes${plan.callTimeoutMs !== undefined ? `, call timeout ${plan.callTimeoutMs} ms` : ""}`);
  }

  // 7. The one Gateway (same pipeline for stdio and HTTP)
  if (rootKeys.length > 0) log(`delegation root keys trusted: ${rootKeys.map((k) => k.keyId).join(", ")}`);
  const gateway = new Gateway({
    loaded,
    serverId,
    audit,
    approvals,
    downstream,
    redaction,
    secrets,
    log,
    breaker,
    ...(ledger !== undefined ? { ledger } : {}),
    ...(broker !== undefined ? { broker } : {}),
    delegation: { trustedRootKeys: rootKeys },
  });

  log(`GateZero ${VERSION} | policy ${policy.name} (sha256 ${loaded.policyHash.slice(0, 16)}...) | server ${serverId}`);
  log(`audit log: ${audit.path} (resuming at seq ${audit.seq})`);
  if (policy.broker !== undefined) {
    const providers = Object.entries(policy.broker.providers).map(([id, p]) => `${id} (${p.type === "oauth2" ? p.grant_type : "ephemeral"})`);
    log(`credential broker: ${providers.join(", ")} | tokens are minted per call, never shown to the agent`);
  }
  const pinning = gateway.schemaPinning;
  if (pinning !== undefined) {
    log(`tool schema pinning: ${pinning.mode} | ${pinning.pins.size} pinned tool(s) | poisoning detection ${pinning.detectPoisoning ? "on" : "off"}`);
  }
  log(`approval server: ${approvalApi.url}`);
  log(`web console: ${approvalApi.url}/ (paste the approval token to unlock)`);
  if (slackSigningSecret !== undefined) {
    log(`slack interactions: POST ${approvalApi.url}/webhooks/slack/interactions (expose it through a tunnel; requests are HMAC-verified)`);
  }
  const limits = policy.limits;
  log(
    limits === undefined
      ? "limits: none configured (kill-switch still available)"
      : `limits: ${[
          limits.max_calls_per_minute !== undefined ? `${limits.max_calls_per_minute}/min` : null,
          limits.max_consecutive_denies !== undefined ? `trip after ${limits.max_consecutive_denies} consecutive denies` : null,
          limits.tool_limits !== undefined ? `${limits.tool_limits.length} tool limit(s)` : null,
          limits.cooldown_seconds ? `cooldown ${limits.cooldown_seconds}s` : "manual reset",
        ]
          .filter((x) => x !== null)
          .join(", ")}`,
  );
  const budget = policy.budget;
  log(
    budget === undefined
      ? "budget: none configured"
      : `budget: ${formatMinor(budget.window_limit_minor, budget.currency)} per ${budget.window_seconds}s, max ${formatMinor(budget.max_per_call_minor, budget.currency)} per call${budget.approval_threshold_minor !== undefined ? `, human approval above ${formatMinor(budget.approval_threshold_minor, budget.currency)}` : ""} (${budget.cost_extractors.length} cost extractor(s))`,
  );
  if (tokenEnv === undefined) {
    log(`ephemeral approval token (valid until exit): ${token}`);
    log(`  in another terminal:  export ${DEFAULT_TOKEN_ENV}=<token above>`);
    log(`  then:                 gatezero approve list --url ${approvalApi.url}`);
  } else {
    log(`  approve from another terminal: gatezero approve list --url ${approvalApi.url} --token-env ${tokenEnv}`);
  }


  return { gateway, audit, downstream, approvalApi };
}

async function closeStack(stack: GatewayStack, extra: [string, () => Promise<void>][], log: (message: string) => void): Promise<void> {
  const steps: [string, () => Promise<void>][] = [
    ...extra,
    ["downstream", () => stack.downstream.close()],
    ["approval server", () => stack.approvalApi.close()],
    ["audit log", () => stack.audit.flush()],
  ];
  for (const [name, step] of steps) {
    try {
      await step();
    } catch (err: unknown) {
      log(`error closing ${name}: ${errorMessage(err)}`);
    }
  }
}

/** Resolve on SIGINT / SIGTERM (and any extra trigger). */
function waitForShutdown(register?: (stop: () => void) => void): { stopped: Promise<void>; dispose: () => void } {
  let finish: (() => void) | undefined;
  const stopped = new Promise<void>((resolveStop) => {
    finish = resolveStop;
  });
  const stop = (): void => finish?.();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  register?.(stop);
  return {
    stopped,
    dispose: () => {
      process.off("SIGINT", stop);
      process.off("SIGTERM", stop);
    },
  };
}

async function runCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, GATEWAY_FLAGS);
  const log = (message: string): void => void io.stderr.write(`[gatezero] ${message}\n`);
  const stack = await startGatewayStack(values, io, log);
  if (typeof stack === "number") return stack;

  const mcpServer = createGatewayServer(stack.gateway);
  const shutdown = waitForShutdown((stop) => {
    process.stdin.once("end", stop);
    mcpServer.onclose = stop;
  });
  await mcpServer.connect(new StdioServerTransport());
  await shutdown.stopped;

  log("shutting down");
  shutdown.dispose();
  await closeStack(stack, [["mcp server", () => mcpServer.close()]], log);
  return 0;
}

// ---------------------------------------------------------------------------
// serve (Streamable HTTP)
// ---------------------------------------------------------------------------

async function serveCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    ...GATEWAY_FLAGS,
    port: { type: "string" },
    host: { type: "string" },
    "auth-token-env": { type: "string" },
  });
  const portText = required(values.port, "--port");
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port > 65535) throw new UsageError(`Invalid --port: ${portText}`);
  const authEnv = required(values["auth-token-env"], "--auth-token-env");
  const host = values.host ?? "127.0.0.1";
  const log = (message: string): void => void io.stderr.write(`[gatezero] ${message}\n`);
  const fail = (message: string): number => {
    log(`startup failed (fail-closed): ${message}`);
    return 1;
  };

  // Validate the client token BEFORE anything else starts.
  const authToken = io.env[authEnv];
  if (authToken === undefined || authToken.length === 0) return fail(`environment variable ${authEnv} (MCP client Bearer token) is not set`);
  if (authToken.length < MIN_TOKEN_LENGTH) return fail(`Bearer token in ${authEnv} must be at least ${MIN_TOKEN_LENGTH} characters`);
  if (authToken === (values["approval-token-env"] !== undefined ? io.env[values["approval-token-env"]] : undefined)) {
    return fail("the MCP client token and the approval token must be different (agents must never be able to approve)");
  }

  const stack = await startGatewayStack(values, io, log);
  if (typeof stack === "number") return stack;

  let http: HttpGateway;
  try {
    http = await startHttpGateway({ gateway: stack.gateway, authToken, host, port, log, serverInfo: { name: "gatezero", version: VERSION } });
  } catch (err: unknown) {
    await closeStack(stack, [], log);
    return fail(`cannot listen on ${host}:${port}: ${errorMessage(err)}`);
  }
  log(`MCP Streamable HTTP endpoint: ${http.url} (Authorization: Bearer token from ${authEnv})`);
  if (!isLoopbackHost(host)) {
    log(`WARNING: bound to non-loopback address ${host} over PLAIN HTTP. Put a TLS-terminating reverse proxy in front;`);
    log("         the Bearer token and all tool traffic are otherwise sent unencrypted.");
  }

  const shutdown = waitForShutdown();
  await shutdown.stopped;
  log("shutting down");
  shutdown.dispose();
  await closeStack(stack, [["http gateway", () => http.close()]], log);
  return 0;
}

// ---------------------------------------------------------------------------
// verify-audit
// ---------------------------------------------------------------------------

async function verifyCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    file: { type: "string" },
    "expected-last-hash": { type: "string" },
    "public-key": { type: "string" },
    "require-signatures": { type: "boolean" },
    checkpoint: { type: "string" },
  });
  const file = resolve(required(values.file, "--file"));
  if (values["require-signatures"] === true && values["public-key"] === undefined) {
    throw new UsageError("--require-signatures needs --public-key");
  }
  if (values.checkpoint !== undefined && values["public-key"] === undefined) throw new UsageError("--checkpoint needs --public-key");
  const options: VerifyOptions = {
    ...(values["expected-last-hash"] !== undefined ? { expectedLastHash: values["expected-last-hash"] } : {}),
    ...(values["public-key"] !== undefined
      ? { publicKeyPem: await readTextFile(resolve(values["public-key"]), "public key", 16 * 1024), requireSignatures: true }
      : {}),
    ...(values.checkpoint !== undefined ? { checkpoint: await readJsonFile(resolve(values.checkpoint), "checkpoint") } : {}),
  };
  const result = await verifyAuditLog(file, options);
  if (result.valid) {
    const signatures =
      result.signatureStatus === "verified"
        ? `verified (Ed25519 key ${result.keyId ?? "?"})`
        : result.signatureStatus === "unverified"
          ? "present but NOT verified (pass --public-key)"
          : "none (unsigned log)";
    io.stdout.write(
      [
        "OK: audit log is valid",
        `  file:       ${file}`,
        `  entries:    ${result.entryCount}`,
        `  last:       ${result.lastHash}`,
        `  signatures: ${signatures}`,
        ...(result.checkpointSeq !== null ? [`  checkpoint: signed checkpoint at seq ${result.checkpointSeq} matches`] : []),
        "",
      ].join("\n"),
    );
    return 0;
  }
  io.stdout.write(`INVALID: audit log failed verification\n  file:   ${file}\n  line:   ${result.failedLine}\n  reason: ${result.reason}\n`);
  return 1;
}

// ---------------------------------------------------------------------------
// keygen
// ---------------------------------------------------------------------------

export const PRIVATE_KEY_FILE = "gatezero-signing.key";
export const PUBLIC_KEY_FILE = "gatezero-signing.pub";

async function exists(path: string): Promise<boolean> {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

async function keygenCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, { "out-dir": { type: "string" }, force: { type: "boolean" } });
  const dir = resolve(required(values["out-dir"], "--out-dir"));
  const privatePath = join(dir, PRIVATE_KEY_FILE);
  const publicPath = join(dir, PUBLIC_KEY_FILE);
  const force = values.force === true;
  if (!force) {
    for (const path of [privatePath, publicPath]) {
      if (await exists(path)) {
        io.stderr.write(`error: ${path} already exists; refusing to overwrite a signing key (use --force to replace it)\n`);
        return 1;
      }
    }
  }
  const pair = generateSigningKeyPair();
  await mkdir(dir, { recursive: true });
  // Private key: created with mode 0600 ("wx" = never follow/overwrite unless --force).
  const handle = await open(privatePath, force ? "w" : "wx", 0o600);
  try {
    await handle.writeFile(pair.privateKeyPem, "utf8");
  } finally {
    await handle.close();
  }
  await chmod(privatePath, 0o600); // also tightens a pre-existing file replaced with --force
  await writeFile(publicPath, pair.publicKeyPem, { encoding: "utf8", mode: 0o644, flag: force ? "w" : "wx" });

  io.stdout.write(
    [
      "Generated an Ed25519 audit signing key",
      `  keyId:       ${pair.keyId}`,
      `  private key: ${privatePath}  (secret: keep it on the gateway host only)`,
      `  public key:  ${publicPath}  (share with auditors)`,
      ...(process.platform === "win32"
        ? ["  note: file modes are not enforced on Windows; restrict the private key with icacls."]
        : []),
      "",
      "Sign every audit entry:",
      `  gatezero run --policy <policy.yaml> --server <id> --signing-key-file ${privatePath}`,
      "Verify signatures:",
      `  gatezero verify-audit --file <audit.jsonl> --public-key ${publicPath} --require-signatures`,
      "Record a signed checkpoint (store it outside the gateway host):",
      `  gatezero checkpoint --file <audit.jsonl> --signing-key-file ${privatePath} --out <checkpoint.json>`,
      "",
    ].join("\n"),
  );
  return 0;
}

// ---------------------------------------------------------------------------
// checkpoint
// ---------------------------------------------------------------------------

async function checkpointCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    file: { type: "string" },
    out: { type: "string" },
    "signing-key-env": { type: "string" },
    "signing-key-file": { type: "string" },
  });
  const file = resolve(required(values.file, "--file"));
  let signer: SigningKey | undefined;
  try {
    signer = await signingKeyFrom(values, io);
  } catch (err: unknown) {
    if (err instanceof UsageError) throw err;
    io.stderr.write(`error: ${err instanceof SigningKeyError ? err.message : "cannot load the signing key"}\n`);
    return 1;
  }
  if (signer === undefined) throw new UsageError("checkpoint needs --signing-key-env or --signing-key-file");

  // Only checkpoint a log that fully verifies against this key.
  const lines = await readAuditLogLines(file);
  const result = verifyAuditLines(lines, { publicKeyPem: signer.publicKeyPem, requireSignatures: true });
  if (!result.valid) {
    io.stderr.write(`error: refusing to checkpoint: line ${result.failedLine}: ${result.reason}\n`);
    return 1;
  }
  const lastLine = lines.at(-1);
  const last = lastLine !== undefined ? checkEntryLine(lastLine) : undefined;
  const checkpoint = createSignedCheckpoint(
    {
      seq: result.entryCount,
      lastHash: result.lastHash,
      policyHash: last?.ok === true ? last.entry.policyHash : "",
      timestamp: new Date(),
    },
    signer,
  );
  const json = `${JSON.stringify(checkpoint, null, 2)}\n`;
  if (values.out !== undefined) {
    await writeFile(resolve(values.out), json, "utf8");
    io.stdout.write(`Signed checkpoint at seq ${checkpoint.seq} written to ${resolve(values.out)}\n`);
  } else {
    io.stdout.write(json);
  }
  return 0;
}

// ---------------------------------------------------------------------------
// export-proof / verify-proof
// ---------------------------------------------------------------------------

async function exportProofCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    file: { type: "string" },
    out: { type: "string" },
    "public-key": { type: "string" },
    checkpoint: { type: "string" },
  });
  const file = resolve(required(values.file, "--file"));
  const out = resolve(required(values.out, "--out"));
  const bundle = await exportProofBundle({
    auditFilePath: file,
    generatorVersion: VERSION,
    ...(values["public-key"] !== undefined
      ? { publicKeyPem: await readTextFile(resolve(values["public-key"]), "public key", 16 * 1024) }
      : {}),
    ...(values.checkpoint !== undefined ? { checkpoint: await readJsonFile(resolve(values.checkpoint), "checkpoint") } : {}),
  });
  await writeFile(out, serializeProofBundle(bundle), "utf8");
  const s = bundle.verificationSummary;
  io.stdout.write(
    [
      `Proof bundle written to ${out}`,
      `  entries:    ${s.entryCount} (${s.firstTimestamp ?? "-"} .. ${s.lastTimestamp ?? "-"})`,
      `  decisions:  allow ${s.decisionCounts.allow}, deny ${s.decisionCounts.deny}, require_approval ${s.decisionCounts.require_approval}`,
      `  signatures: ${s.signatureStatus}${s.keyId !== null ? ` (key ${s.keyId})` : ""}`,
      `  checkpoint: ${s.checkpointSeq !== null ? `seq ${s.checkpointSeq}` : "none"}`,
      `  bundleHash: ${bundle.bundleHash}`,
      "",
    ].join("\n"),
  );
  return 0;
}

// ---------------------------------------------------------------------------
// verify-receipt
// ---------------------------------------------------------------------------

/**
 * Accepts a bare receipt, or a whole CallToolResult carrying one in
 * `_meta.gatezero.receipt` (then the result itself is checked against resultHash).
 */
function extractReceipt(value: unknown): { receipt: unknown; result?: unknown } {
  if (typeof value === "object" && value !== null && Object.hasOwn(value, "_meta")) {
    const meta = (value as { _meta?: unknown })._meta;
    if (typeof meta === "object" && meta !== null && Object.hasOwn(meta, "gatezero")) {
      const gz = (meta as { gatezero?: unknown }).gatezero;
      if (typeof gz === "object" && gz !== null && Object.hasOwn(gz, "receipt")) {
        return { receipt: (gz as { receipt?: unknown }).receipt, result: value };
      }
    }
  }
  return { receipt: value };
}

async function verifyReceiptCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, { file: { type: "string" }, "public-key": { type: "string" }, "args-json": { type: "string" } });
  const path = resolve(required(values.file, "--file"));
  const keyPath = resolve(required(values["public-key"], "--public-key"));
  let expectedArgs: unknown;
  if (values["args-json"] !== undefined) {
    try {
      expectedArgs = JSON.parse(values["args-json"]) as unknown;
    } catch {
      throw new UsageError("--args-json is not valid JSON");
    }
  }
  const { receipt, result } = extractReceipt(await readJsonFile(path, "receipt"));
  const verified = verifyActionReceipt(receipt, {
    publicKeyPem: await readTextFile(keyPath, "public key", 16 * 1024),
    ...(values["args-json"] !== undefined ? { expectedArgs } : {}),
    ...(result !== undefined ? { expectedResult: result } : {}),
  });
  if (!verified.ok) {
    io.stdout.write(`INVALID: action receipt failed verification\n  file:   ${path}\n  code:   ${verified.code}\n  reason: ${verified.reason}\n`);
    return 1;
  }
  const r = verified.receipt;
  const d = r.delegation;
  io.stdout.write(
    [
      "OK: action receipt is valid",
      `  receipt:    ${r.receiptId} (issued ${r.issuedAt})`,
      `  call:       ${r.server}/${r.tool} (requestId ${r.requestId})${r.isError ? " [returned an error]" : ""}`,
      `  policy:     ${r.policyHash} (rule ${r.matchedRuleId}, effect ${r.effect})`,
      `  approval:   ${r.approval !== undefined ? `${r.approval.approverId} at ${r.approval.approvedAt} (approvalId ${r.approval.approvalId})` : "none (allowed by policy)"}`,
      `  delegation: ${d !== undefined ? `${d.chainPath.join(" -> ")} (root ${d.rootPrincipal}, depth ${d.depth})` : "none"}`,
      `  spend:      ${r.spend !== undefined ? formatMinor(r.spend.amountMinor, r.spend.currency) : "none (unmetered)"}`,
      `  audit link: seq ${r.auditSeq}, entryHash ${r.auditEntryHash}`,
      `  integrity:  ${r.integrity ?? "not recorded"}${r.declassifiedBy !== undefined ? ` (declassified by ${r.declassifiedBy})` : ""}`,
      `  reversible: ${r.reversibility ?? "not recorded"}${r.compensationPlan !== undefined ? ` (compensation ${r.compensationPlan.tool} until ${r.compensationPlan.expiresAt})` : ""}`,
      `  owner:      ${formatAccountability(r.accountability)}`,
      `  arguments:  ${values["args-json"] !== undefined ? "MATCH (--args-json hashes to argsHash)" : `argsHash ${r.argsHash} (pass --args-json to check)`}`,
      `  result:     ${result !== undefined ? "MATCH (the result in the file hashes to resultHash)" : `resultHash ${r.resultHash}`}`,
      `  signature:  verified (Ed25519 key ${r.keyId})`,
      "",
    ].join("\n"),
  );
  return 0;
}

function formatAccountability(a: { owner: string; liabilityCapMinor?: number | undefined; currency?: string | undefined } | undefined): string {
  if (a === undefined) return "not recorded";
  return a.liabilityCapMinor !== undefined && a.currency !== undefined ? `${a.owner} (liability cap ${formatMinor(a.liabilityCapMinor, a.currency)})` : a.owner;
}

/** Write JSON to --out (never overwriting an existing file), or to stdout. */
async function writeJsonOut(path: string | undefined, value: unknown, io: CliIO): Promise<void> {
  const json = `${JSON.stringify(value, null, 2)}\n`;
  if (path === undefined) io.stdout.write(json);
  else await writeFile(resolve(path), json, { mode: 0o600, flag: "wx" });
}

const publicKeyText = async (path: string | undefined, flag: string): Promise<string> =>
  readTextFile(resolve(required(path, flag)), "public key", 16 * 1024);

// ---------------------------------------------------------------------------
// rollback / claim / verify-reversal / verify-claim
// ---------------------------------------------------------------------------

async function rollbackCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    receipt: { type: "string" },
    "public-key": { type: "string" },
    policy: { type: "string" },
    server: { type: "string" },
    "signing-key-env": { type: "string" },
    "signing-key-file": { type: "string" },
    actor: { type: "string" },
    reason: { type: "string" },
    "ledger-dir": { type: "string" },
    "audit-log": { type: "string" },
    out: { type: "string" },
  });
  const receiptPath = resolve(required(values.receipt, "--receipt"));
  const publicKeyPem = await publicKeyText(values["public-key"], "--public-key");
  const policyPath = resolve(required(values.policy, "--policy"));
  const serverId = required(values.server, "--server");
  const actor = required(values.actor, "--actor");
  const reason = required(values.reason, "--reason");
  const ledgerDir = resolve(required(values["ledger-dir"], "--ledger-dir"));
  const signer = await signingKeyFrom(values, io);
  if (signer === undefined) throw new UsageError("rollback needs --signing-key-env or --signing-key-file (it signs the reversal receipt)");
  const { receipt } = extractReceipt(await readJsonFile(receiptPath, "receipt"));

  const loadResult = await loadPolicyFromFile(policyPath);
  if (!loadResult.ok) throw new Error(loadResult.error.message);
  const { policy } = loadResult.value;
  const server = Object.hasOwn(policy.servers, serverId) ? policy.servers[serverId] : undefined;
  if (server === undefined) throw new Error(`server "${serverId}" is not defined in the policy`);
  const secrets = await resolveServerCredentials(policy, serverId, { baseDir: dirname(policyPath), env: io.env });
  const downstream = await connectDownstream({ config: server, secrets, parentEnv: io.env });
  let outcome;
  try {
    outcome = await executeRollback({
      receipt,
      publicKeyPem,
      signer,
      // Only the sealed tool + arguments from the signed receipt are ever called.
      executor: (tool, toolArgs) => downstream.callTool(tool, toolArgs, { timeoutMs: 60_000 }),
      ledger: new FileReversalLedger(ledgerDir),
      actor,
      reason,
      server: serverId,
      ...(values["audit-log"] !== undefined ? { auditLog: { path: resolve(values["audit-log"]), publicKeyPem } } : {}),
    });
  } finally {
    await downstream.close();
  }
  if (outcome.reversal !== undefined && (outcome.ok || outcome.code === "COMPENSATION_FAILED")) await writeJsonOut(values.out, outcome.reversal, io);
  if (!outcome.ok) {
    io.stderr.write(`ROLLBACK REFUSED: ${outcome.code}\n  ${outcome.reason}\n`);
    return 1;
  }
  const r = outcome.reversal;
  io.stderr.write(`OK: compensated with ${r.server}/${r.tool} (reversal ${r.reversalId} for receipt ${r.originalReceiptId})\n`);
  return 0;
}

async function claimCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    receipt: { type: "string" },
    "public-key": { type: "string" },
    "signing-key-env": { type: "string" },
    "signing-key-file": { type: "string" },
    claimant: { type: "string" },
    kind: { type: "string" },
    reason: { type: "string" },
    "amount-minor": { type: "string" },
    currency: { type: "string" },
    reversal: { type: "string" },
    out: { type: "string" },
  });
  const kind = required(values.kind, "--kind");
  if (!(CLAIM_KINDS as readonly string[]).includes(kind)) throw new UsageError(`--kind must be one of ${CLAIM_KINDS.join(", ")}`);
  const signer = await signingKeyFrom(values, io);
  if (signer === undefined) throw new UsageError("claim needs --signing-key-env or --signing-key-file");
  if ((values["amount-minor"] === undefined) !== (values.currency === undefined)) throw new UsageError("--amount-minor and --currency go together");
  let claimedAmount: { amountMinor: number; currency: string } | undefined;
  if (values["amount-minor"] !== undefined && values.currency !== undefined) {
    if (!/^\d{1,15}$/.test(values["amount-minor"])) throw new UsageError("--amount-minor must be a non-negative integer (minor units, e.g. cents)");
    claimedAmount = { amountMinor: Number(values["amount-minor"]), currency: values.currency };
  }
  const { receipt } = extractReceipt(await readJsonFile(resolve(required(values.receipt, "--receipt")), "receipt"));
  const result = createRemediationClaim({
    receipt,
    receiptPublicKeyPem: await publicKeyText(values["public-key"], "--public-key"),
    signer,
    claimant: required(values.claimant, "--claimant"),
    kind: kind as ClaimKind,
    reason: required(values.reason, "--reason"),
    ...(claimedAmount !== undefined ? { claimedAmount } : {}),
    ...(values.reversal !== undefined ? { reversal: await readJsonFile(resolve(values.reversal), "reversal receipt") } : {}),
  });
  if (!result.ok) {
    io.stderr.write(`CLAIM REFUSED: ${result.code}\n  ${result.reason}\n`);
    return 1;
  }
  await writeJsonOut(values.out, result.claim, io);
  io.stderr.write(`OK: remediation claim ${result.claim.claimId} signed (key ${result.claim.keyId})\n`);
  return 0;
}

async function verifyReversalCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, { file: { type: "string" }, "public-key": { type: "string" }, receipt: { type: "string" } });
  const path = resolve(required(values.file, "--file"));
  const original = values.receipt !== undefined ? extractReceipt(await readJsonFile(resolve(values.receipt), "receipt")).receipt : undefined;
  const result = verifyReversalReceipt(await readJsonFile(path, "reversal receipt"), {
    publicKeyPem: await publicKeyText(values["public-key"], "--public-key"),
    ...(original !== undefined ? { originalReceipt: original } : {}),
  });
  if (!result.ok) {
    io.stdout.write(`INVALID: reversal receipt failed verification\n  file:   ${path}\n  code:   ${result.code}\n  reason: ${result.reason}\n`);
    return 1;
  }
  const r: ReversalReceipt = result.reversal;
  io.stdout.write(
    [
      "OK: reversal receipt is valid",
      `  reversal:   ${r.reversalId} (issued ${r.issuedAt})`,
      `  outcome:    ${r.outcome}${r.outcome === "failed" ? " (compensation returned an error: file a remediation claim)" : ""}`,
      `  original:   receipt ${r.originalReceiptId} (sha256 ${r.originalReceiptHash})${original !== undefined ? " - LINK VERIFIED" : " (pass --receipt to check the link)"}`,
      `  policy:     ${r.policyHash}`,
      `  executed:   ${r.server}/${r.tool} (argumentsHash ${r.argumentsHash})`,
      `  by:         ${r.actor}: ${r.reason}`,
      `  signature:  verified (Ed25519 key ${r.keyId})`,
      "",
    ].join("\n"),
  );
  return 0;
}

async function verifyClaimCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, { file: { type: "string" }, "public-key": { type: "string" }, "receipt-public-key": { type: "string" } });
  const path = resolve(required(values.file, "--file"));
  const result = verifyRemediationClaim(await readJsonFile(path, "remediation claim"), {
    publicKeyPem: await publicKeyText(values["public-key"], "--public-key"),
    ...(values["receipt-public-key"] !== undefined ? { receiptPublicKeyPem: await publicKeyText(values["receipt-public-key"], "--receipt-public-key") } : {}),
  });
  if (!result.ok) {
    io.stdout.write(`INVALID: remediation claim failed verification\n  file:   ${path}\n  code:   ${result.code}\n  reason: ${result.reason}\n`);
    return 1;
  }
  const c = result.claim;
  const tainted = c.taintSources !== undefined && c.taintSources.length > 0 ? ` (tainted by ${c.taintSources.map((t) => `${t.server}/${t.tool}`).join(", ")})` : "";
  io.stdout.write(
    [
      "OK: remediation claim is valid",
      `  claim:      ${c.claimId} (issued ${c.issuedAt}) by ${c.claimant}`,
      `  kind:       ${c.kind}: ${c.reason}`,
      `  amount:     ${c.claimedAmount !== undefined ? formatMinor(c.claimedAmount.amountMinor, c.claimedAmount.currency) : "none stated"}`,
      `  action:     ${c.receipt.server}/${c.receipt.tool} (receipt ${c.receipt.receiptId}, rule ${c.receipt.matchedRuleId})`,
      `  policy:     ${c.policyHash}`,
      `  owner:      ${formatAccountability(c.accountability)}`,
      `  reversible: ${c.reversibility ?? "not recorded"}${c.reversal !== undefined ? ` (reversal ${c.reversal.reversalId}: ${c.reversal.outcome})` : ""}`,
      `  integrity:  ${c.integrity ?? "not recorded"}${tainted}`,
      `  signature:  verified (claim key ${c.keyId}, receipt key ${c.receipt.keyId})`,
      "",
    ].join("\n"),
  );
  return 0;
}

async function verifyProofCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, { bundle: { type: "string" }, "public-key": { type: "string" }, "key-id": { type: "string" } });
  const path = resolve(required(values.bundle, "--bundle"));
  const text = await readTextFile(path, "proof bundle", 256 * 1024 * 1024);
  const result = verifyProofBundle(text, {
    ...(values["public-key"] !== undefined
      ? { trustedPublicKeyPem: await readTextFile(resolve(values["public-key"]), "public key", 16 * 1024) }
      : {}),
    ...(values["key-id"] !== undefined ? { trustedKeyId: values["key-id"] } : {}),
  });
  if (!result.valid) {
    io.stdout.write(`INVALID: proof bundle failed verification\n  bundle: ${path}\n  reason: ${result.reason}\n`);
    return 1;
  }
  const trust = {
    pinned: "signatures verified against the trusted key",
    self_asserted: "signatures verified against the key IN the bundle (pin it with --public-key or --key-id)",
    unsigned: "unsigned log: hash chain only",
  }[result.trust];
  io.stdout.write(
    [
      "OK: proof bundle is valid",
      `  bundle:  ${path}`,
      `  entries: ${result.summary.entryCount}`,
      `  trust:   ${result.trust} (${trust})`,
      "",
    ].join("\n"),
  );
  return 0;
}

// ---------------------------------------------------------------------------
// token (delegation chains)
// ---------------------------------------------------------------------------

const csv = (value: string | undefined, flag: string): string[] =>
  required(value, flag)
    .split(",")
    .map((v) => v.trim())
    .filter((v) => v.length > 0);

function intFlag(value: string | undefined, flag: string): number | undefined {
  if (value === undefined) return undefined;
  if (!/^\d+$/.test(value)) throw new UsageError(`${flag} must be a non-negative integer`);
  return Number(value);
}

function timingFlags(values: { ttl?: string | boolean | string[]; "expires-at"?: string | boolean | string[] }): { ttlSeconds?: number; expiresAt?: string } {
  const ttl = typeof values.ttl === "string" ? intFlag(values.ttl, "--ttl") : undefined;
  const expiresAt = typeof values["expires-at"] === "string" ? values["expires-at"] : undefined;
  if (ttl !== undefined && expiresAt !== undefined) throw new UsageError("Use only one of --ttl or --expires-at");
  return { ...(ttl !== undefined ? { ttlSeconds: ttl } : {}), ...(expiresAt !== undefined ? { expiresAt } : {}) };
}

async function readChain(path: string): Promise<unknown[]> {
  const chain = await readJsonFile(resolve(path), "delegation chain");
  if (!Array.isArray(chain)) throw new Error(`delegation chain ${resolve(path)} must be a JSON array of tokens`);
  return chain;
}

async function writeChain(io: CliIO, chain: readonly DelegationToken[], out: string | undefined): Promise<void> {
  const json = `${JSON.stringify(chain, null, 2)}\n`;
  if (out === undefined) {
    io.stdout.write(json);
    return;
  }
  await writeFile(resolve(out), json, "utf8");
  const leaf = chain.at(-1);
  io.stderr.write(
    `Delegation chain (${chain.length} token${chain.length === 1 ? "" : "s"}) written to ${resolve(out)}\n` +
      (leaf !== undefined ? `  ${[leaf.rootPrincipal, ...chain.map((t) => t.subject)].join(" -> ")}\n  expires: ${leaf.expiresAt}\n` : ""),
  );
}

async function tokenCommand(args: readonly string[], io: CliIO): Promise<number> {
  const [action, ...rest] = args;
  const issueFlags = {
    "signing-key": { type: "string" },
    subject: { type: "string" },
    "subject-key": { type: "string" },
    servers: { type: "string" },
    tools: { type: "string" },
    ttl: { type: "string" },
    "expires-at": { type: "string" },
    "max-depth": { type: "string" },
    out: { type: "string" },
  } as const;

  try {
    if (action === "mint") {
      const { values } = parse(rest, { ...issueFlags, principal: { type: "string" } });
      const key = await loadSigningKey({ from: "file", key: resolve(required(values["signing-key"], "--signing-key")) });
      const subjectKey = await readTextFile(resolve(required(values["subject-key"], "--subject-key")), "public key", 16 * 1024);
      const token = createRootDelegation(key, {
        rootPrincipal: required(values.principal, "--principal"),
        subject: required(values.subject, "--subject"),
        subjectPublicKeyPem: subjectKey,
        scope: { servers: csv(values.servers, "--servers"), tools: csv(values.tools, "--tools") },
        maxDepth: intFlag(values["max-depth"], "--max-depth") ?? 1,
        ...timingFlags(values),
      });
      await writeChain(io, [token], values.out);
      return 0;
    }

    if (action === "delegate") {
      const { values } = parse(rest, { ...issueFlags, chain: { type: "string" } });
      const chain = await readChain(required(values.chain, "--chain"));
      const parent = chain.at(-1) as DelegationToken | undefined;
      if (parent === undefined) throw new Error("the delegation chain is empty");
      const key = await loadSigningKey({ from: "file", key: resolve(required(values["signing-key"], "--signing-key")) });
      const subjectKey = await readTextFile(resolve(required(values["subject-key"], "--subject-key")), "public key", 16 * 1024);
      const maxDepth = intFlag(values["max-depth"], "--max-depth");
      const child = delegateToken(parent, key, {
        subject: required(values.subject, "--subject"),
        subjectPublicKeyPem: subjectKey,
        scope: { servers: csv(values.servers, "--servers"), tools: csv(values.tools, "--tools") },
        ...(maxDepth !== undefined ? { maxDepth } : {}),
        ...timingFlags(values),
      });
      await writeChain(io, [...(chain as DelegationToken[]), child], values.out);
      return 0;
    }

    if (action === "verify") {
      const { values } = parse(rest, {
        chain: { type: "string" },
        "delegation-root-key": { type: "string", multiple: true },
        server: { type: "string" },
        tool: { type: "string" },
      });
      const roots = values["delegation-root-key"] ?? [];
      if (roots.length === 0) throw new UsageError("token verify needs at least one --delegation-root-key");
      const result = verifyDelegationChain(await readChain(required(values.chain, "--chain")), {
        trustedRootKeys: await loadPublicKeys(roots),
        server: required(values.server, "--server"),
        tool: required(values.tool, "--tool"),
        now: new Date(),
      });
      if (!result.ok) {
        io.stdout.write(`INVALID: ${result.code} at token ${result.failedIndex}\n  reason: ${result.reason}\n`);
        return 1;
      }
      io.stdout.write(
        [
          "OK: delegation chain is valid for this call",
          `  chain:   ${result.chainPath.join(" -> ")}`,
          `  depth:   ${result.depth}`,
          `  expires: ${result.effectiveExpiresAt}`,
          "",
        ].join("\n"),
      );
      return 0;
    }
  } catch (err: unknown) {
    if (err instanceof UsageError) throw err;
    const message = err instanceof DelegationError ? `${err.code}: ${err.message}` : err instanceof SigningKeyError ? err.message : errorMessage(err);
    io.stderr.write(`error: ${message}\n`);
    return 1;
  }
  throw new UsageError(`Unknown token action: ${action ?? "(none)"} (expected mint, delegate or verify)`);
}

// ---------------------------------------------------------------------------
// kill-switch
// ---------------------------------------------------------------------------

interface PresentedBreakerStatus {
  tripped: boolean;
  manualKillSwitch: boolean;
  reason: string | null;
  trippedAt: string | null;
  actor: string | null;
  consecutiveDenies: number;
  autoResetAt: string | null;
}

function describeBreaker(status: PresentedBreakerStatus): string {
  const state = !status.tripped ? "OPEN FOR TRAFFIC (not tripped)" : status.manualKillSwitch ? "KILL-SWITCH ACTIVE: all calls blocked" : "CIRCUIT BREAKER TRIPPED: all calls blocked";
  return [
    `state:              ${state}`,
    ...(status.tripped
      ? [
          `reason:             ${status.reason ?? "-"}`,
          `tripped at:         ${status.trippedAt ?? "-"} by ${status.actor ?? "-"}`,
          `auto reset:         ${status.autoResetAt ?? "never (manual reset required)"}`,
        ]
      : []),
    `consecutive denies: ${status.consecutiveDenies}`,
    "",
  ].join("\n");
}

async function killSwitchCommand(args: readonly string[], io: CliIO): Promise<number> {
  const [action, ...rest] = args;
  const { values } = parse(rest, {
    url: { type: "string" },
    "token-env": { type: "string" },
    reason: { type: "string" },
    actor: { type: "string" },
  });
  const base = required(values.url, "--url").replace(/\/+$/, "");
  let path: string;
  let init: RequestInit = {};
  switch (action) {
    case "status":
      path = "/kill-switch";
      break;
    case "trip":
      path = "/kill-switch/trip";
      init = { method: "POST", body: JSON.stringify({ reason: required(values.reason, "--reason"), actor: required(values.actor, "--actor") }) };
      break;
    case "reset":
      path = "/kill-switch/reset";
      init = { method: "POST", body: JSON.stringify({ actor: required(values.actor, "--actor") }) };
      break;
    default:
      throw new UsageError(`Unknown kill-switch action: ${action ?? "(none)"} (expected status, trip or reset)`);
  }
  const token = readToken(io, values["token-env"] ?? DEFAULT_TOKEN_ENV);
  const { status, body } = await callApprovalApi(`${base}${path}`, token, init);
  if (status !== 200) {
    io.stderr.write(`error: ${apiError(status, body)}\n`);
    return 1;
  }
  const breakerStatus = (body as { killSwitch: PresentedBreakerStatus }).killSwitch;
  const headline = action === "trip" ? "Kill-switch TRIPPED: every agent call is now denied.\n" : action === "reset" ? "Kill-switch reset: calls are evaluated by policy again.\n" : "";
  io.stdout.write(headline + describeBreaker(breakerStatus));
  return 0;
}

// ---------------------------------------------------------------------------
// learn
// ---------------------------------------------------------------------------

async function learnCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values, positionals } = parse(
    args,
    {
      server: { type: "string" },
      out: { type: "string" },
      force: { type: "boolean" },
      passthrough: { type: "boolean" },
      "credential-env": { type: "string", multiple: true },
    },
    true,
  );
  const passthrough = values.passthrough === true;
  const serverId = required(values.server, "--server");
  const out = resolve(required(values.out, "--out"));
  const [command, ...commandArgs] = positionals;
  if (command === undefined) throw new UsageError("learn needs the downstream server command after --, e.g. -- npx -y @modelcontextprotocol/server-github");
  const credentialEnv = values["credential-env"] ?? [];
  for (const name of credentialEnv) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) throw new UsageError(`Invalid --credential-env name: ${name}`);
  }
  const force = values.force === true;
  const log = (message: string): void => void io.stderr.write(`[gatezero learn] ${message}\n`);

  if (!force && (await exists(out))) {
    log(`${out} already exists; refusing to overwrite (use --force)`);
    return 1;
  }

  let finish: (() => void) | undefined;
  const stopped = new Promise<void>((resolveStop) => {
    finish = resolveStop;
  });
  const stop = (): void => finish?.();

  let session;
  try {
    session = await startLearnSession({ command, args: commandArgs, credentialEnv, parentEnv: io.env, onDownstreamClose: stop, passthrough });
  } catch (err: unknown) {
    log(`cannot start: ${errorMessage(err)}`);
    return 1;
  }

  if (passthrough) {
    log("LEARN MODE --passthrough: NO POLICY IS ENFORCED. Every tool call is forwarded. Use only in a safe development environment.");
  } else {
    log("learn mode (observe-only): tools/list is proxied, every tools/call is DENIED (names are still recorded). Use --passthrough to forward calls in development.");
  }
  log(`recording tool names for server "${serverId}" (argument values are never recorded); stop with Ctrl+C or by closing the client`);

  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  process.stdin.once("end", stop);
  session.server.onclose = stop;
  await session.server.connect(new StdioServerTransport());
  await stopped;
  process.off("SIGINT", stop);
  process.off("SIGTERM", stop);

  const observed = session.observed();
  const calls = session.callCount;
  await session.close().catch((err: unknown) => log(`error closing downstream: ${errorMessage(err)}`));

  let draft;
  try {
    draft = generateDraftPolicy({ serverId, command, args: commandArgs, observedTools: observed, credentialEnv });
  } catch (err: unknown) {
    log(`could not generate a valid policy: ${errorMessage(err)}`);
    return 1;
  }
  try {
    await writeFile(out, draft.yaml, { encoding: "utf8", flag: force ? "w" : "wx" });
  } catch (err: unknown) {
    log(`cannot write ${out}: ${errorMessage(err)}`);
    return 1;
  }
  const c = draft.classification;
  log(`observed ${observed.length} tool(s) across ${calls} call(s); draft policy written to ${out}`);
  log(`  deny (destructive):         ${c.destructive.length > 0 ? c.destructive.join(", ") : "-"} (+ delete_*/remove_*/drop_*/... patterns)`);
  log(`  require_approval (writes):  ${c.write.length > 0 ? c.write.join(", ") : "-"}`);
  log(`  allow (reads):              ${c.read.length > 0 ? c.read.join(", ") : "-"}`);
  if (c.skipped.length > 0) log(`  skipped (default deny):     ${c.skipped.map((x) => x.name).join(", ")}`);
  log(`review it, then: gatezero run --policy ${out} --server ${serverId}`);
  return 0;
}

// ---------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------

const SCAN_USAGE = `gatezero scan - read-only security scanner for local MCP client configs

Usage:
  npx gatezero-core scan [path] [options]

  With no path, scans the current directory (.mcp.json, .cursor/mcp.json,
  .vscode/mcp.json) and the user-level configs of Claude Desktop, Claude Code,
  Cursor and Windsurf. A path may be a config file or a project directory.

Options:
  --config <file>     Scan this config file (repeatable; disables auto-discovery)
  --json              Machine-readable JSON report on stdout
  --strict            Exit with code 1 if any CRITICAL or HIGH finding is reported
  --probe             Start each stdio server, read its tools/list (no tool is ever
                      called), detect tool poisoning and print exact schema pins.
                      EXECUTES the configured commands: off by default.
  --probe-timeout <ms>  Per-server probe timeout (default 20000)
  --fix               Write ${FIX_POLICY_FILE} (fail-closed policy for the discovered
                      servers) and ${FIX_WRAPPER_FILE} (the same servers wrapped by
                      gatezero run). Never modifies your existing configs.
  --out-dir <dir>     Where --fix writes its files (default: current directory)
  --force             Let --fix overwrite its own output files
  -h, --help          Show this help

Checks: PLAINTEXT_SECRET_IN_CONFIG, UNPINNED_SUPPLY_CHAIN, LETHAL_TAINT_COMBO,
UNBOUNDED_PRIVILEGED_TOOL (+ TOOL_POISONING_DETECTED with --probe).
Secret values are never printed (masked as sk-***, [REDACTED]).
`;

function scanEnv(io: CliIO): { cwd: string; home: string; platform: NodeJS.Platform; appData?: string; xdgConfigHome?: string } {
  const platform = process.platform;
  const home = (platform === "win32" ? io.env["USERPROFILE"] : io.env["HOME"]) ?? io.env["HOME"] ?? homedir();
  return {
    cwd: process.cwd(),
    home,
    platform,
    ...(io.env["APPDATA"] !== undefined ? { appData: io.env["APPDATA"] } : {}),
    ...(io.env["XDG_CONFIG_HOME"] !== undefined ? { xdgConfigHome: io.env["XDG_CONFIG_HOME"] } : {}),
  };
}

async function scanCommand(args: readonly string[], io: CliIO): Promise<number> {
  const { values, positionals } = parse(
    args,
    {
      config: { type: "string", multiple: true },
      json: { type: "boolean" },
      strict: { type: "boolean" },
      probe: { type: "boolean" },
      "probe-timeout": { type: "string" },
      fix: { type: "boolean" },
      "out-dir": { type: "string" },
      force: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
    true,
  );
  if (values.help === true) {
    io.stdout.write(SCAN_USAGE);
    return 0;
  }
  if (positionals.length > 1) throw new UsageError("scan takes at most one path");
  const timeoutText = values["probe-timeout"];
  if (timeoutText !== undefined && (!/^\d+$/.test(timeoutText) || Number(timeoutText) < 100)) throw new UsageError(`Invalid --probe-timeout: ${timeoutText}`);
  const env = scanEnv(io);
  const json = values.json === true;

  const { report, configs } = await runScan(env, {
    ...(values.config !== undefined ? { configs: values.config } : {}),
    ...(positionals[0] !== undefined ? { path: positionals[0] } : {}),
    probe: values.probe === true,
    ...(timeoutText !== undefined ? { probeTimeoutMs: Number(timeoutText) } : {}),
  });

  const color = !json && (io.stdout as { isTTY?: boolean }).isTTY === true && io.env["NO_COLOR"] === undefined;
  io.stdout.write(json ? renderJson(report) : renderText(report, { color, home: env.home, suggestFix: values.fix !== true }));

  if (values.fix === true) {
    const outDir = resolve(values["out-dir"] ?? env.cwd);
    const policyPath = join(outDir, FIX_POLICY_FILE);
    const wrapperPath = join(outDir, FIX_WRAPPER_FILE);
    const log = (line: string): void => void (json ? io.stderr : io.stdout).write(`${line}\n`);
    let fix;
    try {
      fix = generateFix({ configs, probes: report.probes, policyPath });
    } catch (err: unknown) {
      log(`--fix: ${errorMessage(err)}`);
      return 1;
    }
    if (fix.servers.length === 0) {
      log("--fix: no unwrapped MCP servers found; nothing to generate.");
    } else {
      try {
        await mkdir(outDir, { recursive: true });
        await writeFix(fix, { policy: policyPath, wrapper: wrapperPath }, values.force === true);
      } catch (err: unknown) {
        log(`--fix: ${err instanceof FixFileExistsError ? err.message : `cannot write: ${errorMessage(err)}`}`);
        return 1;
      }
      log(`  --fix wrote:`);
      log(`    ${policyPath}   fail-closed policy for ${fix.servers.length} server(s): ${fix.servers.map((s) => s.id).join(", ")}`);
      log(`    ${wrapperPath}   the same servers wrapped by \`gatezero run\` (copy into your client config)`);
      for (const note of fix.notes) log(`    note: ${note}`);
      log(`  Your original MCP configs were not modified.`);
      log("");
    }
  }
  return values.strict === true && hasBlockingFindings(report) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// pin
// ---------------------------------------------------------------------------

const PIN_USAGE = `gatezero pin - exact sha256 tool schema pins for a downstream MCP server

  gatezero pin --policy <path> --server <id> [--update] [--timeout <ms>]
      Start the server as configured in the policy, read tools/list and print its pins
      (--update writes them to servers.<id>.schema_pins, keeping comments).
  gatezero pin --server <id> [--credential-env <ENV>]... [--timeout <ms>] -- <command> [args...]
      Pin any server command without a policy.

A pin is the SHA-256 of the tool's canonical {name, description, inputSchema}.
Tools whose definitions hide instructions (TOOL_POISONING_DETECTED) are never pinned
and make the command exit 1.
`;

async function pinCommand(args: readonly string[], io: CliIO): Promise<number> {
  const separator = args.indexOf("--");
  const own = separator === -1 ? args : args.slice(0, separator);
  if (own.includes("--help") || own.includes("-h")) {
    io.stdout.write(PIN_USAGE);
    return 0;
  }
  const { values, positionals } = parse(
    args,
    {
      policy: { type: "string" },
      server: { type: "string" },
      update: { type: "boolean" },
      "credential-env": { type: "string", multiple: true },
      timeout: { type: "string" },
    },
    true,
  );
  const serverId = required(values.server, "--server");
  const log = (message: string): void => void io.stderr.write(`[gatezero pin] ${message}\n`);
  const timeoutMs = values.timeout !== undefined ? Number(values.timeout) : 30_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100) throw new UsageError(`Invalid --timeout: ${values.timeout ?? ""}`);
  if (values.update === true && values.policy === undefined) throw new UsageError("--update needs --policy");

  let downstream: DownstreamConnection;
  let policyPath: string | undefined;
  if (values.policy !== undefined) {
    if (positionals.length > 0) throw new UsageError("give either --policy or a command after --, not both");
    policyPath = resolve(values.policy);
    const loaded = await loadPolicyFromFile(policyPath);
    if (!loaded.ok) {
      log(loaded.error.message);
      return 1;
    }
    const { policy } = loaded.value;
    const server = Object.hasOwn(policy.servers, serverId) ? policy.servers[serverId] : undefined;
    if (server === undefined) {
      log(`server "${serverId}" is not defined in the policy`);
      return 1;
    }
    try {
      const secrets = await resolveServerCredentials(policy, serverId, { baseDir: dirname(policyPath), env: io.env });
      downstream = await connectDownstream({ config: server, secrets, parentEnv: io.env, stderr: "ignore" });
    } catch (err: unknown) {
      log(`cannot connect to "${serverId}": ${err instanceof SecretResolutionError ? err.message : errorMessage(err)}`);
      return 1;
    }
  } else {
    const [command, ...commandArgs] = positionals;
    if (command === undefined) throw new UsageError("pin needs --policy <path> or the server command after --");
    const credentials = Object.fromEntries((values["credential-env"] ?? []).map((name) => [name, { from: "env", key: name }]));
    const parsed = StdioServerSchema.safeParse({ transport: "stdio", command, args: commandArgs, credentials });
    if (!parsed.success) throw new UsageError(`invalid server command or --credential-env: ${parsed.error.issues[0]?.message ?? "invalid"}`);
    try {
      const secrets = await resolveCredentials(parsed.data.credentials, { env: io.env });
      downstream = await connectDownstream({ config: parsed.data, secrets, parentEnv: io.env, stderr: "ignore" });
    } catch (err: unknown) {
      log(`cannot start the server: ${err instanceof SecretResolutionError ? err.message : errorMessage(err)}`);
      return 1;
    }
  }

  const pins: Record<string, string> = {};
  const poisoned: string[] = [];
  const skipped: string[] = [];
  try {
    let cursor: string | undefined;
    for (let page = 0; page < 100; page++) {
      const result = await downstream.listTools(cursor !== undefined ? { cursor } : undefined, { timeoutMs });
      for (const tool of result.tools) {
        const findings = detectToolPoisoning(tool);
        if (findings.length > 0) {
          poisoned.push(tool.name);
          log(`WARNING: TOOL_POISONING_DETECTED in ${JSON.stringify(tool.name.slice(0, 80))}: ${summarizePoisoning(findings)}`);
          continue;
        }
        if (!ToolPinsSchema.safeParse({ [tool.name]: "sha256:" + "0".repeat(64) }).success) {
          skipped.push(tool.name.slice(0, 80));
          continue;
        }
        pins[tool.name] = toolSchemaDigest(tool);
      }
      cursor = result.nextCursor;
      if (cursor === undefined) break;
    }
  } catch (err: unknown) {
    log(`tools/list failed: ${errorMessage(err)}`);
    return 1;
  } finally {
    await downstream.close().catch(() => undefined);
  }
  if (skipped.length > 0) log(`skipped (name cannot be pinned): ${skipped.map((n) => JSON.stringify(n)).join(", ")}`);
  if (poisoned.length > 0) log(`${poisoned.length} poisoned tool(s) NOT pinned (they stay blocked by detect_tool_poisoning): ${poisoned.map((n) => JSON.stringify(n.slice(0, 80))).join(", ")}`);

  const sortedPins = Object.fromEntries(Object.keys(pins).sort().map((k) => [k, pins[k]]));
  if (values.update === true && policyPath !== undefined) {
    const text = await readFile(policyPath, "utf8");
    const doc = parseDocument(text, { version: "1.2", schema: "core", uniqueKeys: true, merge: false });
    doc.setIn(["servers", serverId, "schema_pins"], doc.createNode(sortedPins));
    if (!doc.has("schema_pinning")) doc.set("schema_pinning", doc.createNode({ mode: "enforce", detect_tool_poisoning: true }));
    const updated = doc.toString({ lineWidth: 0 });
    const check = parsePolicy(updated);
    if (!check.ok) {
      log(`updated policy would be invalid; not written: ${check.error.message}`);
      return 1;
    }
    await writeFile(policyPath, updated, "utf8");
    log(`pinned ${Object.keys(sortedPins).length} tool(s) in ${policyPath} (servers.${serverId}.schema_pins)`);
  } else {
    const snippet = new Document({ schema_pinning: { mode: "enforce", detect_tool_poisoning: true }, servers: { [serverId]: { schema_pins: sortedPins } } });
    snippet.commentBefore = ` gatezero pin: ${Object.keys(sortedPins).length} tool(s) of server "${serverId}"; merge into your policy.yaml`;
    io.stdout.write(snippet.toString({ lineWidth: 0 }));
  }
  return poisoned.length > 0 ? 1 : 0;
}

// ---------------------------------------------------------------------------
// vault
// ---------------------------------------------------------------------------

async function vaultCommand(args: readonly string[], io: CliIO): Promise<number> {
  const [action, ...rest] = args;
  const { values, positionals } = parse(
    rest,
    { vault: { type: "string" }, "passphrase-env": { type: "string" }, "from-env": { type: "string" } },
    true,
  );
  const path = resolve(values.vault ?? vaultPathFrom(io.env));
  const passphraseEnv = values["passphrase-env"] ?? VAULT_PASSPHRASE_ENV;
  const log = (message: string): void => void io.stderr.write(`[gatezero vault] ${message}\n`);
  const nameArg = (): string => {
    const [name, ...extra] = positionals;
    if (name === undefined || extra.length > 0) throw new UsageError(`vault ${action ?? ""} needs exactly one secret name`);
    if (!VaultSecretNameSchema.safeParse(name).success) throw new UsageError(`invalid secret name: letters, digits, '_', '.', '-' (max 128)`);
    return name;
  };
  try {
    const passphrase = vaultPassphraseFrom(io.env, passphraseEnv);
    switch (action) {
      case "set": {
        const name = nameArg();
        let value: string;
        if (values["from-env"] !== undefined) {
          const from = values["from-env"];
          const v = Object.hasOwn(io.env, from) ? io.env[from] : undefined;
          if (v === undefined || v.length === 0) throw new UsageError(`environment variable ${from} is not set`);
          value = v;
        } else {
          if (io.readStdin === undefined) throw new UsageError("no stdin available; use --from-env <VAR>");
          value = await io.readStdin();
        }
        const vault = await Vault.openOrCreate(path, passphrase);
        const existed = vault.has(name);
        vault.set(name, value);
        await vault.save();
        io.stdout.write(`${existed ? "updated" : "stored"} secret "${name}" in ${path} (${vault.list().length} secret(s); value not shown)\n`);
        io.stdout.write(`reference it in a policy as { from: vault, name: ${name} }\n`);
        return 0;
      }
      case "list": {
        if (positionals.length > 0) throw new UsageError("vault list takes no arguments");
        const vault = await Vault.open(path, passphrase);
        const entries = vault.list();
        if (entries.length === 0) io.stdout.write(`vault ${path} is empty\n`);
        for (const e of entries) io.stdout.write(`${e.name}\t${e.updatedAt}\n`);
        return 0;
      }
      case "remove": {
        const name = nameArg();
        const vault = await Vault.open(path, passphrase);
        if (!vault.remove(name)) {
          log(`no secret named "${name}" in ${path}`);
          return 1;
        }
        await vault.save();
        io.stdout.write(`removed secret "${name}" from ${path}\n`);
        return 0;
      }
      default:
        throw new UsageError("vault needs a subcommand: set <name> | list | remove <name>");
    }
  } catch (err: unknown) {
    if (err instanceof VaultError) {
      log(err.message);
      return 1;
    }
    throw err;
  }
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
// compliance
// ---------------------------------------------------------------------------

async function complianceCommand(args: readonly string[], io: CliIO): Promise<number> {
  const [action, ...rest] = args;
  try {
    switch (action) {
      case "export":
        return await complianceExport(rest, io);
      case "verify":
        return await complianceVerify(rest, io);
      case "help":
      case "--help":
      case "-h":
        io.stdout.write(COMPLIANCE_USAGE);
        return 0;
      default:
        throw new UsageError("compliance needs a subcommand: export | verify");
    }
  } catch (err: unknown) {
    if (err instanceof ComplianceError) {
      io.stderr.write(`[gatezero compliance] ${err.message}\n`);
      return 1;
    }
    throw err;
  }
}

async function complianceExport(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    policy: { type: "string" },
    audit: { type: "string" },
    receipts: { type: "string" },
    key: { type: "string" },
    "key-env": { type: "string" },
    "public-key": { type: "string" },
    framework: { type: "string" },
    out: { type: "string" },
    markdown: { type: "string" },
    strict: { type: "boolean" },
  });
  const policyPath = resolve(required(values.policy, "--policy"));
  if (values.key !== undefined && values["key-env"] !== undefined) throw new UsageError("Use only one of --key or --key-env");
  let frameworks;
  try {
    frameworks = parseFrameworkList(values.framework ?? "all");
  } catch (err: unknown) {
    throw new UsageError(errorMessage(err));
  }
  const signingKey =
    values.key !== undefined
      ? await loadSigningKey({ from: "file", key: resolve(values.key) })
      : values["key-env"] !== undefined
        ? await loadSigningKey({ from: "env", key: values["key-env"] }, { env: io.env })
        : undefined;
  const bundle = await generateComplianceBundle({
    policyPath,
    auditPath: values.audit !== undefined ? resolve(values.audit) : undefined,
    receiptsDir: values.receipts !== undefined ? resolve(values.receipts) : undefined,
    signingKey,
    publicKeyPem: values["public-key"] !== undefined ? await readTextFile(resolve(values["public-key"]), "public key", 16 * 1024) : undefined,
    frameworks,
    generatorVersion: VERSION,
  });
  const json = serializeComplianceBundle(bundle);
  if (values.out !== undefined) await writeFile(resolve(values.out), json, "utf8");
  else io.stdout.write(json);
  if (values.markdown !== undefined) await writeFile(resolve(values.markdown), formatComplianceMarkdown(bundle), "utf8");

  const log = (line: string): void => void io.stderr.write(`[gatezero compliance] ${line}\n`);
  for (const r of bundle.results) log(`${r.framework}: ${r.summary.evidenced} evidenced, ${r.summary.partial} partial, ${r.summary.not_configured} not configured`);
  const a = bundle.audit;
  log(`audit log: ${!a.provided ? "not supplied" : a.chainValid ? `verified (${a.entryCount} entries, signatures ${a.signatureStatus ?? "n/a"})` : `FAILED verification at line ${a.failedLine ?? "?"}`}`);
  log(`bundle: ${bundle.signature !== null ? `signed by key ${bundle.keyId ?? "?"}` : "UNSIGNED (pass --key to sign)"}, digest ${bundle.bundleDigest}`);
  if (values.out !== undefined) log(`written to ${resolve(values.out)}`);
  if (values.markdown !== undefined) log(`markdown report written to ${resolve(values.markdown)}`);

  if (values.strict === true) {
    const missing = bundle.results.flatMap((r) => r.controls.filter((c) => c.status === "not_configured").map((c) => c.id));
    if (!a.chainValid || missing.length > 0) {
      log(`--strict: ${!a.chainValid ? "audit chain not verified" : ""}${!a.chainValid && missing.length > 0 ? "; " : ""}${missing.length > 0 ? `not configured: ${missing.join(", ")}` : ""}`);
      return 1;
    }
  }
  return 0;
}

async function complianceVerify(args: readonly string[], io: CliIO): Promise<number> {
  const { values, positionals } = parse(args, { "public-key": { type: "string" }, "allow-unsigned": { type: "boolean" } }, true);
  const [file, ...extra] = positionals;
  if (file === undefined || extra.length > 0) throw new UsageError("compliance verify needs exactly one <bundle.json>");
  const path = resolve(file);
  const text = await readTextFile(path, "compliance bundle", MAX_COMPLIANCE_BUNDLE_BYTES);
  const publicKey = values["public-key"] !== undefined ? await readTextFile(resolve(values["public-key"]), "public key", 16 * 1024) : undefined;
  const result = verifyComplianceBundle(text, publicKey);
  if (!result.valid) {
    io.stdout.write(`INVALID: compliance bundle failed verification\n  bundle: ${path}\n  reason: ${result.reason}\n`);
    return 1;
  }
  if (result.trust === "unsigned" && values["allow-unsigned"] !== true) {
    io.stdout.write(`INVALID: compliance bundle is unsigned (its digest proves nothing about who produced it)\n  bundle: ${path}\n  re-export with --key, or pass --allow-unsigned to check internal consistency only\n`);
    return 1;
  }
  const b = result.bundle;
  const trust = {
    pinned: "signature verified against the trusted key",
    self_asserted: "signature verified against the key IN the bundle (pin it with --public-key)",
    unsigned: "UNSIGNED: digest and internal consistency only",
  }[result.trust];
  io.stdout.write(
    [
      "OK: compliance bundle is valid",
      `  bundle:     ${path}`,
      `  policy:     ${b.policyName} (${b.policyHash})`,
      `  audit:      ${b.audit.provided ? (b.audit.chainValid ? `chain verified, ${b.audit.entryCount} entries` : `chain FAILED at line ${b.audit.failedLine ?? "?"}`) : "not supplied"}`,
      ...b.results.map((r) => `  ${r.framework.padEnd(10)}  ${r.summary.evidenced} evidenced, ${r.summary.partial} partial, ${r.summary.not_configured} not configured`),
      `  trust:      ${result.trust} (${trust})`,
      `  digest:     ${b.bundleDigest}`,
      "",
    ].join("\n"),
  );
  return 0;
}

const COMPLIANCE_USAGE = `gatezero compliance - Ed25519-signed AIUC-1 / EU DORA / SOC 2 evidence pack

  gatezero compliance export --policy <path> [--audit <audit.jsonl>] [--receipts <dir>]
               [--key <private.pem> | --key-env <ENV>] [--public-key <pub.pem>]
               [--framework all|aiuc-1,dora,soc2] [--out <bundle.json>] [--markdown <report.md>] [--strict]
  gatezero compliance verify <bundle.json> [--public-key <pub.pem>] [--allow-unsigned]

Evidences technical runtime controls only; it is not a certification.
`;

// ---------------------------------------------------------------------------
// a2a
// ---------------------------------------------------------------------------

const A2A_USAGE = `gatezero a2a - Agent-to-Agent (A2A) protocol gateway

  gatezero a2a run --policy <path> [--port <n>] [--host 127.0.0.1]
               [--signing-key-env <ENV> | --signing-key-file <path>]
               [--approval-token-env <ENV>] [--approval-port <n>]
      Local agents send A2A JSON-RPC (message/send, tasks/send, tasks/get, tasks/cancel) to
      POST http://<host>:<port>/a2a/<peerId>   (optional headers: X-GateZero-Session, X-GateZero-Approval)
      GET  http://<host>:<port>/a2a/<peerId>/.well-known/agent.json  returns the VERIFIED Agent Card.
      Every task: peer/skill allowlist, Agent Card pin + poisoning check, session taint (IFC),
      spend cap, approval, audit, broker credentials, response scrubbing, signed ActionReceipt
      (X-GateZero-Receipt) and a signed X-GateZero-Taint header to the peer.

  gatezero a2a pin <agent-url> [--update --policy <path> --peer <id>]
      Fetch <origin>/.well-known/agent.json, screen it for hidden instructions and print its
      sha256 card_pin (or write it to a2a.peers.<id>.card_pin).
`;

async function a2aCommand(args: readonly string[], io: CliIO): Promise<number> {
  const [action, ...rest] = args;
  switch (action) {
    case "run":
      return a2aRun(rest, io);
    case "pin":
      return a2aPin(rest, io);
    case "help":
    case "--help":
    case "-h":
      io.stdout.write(A2A_USAGE);
      return 0;
    default:
      throw new UsageError("a2a needs a subcommand: run | pin (see gatezero a2a --help)");
  }
}

function parsePort(text: string, flag: string): number {
  const port = Number(text);
  if (!/^\d+$/.test(text) || port > 65535) throw new UsageError(`Invalid ${flag}: ${text}`);
  return port;
}

async function a2aRun(args: readonly string[], io: CliIO): Promise<number> {
  const { values } = parse(args, {
    policy: { type: "string" },
    port: { type: "string" },
    host: { type: "string" },
    "signing-key-env": { type: "string" },
    "signing-key-file": { type: "string" },
    "approval-token-env": { type: "string" },
    "approval-port": { type: "string" },
  });
  const log = (message: string): void => void io.stderr.write(`[gatezero a2a] ${message}\n`);
  const fail = (message: string): number => {
    log(`startup failed (fail-closed): ${message}`);
    return 1;
  };
  const policyPath = resolve(required(values.policy, "--policy"));
  const port = values.port !== undefined ? parsePort(values.port, "--port") : 0;
  const approvalPort = values["approval-port"] !== undefined ? parsePort(values["approval-port"], "--approval-port") : 0;
  const host = values.host ?? "127.0.0.1";
  if (!isLoopbackHost(host)) return fail(`--host ${host}: the A2A gateway has no client authentication and only binds to loopback`);

  const result = await loadPolicyFromFile(policyPath);
  if (!result.ok) return fail(result.error.message);
  const loaded = result.value;
  const { policy } = loaded;
  if (policy.a2a === undefined) return fail("the policy has no a2a section");
  if (policy.audit === undefined) return fail("the policy must define an `audit` section");
  const baseDir = dirname(policyPath);

  let vault: Vault | undefined;
  if (policyNeedsVault(policy)) {
    try {
      vault = await Vault.open(vaultPathFrom(io.env), vaultPassphraseFrom(io.env));
    } catch (err: unknown) {
      return fail(`vault: ${err instanceof VaultError ? err.message : "cannot open the vault"}`);
    }
  }
  let broker: CredentialBroker | undefined;
  let peerSecrets: Awaited<ReturnType<typeof resolvePeerSecrets>>;
  try {
    if (policy.broker !== undefined) broker = await CredentialBroker.fromPolicy(policy, { baseDir, env: io.env, vault });
    peerSecrets = await resolvePeerSecrets(loaded, { baseDir, env: io.env, vault });
  } catch (err: unknown) {
    return fail(errorMessage(err));
  }
  let signer: SigningKey | undefined;
  try {
    signer = await signingKeyFrom(values, io);
  } catch (err: unknown) {
    return fail(errorMessage(err));
  }
  const redaction = redactionFrom(policy);
  let audit: AuditLogger;
  try {
    audit = await AuditLogger.open({ path: resolve(baseDir, policy.audit.path), redaction, ...(signer !== undefined ? { signer } : {}) });
  } catch (err: unknown) {
    return fail(`audit log: ${errorMessage(err)}`);
  }

  const approvals = new ApprovalStore();
  const tokenEnv = values["approval-token-env"];
  let token: string;
  try {
    token = tokenEnv !== undefined ? readToken(io, tokenEnv) : generateApprovalToken();
  } catch (err: unknown) {
    return fail(errorMessage(err));
  }
  const ledger = policy.budget !== undefined ? new BudgetLedger(policy.budget) : undefined;
  let approvalServer: ApprovalServer;
  try {
    approvalServer = await startApprovalServer({ store: approvals, token, port: approvalPort, ...(ledger !== undefined ? { budget: ledger } : {}) });
  } catch (err: unknown) {
    return fail(`approval server: ${errorMessage(err)}`);
  }
  const gateway = new A2AGateway({ loaded, audit, approvals, signer, broker, ledger, peerSecrets, redaction, log });
  let server;
  try {
    server = await startA2AServer({ gateway, port, host });
  } catch (err: unknown) {
    await approvalServer.close();
    return fail(`cannot listen on ${host}:${port}: ${errorMessage(err)}`);
  }
  log(`GateZero ${VERSION} A2A gateway | policy ${policy.name} (sha256 ${loaded.policyHash.slice(0, 16)}...)`);
  log(`A2A endpoint: ${server.url}/a2a/<peerId>  peers: ${Object.keys(policy.a2a.peers).join(", ") || "(none)"}`);
  log(`audit log: ${audit.path}${signer !== undefined ? ` (signed, key ${signer.keyId}; receipts + taint headers signed)` : " (NOT signed: no receipts / taint headers)"}`);
  log(`approval server: ${approvalServer.url}${tokenEnv === undefined ? ` (ephemeral token: ${token})` : ` (token from ${tokenEnv})`}`);
  const shutdown = waitForShutdown();
  await shutdown.stopped;
  log("shutting down");
  shutdown.dispose();
  await server.close();
  await approvalServer.close();
  await audit.flush();
  return 0;
}

async function a2aPin(args: readonly string[], io: CliIO): Promise<number> {
  const { values, positionals } = parse(args, { update: { type: "boolean" }, policy: { type: "string" }, peer: { type: "string" } }, true);
  const [url, ...extra] = positionals;
  if (url === undefined || extra.length > 0) throw new UsageError("a2a pin needs exactly one <agent-url>");
  if (!DownstreamUrlSchema.safeParse(url).success) throw new UsageError("agent-url must be https:// (or http:// to a loopback host), without credentials");
  const log = (message: string): void => void io.stderr.write(`[gatezero a2a pin] ${message}\n`);
  let raw: unknown;
  try {
    raw = await fetchAgentCard(url);
  } catch (err: unknown) {
    log(`cannot fetch ${agentCardUrl(url)}: ${errorMessage(err)}`);
    return 1;
  }
  const parsedCard = AgentCardSchema.safeParse(raw);
  if (!parsedCard.success) {
    log("the Agent Card does not match the A2A schema; not pinned");
    return 1;
  }
  const findings = detectAgentCardPoisoning(parsedCard.data);
  const verified = verifyAgentCard(raw, undefined, { detectPoisoning: false });
  if (!verified.ok) {
    log(verified.reason);
    return 1;
  }
  if (findings.length > 0) {
    log(`A2A_CARD_POISONED: the card contains hidden instructions; NOT pinned:`);
    for (const f of findings.slice(0, 10)) log(`  ${f.code} in ${f.location} (${f.detail})`);
    return 1;
  }
  const digest = verified.digest;
  log(`${verified.card.name}: ${verified.card.skills.length} skill(s) [${verified.card.skills.map((s) => s.id).join(", ")}]`);
  if (values.update !== true) {
    io.stdout.write(`card_pin: "${digest}"\n`);
    return 0;
  }
  const policyPath = resolve(required(values.policy, "--policy"));
  const peerId = required(values.peer, "--peer");
  const text = await readFile(policyPath, "utf8");
  const current = parsePolicy(text);
  if (!current.ok) {
    log(`policy is invalid: ${current.error.message}`);
    return 1;
  }
  const peer = current.value.policy.a2a?.peers[peerId];
  if (peer === undefined) {
    log(`a2a.peers.${peerId} is not defined in ${policyPath}`);
    return 1;
  }
  if (new URL(peer.url).origin !== new URL(url).origin) {
    log(`refusing: ${url} is not the origin of a2a.peers.${peerId}.url (${new URL(peer.url).origin})`);
    return 1;
  }
  const doc = parseDocument(text, { version: "1.2", schema: "core", uniqueKeys: true, merge: false });
  doc.setIn(["a2a", "peers", peerId, "card_pin"], digest);
  const updated = doc.toString({ lineWidth: 0 });
  const check = parsePolicy(updated);
  if (!check.ok) {
    log(`updated policy would be invalid; not written: ${check.error.message}`);
    return 1;
  }
  await writeFile(policyPath, updated, "utf8");
  log(`pinned a2a.peers.${peerId}.card_pin = ${digest} in ${policyPath}`);
  return 0;
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

export async function main(argv: readonly string[], io: CliIO = defaultIO()): Promise<number> {
  const [command, ...args] = argv;
  try {
    switch (command) {
      case "serve":
        return await serveCommand(args, io);
      case "run":
        return await runCommand(args, io);
      case "verify-audit":
        return await verifyCommand(args, io);
      case "keygen":
        return await keygenCommand(args, io);
      case "checkpoint":
        return await checkpointCommand(args, io);
      case "export-proof":
        return await exportProofCommand(args, io);
      case "verify-receipt":
        return await verifyReceiptCommand(args, io);
      case "verify-proof":
        return await verifyProofCommand(args, io);
      case "rollback":
        return await rollbackCommand(args, io);
      case "claim":
        return await claimCommand(args, io);
      case "verify-reversal":
        return await verifyReversalCommand(args, io);
      case "verify-claim":
        return await verifyClaimCommand(args, io);
      case "approve":
        return await approveCommand(args, io);
      case "token":
        return await tokenCommand(args, io);
      case "kill-switch":
        return await killSwitchCommand(args, io);
      case "learn":
        return await learnCommand(args, io);
      case "scan":
        return await scanCommand(args, io);
      case "pin":
        return await pinCommand(args, io);
      case "vault":
        return await vaultCommand(args, io);
      case "compliance":
        return await complianceCommand(args, io);
      case "a2a":
        return await a2aCommand(args, io);
      case "--version":
      case "version":
        io.stdout.write(`${VERSION}\n`);
        return 0;
      case undefined:
      case "help":
      case "--help":
      case "-h":
        // Explicit help is output (pipeable); a missing command is a usage error.
        if (command === undefined) {
          io.stderr.write(USAGE);
          return 2;
        }
        io.stdout.write(USAGE);
        return 0;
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
  const stdio = argv[0] === "run" || argv[0] === "serve" || argv[0] === "learn";
  if (stdio) {
    // stdout is reserved for MCP frames: route any stray console output to stderr.
    console.log = console.error;
    console.info = console.error;
    console.debug = console.error;
  }
  main(argv).then(
    (code) => {
      if (stdio) process.exit(code);
      process.exitCode = code;
    },
    (err: unknown) => {
      process.stderr.write(`fatal: ${errorMessage(err)}\n`);
      process.exit(1);
    },
  );
}
