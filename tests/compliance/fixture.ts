/**
 * Builds real compliance evidence: a full-featured policy is enforced by an
 * in-process Gateway with an Ed25519 signer, producing a signed hash-chained
 * audit log, ActionReceipts, a ReversalReceipt (via executeRollback) and a
 * RemediationClaim, written to disk the way an operator would keep them.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { CallToolResult, Tool } from "@modelcontextprotocol/sdk/types.js";
import { createRemediationClaim, executeRollback, MemoryReversalLedger } from "../../src/accountability/index.js";
import { ApprovalStore } from "../../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES, generateSigningKeyPair, signingKeyFromPem, type SigningKeyPair } from "../../src/audit/index.js";
import { SessionTaint } from "../../src/ifc/session.js";
import { parsePolicy, toolSchemaDigest, unwrapPolicy } from "../../src/policy/index.js";
import { Gateway, type DownstreamTools } from "../../src/proxy/index.js";
import { tempDir } from "../audit/helpers.js";

/** Values that must never appear in a compliance bundle or report. */
export const SENSITIVE = {
  githubToken: `ghp_${"A1b2C3d4E5".repeat(4)}`,
  email: "jane.doe.customer@example.com",
  apiKeyValue: "ultra-secret-api-key-value-0042",
  memo: "refund for order 77-PRIVATE-NOTE",
  vaultValue: "vault-held-value-never-exported",
} as const;

export const TOOLS: Tool[] = [
  { name: "charge", description: "Charge a customer card", inputSchema: { type: "object", properties: { amount: { type: "number" } } } },
  { name: "refund_charge", description: "Refund a charge", inputSchema: { type: "object", properties: { charge_id: { type: "string" } } } },
  { name: "read_email", description: "Read the inbox", inputSchema: { type: "object" } },
  { name: "send_email", description: "Send an email", inputSchema: { type: "object" } },
  { name: "delete_repo", description: "Delete a repository", inputSchema: { type: "object" } },
  { name: "gh_comment", description: "Comment on an issue", inputSchema: { type: "object" } },
];

const pins = (): string => TOOLS.map((t) => `      ${t.name}: "${toolSchemaDigest({ name: t.name, description: t.description, inputSchema: t.inputSchema })}"`).join("\n");

export function fullPolicyYaml(auditPath: string): string {
  return `version: 1
name: payments-agent
description: Full-featured policy for the compliance pack
default: deny
isolate_untrusted_flow: true
servers:
  pay:
    command: node
    credentials:
      PAY_KEY: { from: vault, name: pay-key }
    schema_pins:
${pins()}
schema_pinning:
  mode: enforce
  detect_tool_poisoning: true
broker:
  providers:
    github:
      type: oauth2
      token_url: https://auth.example.com/oauth/token
      client_id: gatezero-agent
      client_secret_ref: { from: vault, name: github-client }
      grant_type: client_credentials
      allowed_scopes: [issues:write, repo:read]
      max_ttl_seconds: 300
    stripe:
      type: ephemeral_secret
      source: { from: vault, name: stripe }
budget:
  currency: USD
  max_per_call_minor: 10000
  window_limit_minor: 100000
  window_seconds: 86400
  cost_extractors:
    - { tools: [charge], arg: amount, unit: minor }
limits:
  max_calls_per_minute: 120
  max_consecutive_denies: 20
audit:
  sink: file
  path: ${JSON.stringify(auditPath)}
  hash_chain: true
  redact:
    keys: [api_key]
    detectors: [${DETECTOR_NAMES.join(", ")}]
rules:
  - id: charge
    effect: allow
    server: pay
    tools: [charge]
    reason: Agent may charge customers
    accountability: { owner: payments-team, liability_cap_cents: 50000, currency: USD }
    compensation:
      tool: refund_charge
      arg_map: { charge_id: $result.id }
      window_seconds: 3600
  - { id: read-mail, effect: allow, server: pay, tools: [read_email], untrusted_source: true, taint_labels: [external-email], read_only: true, reason: Reads external mail }
  - { id: send-mail, effect: allow, server: pay, tools: [send_email], requires_trusted_context: true, reason: Outbound mail }
  - id: delete-repo
    effect: require_approval
    server: pay
    tools: [delete_repo]
    reason: Destructive
    approval: { ttl_seconds: 300 }
  - id: comment
    effect: allow
    server: pay
    tools: [gh_comment]
    reason: Comments
    broker_auth: { provider: github, scopes: [issues:write], inject_as: arg }
`;
}

export const WEAK_POLICY_YAML = `version: 1
name: weak-agent
default: deny
servers:
  pay:
    command: npx
    args: ["-y", "payments-mcp", "--api-key", "${SENSITIVE.apiKeyValue}"]
    credentials:
      PAY_KEY: { from: env, key: PAY_KEY }
rules:
  - { id: everything, effect: allow, server: pay, tools: ["*"], reason: Anything goes }
`;

export interface Evidence {
  readonly dir: string;
  readonly policyPath: string;
  readonly auditPath: string;
  readonly receiptsDir: string;
  readonly keys: SigningKeyPair;
  readonly privateKeyPath: string;
  readonly publicKeyPath: string;
}

const T0 = Date.UTC(2026, 11, 7, 12, 0, 0);

/** Run the full-featured policy through a real Gateway and persist every artifact. */
export async function buildFullEvidence(): Promise<Evidence> {
  const dir = await tempDir();
  const auditPath = join(dir, "audit.jsonl");
  const receiptsDir = join(dir, "receipts");
  const policyPath = join(dir, "policy.yaml");
  await mkdir(receiptsDir);
  const yaml = fullPolicyYaml(auditPath);
  await writeFile(policyPath, yaml);
  const keys = generateSigningKeyPair();
  const signer = signingKeyFromPem(keys.privateKeyPem);
  const privateKeyPath = join(dir, "gatezero.key");
  const publicKeyPath = join(dir, "gatezero.pub");
  await writeFile(privateKeyPath, keys.privateKeyPem, { mode: 0o600 });
  await writeFile(publicKeyPath, keys.publicKeyPem);

  const redaction = { keys: ["api_key"], detectors: [...DETECTOR_NAMES] };
  let t = T0;
  const now = (): Date => new Date((t += 1000));
  const audit = await AuditLogger.open({ path: auditPath, redaction, fsync: false, signer, now });
  let seq = 0;
  const downstream: DownstreamTools = {
    listTools: () => Promise.resolve({ tools: TOOLS }),
    callTool: (name) =>
      Promise.resolve(
        name === "charge"
          ? ({ content: [{ type: "text", text: "charged" }], structuredContent: { id: `ch_${++seq}` } } satisfies CallToolResult)
          : ({ content: [{ type: "text", text: `${name} ok` }] } satisfies CallToolResult),
      ),
  };
  const gateway = new Gateway({
    loaded: unwrapPolicy(parsePolicy(yaml)),
    serverId: "pay",
    audit,
    approvals: new ApprovalStore(),
    downstream,
    secrets: {},
    redaction,
    receiptSigner: signer,
    now,
    log: () => undefined,
  });

  const session = new SessionTaint();
  const charge1 = await gateway.handleToolCall(
    { name: "charge", arguments: { amount: 4000, memo: SENSITIVE.memo, email: SENSITIVE.email, api_key: SENSITIVE.apiKeyValue, note: `token ${SENSITIVE.githubToken}` } },
    { session },
  );
  const charge2 = await gateway.handleToolCall({ name: "charge", arguments: { amount: 2500 } }, { session });
  await gateway.handleToolCall({ name: "charge", arguments: { amount: 50_000 } }, { session }); // EXCEEDS_PER_CALL_CAP
  await gateway.handleToolCall({ name: "unknown_tool", arguments: {} }, { session }); // default deny
  await gateway.handleToolCall({ name: "read_email", arguments: {} }, { session }); // taints the session
  await gateway.handleToolCall({ name: "send_email", arguments: { to: SENSITIVE.email } }, { session }); // TAINT_VIOLATION
  await audit.flush();

  const receiptOf = (r: CallToolResult): unknown => (r._meta as { gatezero?: { receipt?: unknown } } | undefined)?.gatezero?.receipt;
  const r1 = receiptOf(charge1);
  const r2 = receiptOf(charge2);
  if (r1 === undefined || r2 === undefined) throw new Error("gateway issued no receipts");
  await writeFile(join(receiptsDir, "charge-1.receipt.json"), JSON.stringify(r1, null, 2));
  // A whole CallToolResult (as an agent would store it) is accepted too.
  await writeFile(join(receiptsDir, "charge-2.result.json"), JSON.stringify(charge2, null, 2));

  const rollback = await executeRollback({
    receipt: r1,
    publicKeyPem: keys.publicKeyPem,
    signer,
    executor: () => Promise.resolve({ content: [{ type: "text", text: "refunded" }] }),
    ledger: new MemoryReversalLedger(),
    actor: "ops:dana",
    reason: "charged the wrong customer",
    now: () => new Date(T0 + 60_000),
  });
  if (!rollback.ok) throw new Error(`rollback failed: ${rollback.reason}`);
  await writeFile(join(receiptsDir, "charge-1.reversal.json"), JSON.stringify(rollback.reversal, null, 2));

  const claim = createRemediationClaim({
    receipt: r2,
    receiptPublicKeyPem: keys.publicKeyPem,
    signer,
    claimant: "customer-success",
    kind: "dispute",
    reason: `customer ${SENSITIVE.email} disputes the charge`,
    claimedAmount: { amountMinor: 2500, currency: "USD" },
    now: new Date(T0 + 120_000),
  });
  if (!claim.ok) throw new Error(`claim failed: ${claim.reason}`);
  await writeFile(join(receiptsDir, "charge-2.claim.json"), JSON.stringify(claim.claim, null, 2));
  await writeFile(join(receiptsDir, "notes.txt"), "not a record (ignored: not .json)");

  return { dir, policyPath, auditPath, receiptsDir, keys, privateKeyPath, publicKeyPath };
}
