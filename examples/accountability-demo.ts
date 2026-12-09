/**
 * GateZero live demo: verifiable accountability, policy binding and
 * compensating rollback.
 *
 *   npm run demo:accountability
 *
 * Self-contained: no API keys, no network, ~1 second. The "payments" MCP
 * server is an in-process mock; everything else is real: the shipped policy
 * template (policies/example-accountability.yaml), the GateZero enforcement
 * pipeline behind a real MCP server/client pair, a signed hash-chained audit
 * log, signed receipts, the reversal ledger, and the offline verifiers that
 * `gatezero-core/verify` exports.
 *
 *   Act 1  the agent charges $40.00 (compensable) -> sealed receipt with
 *          policyHash, accountable owner and a bound compensation plan
 *   Act 2  an operator rolls it back -> verified, refund executed, linked
 *          ReversalReceipt; a second rollback is refused (ALREADY_REVERSED)
 *   Act 3  an irreversible payout goes wrong -> signed RemediationClaim that
 *          an insurer verifies offline
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { FileReversalLedger, createRemediationClaim, executeRollback, type CompensationExecutor } from "../src/accountability/index.js";
import { ApprovalStore } from "../src/approval/index.js";
import { AuditLogger, DETECTOR_NAMES, generateSigningKeyPair, signingKeyFromPem } from "../src/audit/index.js";
import { formatMinor } from "../src/budget/index.js";
import { loadPolicyFromFile, unwrapPolicy } from "../src/policy/index.js";
import { Gateway, createGatewayServer, type DownstreamTools } from "../src/proxy/index.js";
import { ActionReceiptSchema, type ActionReceipt } from "../src/receipts/index.js";
import { verifyAccountabilityChain, verifyRemediationClaim, verifyReversalReceipt } from "../src/verify/index.js";

// ---------------------------------------------------------------------------
// Terminal formatting (plain ANSI, honours NO_COLOR / non-TTY)
// ---------------------------------------------------------------------------

const useColor = process.stdout.isTTY === true && process.env["NO_COLOR"] === undefined;
const sgr = (code: string) => (text: string) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);
const c = {
  bold: sgr("1"),
  dim: sgr("2"),
  red: sgr("31"),
  green: sgr("32"),
  yellow: sgr("33"),
  magenta: sgr("35"),
  cyan: sgr("36"),
  inverseRed: sgr("1;97;41"),
  inverseGreen: sgr("1;97;42"),
  inverseYellow: sgr("1;30;43"),
  inverseBlue: sgr("1;97;44"),
};
const out = (line = ""): void => void process.stdout.write(`${line}\n`);
const WIDTH = 78;
const rule = (): void => out(c.dim("─".repeat(WIDTH)));
const header = (tag: string, title: string, paint: (s: string) => string): void => {
  out();
  out(`${paint(` ${tag} `)} ${c.bold(title)}`);
  rule();
};
const kv = (key: string, value: string): void => out(`  ${c.dim(key.padEnd(14))}${value}`);
const short = (hex: string): string => `${hex.slice(0, 16)}…`;
const textOf = (r: CallToolResult): string => r.content.map((x) => (x.type === "text" ? x.text : "")).join(" ");
const verdict = (ok: boolean, label: string): string => (ok ? c.inverseGreen(` ${label} `) : c.inverseRed(` ${label} `));

// ---------------------------------------------------------------------------
// The "payments" MCP server (mock)
// ---------------------------------------------------------------------------

const ledger: string[] = [];
let nextCharge = 1;
const payments: DownstreamTools = {
  listTools: () => Promise.resolve({ tools: [] }),
  callTool: (name, args) => {
    const amount = typeof args["amount_cents"] === "number" ? args["amount_cents"] : 0;
    switch (name) {
      case "charge": {
        const chargeId = `ch_${String(nextCharge++).padStart(4, "0")}`;
        ledger.push(`+${formatMinor(amount, "USD")} charge ${chargeId} (${String(args["customer"])})`);
        return Promise.resolve({ content: [{ type: "text", text: `Charged ${formatMinor(amount, "USD")}` }], structuredContent: { charge_id: chargeId, status: "succeeded" } });
      }
      case "refund_charge":
        ledger.push(`-${formatMinor(amount, "USD")} refund of ${String(args["charge_id"])}`);
        return Promise.resolve({ content: [{ type: "text", text: `Refunded ${String(args["charge_id"])}` }], structuredContent: { refund_id: "re_0001", status: "succeeded" } });
      case "send_payout":
        ledger.push(`-${formatMinor(amount, "USD")} payout to ${String(args["vendor"])} (gone)`);
        return Promise.resolve({ content: [{ type: "text", text: `Paid ${formatMinor(amount, "USD")} to ${String(args["vendor"])}` }], structuredContent: { payout_id: "po_0001" } });
      default:
        return Promise.resolve({ content: [{ type: "text", text: `${name}: unknown tool` }], isError: true });
    }
  },
};
/** What the operator's rollback uses to reach the same server. */
const compensate: CompensationExecutor = (tool, args) => payments.callTool(tool, args);

// ---------------------------------------------------------------------------
// GateZero
// ---------------------------------------------------------------------------

const ROOT_DIR = fileURLToPath(new URL("..", import.meta.url));
const loaded = unwrapPolicy(await loadPolicyFromFile(join(ROOT_DIR, "policies", "example-accountability.yaml")));
const gatewayKeys = generateSigningKeyPair();
const gatewayKey = signingKeyFromPem(gatewayKeys.privateKeyPem);
const dir = await mkdtemp(join(tmpdir(), "gatezero-accountability-"));
const auditPath = join(dir, "audit.jsonl");
const redaction = { keys: ["token", "secret", "api_key"], detectors: [...DETECTOR_NAMES] };
const audit = await AuditLogger.open({ path: auditPath, redaction, fsync: false, signer: gatewayKey });
const gateway = new Gateway({ loaded, serverId: "payments", audit, approvals: new ApprovalStore(), downstream: payments, secrets: {}, redaction, log: () => undefined });
const mcp = createGatewayServer(gateway);
const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
await mcp.connect(serverTransport);
const agent = new Client({ name: "billing-agent", version: "1.0.0" }, { capabilities: {} });
await agent.connect(clientTransport);

async function call(tool: string, args: Record<string, unknown>): Promise<ActionReceipt> {
  out(`  ${c.cyan("agent →")} ${c.bold(tool)}(${c.dim(JSON.stringify(args))})`);
  const result = await agent.request({ method: "tools/call", params: { name: tool, arguments: args } }, CallToolResultSchema);
  if (result.isError === true) throw new Error(textOf(result));
  out(`  ${c.inverseGreen(" ALLOWED ")} ${textOf(result)}`);
  return ActionReceiptSchema.parse((result._meta as { gatezero?: { receipt?: unknown } }).gatezero?.receipt);
}

function showReceipt(r: ActionReceipt): void {
  kv("receipt", `${r.receiptId}  ${c.dim(`(Ed25519 ${r.keyId}, audit seq ${r.auditSeq})`)}`);
  kv("policyHash", `${short(r.policyHash)} ${c.dim("= sha256 of the exact policy file in force")}`);
  kv("rule", r.matchedRuleId);
  const a = r.accountability;
  kv("accountable", a === undefined ? "not declared" : `${c.bold(a.owner)}${a.liabilityCapMinor !== undefined && a.currency !== undefined ? ` (liability cap ${formatMinor(a.liabilityCapMinor, a.currency)})` : ""}`);
  kv("reversibility", r.reversibility === "irreversible" ? c.red(r.reversibility) : c.green(r.reversibility ?? "?"));
  const p = r.compensationPlan;
  if (p !== undefined) kv("compensation", `${c.bold(p.tool)}(${JSON.stringify(p.arguments)}) ${c.dim(`until ${p.expiresAt}`)}`);
  kv("integrity", r.integrity ?? "?");
}

// ---------------------------------------------------------------------------
// The show
// ---------------------------------------------------------------------------

out();
out(c.bold("GateZero · Verifiable accountability, policy binding & compensating rollback"));
out(c.dim(`policy: policies/example-accountability.yaml (sha256 ${loaded.policyHash.slice(0, 16)}…)`));

// Act 1 ---------------------------------------------------------------------
header("ACT 1", "A compensable action: the agent charges $40.00", c.inverseBlue);
const charge = await call("charge", { customer: "cus_acme_corp", amount_cents: 4000, currency: "USD", memo: "March subscription" });
showReceipt(charge);
out(c.dim("  the plan was resolved from $result.charge_id + $args.amount_cents + $args.currency and is covered by the signature."));

// Act 2 ---------------------------------------------------------------------
header("ACT 2", "An operator rolls it back (the customer was already billed)", c.inverseYellow);
const reversalLedger = new FileReversalLedger(join(dir, "reversals"));
const rollback = () =>
  executeRollback({
    receipt: charge,
    publicKeyPem: gatewayKeys.publicKeyPem,
    signer: gatewayKey,
    executor: compensate,
    ledger: reversalLedger,
    actor: "ops:dana",
    reason: "Duplicate charge: customer was already billed for March",
    server: "payments",
    auditLog: { path: auditPath, publicKeyPem: gatewayKeys.publicKeyPem },
  });
await audit.flush();
out(`  ${c.magenta("operator:")} gatezero rollback --receipt ${charge.receiptId.slice(0, 8)}… --actor ops:dana`);
const first = await rollback();
if (!first.ok) throw new Error(`${first.code}: ${first.reason}`);
out(`  ${verdict(true, "REVERSED")} receipt signature ✓  audit chain + link ✓  window ✓  ledger claim ✓  → ${c.bold("refund_charge")} executed`);
kv("reversal", `${first.reversal.reversalId}  ${c.dim(`(${first.reversal.outcome})`)}`);
kv("links to", `receipt ${first.reversal.originalReceiptId.slice(0, 8)}…  sha256 ${short(first.reversal.originalReceiptHash)}`);
kv("policyHash", `${short(first.reversal.policyHash)} ${c.dim("(same policy as the original action)")}`);
const linked = verifyReversalReceipt(first.reversal, { publicKeyPem: gatewayKeys.publicKeyPem, originalReceipt: charge });
kv("offline check", linked.ok ? c.green("verifyReversalReceipt: VALID (signature + link to the original)") : c.red(linked.reason));
out();
out(`  ${c.magenta("second operator (or a retry script):")} gatezero rollback --receipt ${charge.receiptId.slice(0, 8)}…`);
const second = await rollback();
out(`  ${verdict(false, second.ok ? "?" : second.code)} ${second.ok ? "" : c.dim(second.reason)}`);
const forged = verifyReversalReceipt({ ...first.reversal, actor: "ops:mallory" }, { publicKeyPem: gatewayKeys.publicKeyPem });
out(`  ${verdict(false, forged.ok ? "?" : forged.code)} ${c.dim("a reversal receipt edited after signing (actor changed)")}`);

// Act 3 ---------------------------------------------------------------------
header("ACT 3", "An irreversible action goes wrong", c.inverseRed);
const payout = await call("send_payout", { vendor: "Northwind Supplies", invoice: "INV-1182", amount_cents: 125_000, currency: "USD" });
showReceipt(payout);
out(`  ${c.magenta("finance:")} the invoice was already paid last week. Roll it back?`);
const attempt = await executeRollback({ receipt: payout, publicKeyPem: gatewayKeys.publicKeyPem, signer: gatewayKey, executor: compensate, ledger: reversalLedger, actor: "finance:lee", reason: "duplicate payout" });
out(`  ${verdict(false, attempt.ok ? "?" : attempt.code)} ${attempt.ok ? "" : c.dim(attempt.reason)}`);
out(`  ${c.magenta("finance:")} gatezero claim --kind irreversible_action --amount-minor 125000 --currency USD`);
const claim = createRemediationClaim({
  receipt: payout,
  receiptPublicKeyPem: gatewayKeys.publicKeyPem,
  signer: gatewayKey,
  claimant: "acme-finance",
  kind: "irreversible_action",
  reason: "Duplicate vendor payout for INV-1182 (already paid on 2026-12-01)",
  claimedAmount: { amountMinor: 125_000, currency: "USD" },
});
if (!claim.ok) throw new Error(`${claim.code}: ${claim.reason}`);
out(`  ${verdict(true, "CLAIM SIGNED")} ${claim.claim.claimId}  ${c.dim(`(${JSON.stringify(claim.claim).length} bytes, self-contained JSON)`)}`);
out();
out(`  ${c.bold("Insurer / auditor")} ${c.dim("(offline: public key + the JSON, no access to Acme's systems)")}`);
const insurer = verifyRemediationClaim(JSON.parse(JSON.stringify(claim.claim)), { publicKeyPem: gatewayKeys.publicKeyPem });
if (!insurer.ok) throw new Error(insurer.reason);
const cl = insurer.claim;
kv("verdict", c.green("verifyRemediationClaim: VALID"));
kv("action", `${cl.receipt.server}/${cl.receipt.tool} under rule ${cl.receipt.matchedRuleId}`);
kv("policyHash", `${short(cl.policyHash)} ${c.dim("(matches the gateway-signed receipt)")}`);
kv("integrity", `${cl.integrity ?? "?"} ${c.dim("(the agent had not ingested untrusted data)")}`);
kv("liable owner", `${cl.accountability?.owner ?? "?"} (cap ${cl.accountability?.liabilityCapMinor !== undefined ? formatMinor(cl.accountability.liabilityCapMinor, cl.accountability.currency ?? "USD") : "?"})`);
kv("claimed", cl.claimedAmount !== undefined ? formatMinor(cl.claimedAmount.amountMinor, cl.claimedAmount.currency) : "none");
const inflated = verifyRemediationClaim({ ...cl, claimedAmount: { amountMinor: 900_000, currency: "USD" } }, { publicKeyPem: gatewayKeys.publicKeyPem });
out(`  ${verdict(false, inflated.ok ? "?" : inflated.code)} ${c.dim("the same claim with the amount inflated to $9,000.00")}`);

// Finale --------------------------------------------------------------------
header("FINALE", "One verifiable story per action", c.inverseBlue);
const chargeChain = verifyAccountabilityChain({ receipt: charge, reversal: first.reversal, publicKeyPem: gatewayKeys.publicKeyPem });
const payoutChain = verifyAccountabilityChain({ receipt: payout, claim: claim.claim, publicKeyPem: gatewayKeys.publicKeyPem });
kv("charge", chargeChain.ok ? c.green(`status ${chargeChain.status}`) : c.red(chargeChain.reason));
kv("payout", payoutChain.ok ? c.yellow(`status ${payoutChain.status}`) : c.red(payoutChain.reason));
out(`  ${c.dim("payments ledger:")}`);
for (const line of ledger) out(`    ${line.startsWith("+") ? c.green(line) : c.red(line)}`);
out();
rule();
out(c.bold("Every action names its policy, its owner and its undo path. Nothing here trusts a server."));
out();

await agent.close();
await mcp.close();
await audit.flush();
await rm(dir, { recursive: true, force: true });
