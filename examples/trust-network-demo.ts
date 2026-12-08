/**
 * GateZero two-sided trust network demo (offline, ~3 seconds).
 *
 *   Company A "Acme Corp"  (issuer)        publishes /.well-known/gatezero-keys.json
 *                                          and delegates a $50 spend mandate:
 *                                          user:alice -> shopping-agent
 *   Company B "CloudBank"  (counterparty)  protects POST /v1/charge with
 *                                          createGateZeroVerifier (3 lines)
 *
 * Both run as real local HTTP servers on 127.0.0.1. The only demo-specific
 * setting is `allowInsecureLoopback` (plain http:// discovery to loopback),
 * which production deployments never set.
 *
 *   npm run demo:network
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { z } from "zod";
import { generateSigningKeyPair, signingKeyFromPem } from "../src/audit/signing.js";
import { createRootDelegation, type DelegationToken } from "../src/delegation/token.js";
import {
  TrustRegistry,
  createAgentProofHeader,
  createGateZeroVerifier,
  createRegistryDocument,
  rejectUnverified,
  verifyNodeHttpRequest,
  type RegistryDocument,
} from "../src/verify/index.js";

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
  cyan: sgr("36"),
  magenta: sgr("35"),
  inverseRed: sgr("1;97;41"),
  inverseGreen: sgr("1;97;42"),
  inverseBlue: sgr("1;97;44"),
};
const out = (line = ""): void => void process.stdout.write(`${line}\n`);
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const WIDTH = 78;
const rule = (): void => out(c.dim("─".repeat(WIDTH)));
const header = (tag: string, title: string, paint: (s: string) => string): void => {
  out();
  out(`${paint(` ${tag} `)} ${c.bold(title)}`);
  rule();
};
const usd = (minor: number): string => `$${Math.trunc(minor / 100)}.${String(minor % 100).padStart(2, "0")}`;

function listen(server: Server): Promise<string> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`));
  });
}

// ---------------------------------------------------------------------------
// Company A: Acme Corp (the agent's issuer)
// ---------------------------------------------------------------------------

const ACME_DOMAIN = "acme.example";
const acmeRoot = generateSigningKeyPair();
const agentKeys = generateSigningKeyPair();
const agentKey = signingKeyFromPem(agentKeys.privateKeyPem);

let acmeRegistry: RegistryDocument = createRegistryDocument({ issuerDomain: ACME_DOMAIN, keys: [{ publicKeyPem: acmeRoot.publicKeyPem }] });

const acmeServer = createServer((req, res) => {
  if (req.method === "GET" && req.url === "/.well-known/gatezero-keys.json") {
    res.writeHead(200, { "content-type": "application/json", "cache-control": "max-age=1" });
    res.end(JSON.stringify(acmeRegistry));
    return;
  }
  res.writeHead(404).end();
});

// ---------------------------------------------------------------------------
// Company B: CloudBank API (the counterparty)
// ---------------------------------------------------------------------------

const ChargeSchema = z.strictObject({ amount: z.number(), currency: z.string(), memo: z.string().optional() });
let cloudbankOrigin = "";
let ledgerMinor = 0;
const serverLog: string[] = [];

function cloudbankApp(registry: TrustRegistry) {
  // ── The 3-line integration ────────────────────────────────────────────────
  const verifier = createGateZeroVerifier({ registry, server: "cloudbank" });
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.method !== "POST" || req.url !== "/v1/charge") return void res.writeHead(404).end();
    const { result, body } = await verifyNodeHttpRequest(verifier, req, {
      origin: cloudbankOrigin,
      tool: "charge",
      spend: (raw) => {
        const charge = ChargeSchema.parse(JSON.parse(raw.toString("utf8")));
        return { amountMinor: charge.amount, currency: charge.currency };
      },
    });
    if (!result.ok) {
      serverLog.push(`${c.red("✗ refused")} ${result.statusCode} ${result.code}`);
      return rejectUnverified(res, result);
    }
    // ──────────────────────────────────────────────────────────────────────────
    const charge = ChargeSchema.parse(JSON.parse(body.toString("utf8")));
    ledgerMinor += charge.amount;
    const id = result.identity;
    serverLog.push(`${c.green("✓ verified")} ${c.bold(`${id.issuerDomain} / ${id.chainPath.join(" -> ")}`)}  charged ${usd(charge.amount)}`);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ status: "charged", amount: charge.amount, currency: charge.currency, verifiedAgent: id.agent, onBehalfOf: id.rootPrincipal }));
  };
}

// ---------------------------------------------------------------------------
// The agent (runs at Acme, calls CloudBank)
// ---------------------------------------------------------------------------

interface SentRequest {
  readonly body: string;
  readonly proof: string | undefined;
}

async function send(request: SentRequest): Promise<{ status: number; json: unknown }> {
  const res = await fetch(`${cloudbankOrigin}/v1/charge`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(request.proof !== undefined ? { "x-gatezero-proof": request.proof } : {}) },
    body: request.body,
  });
  return { status: res.status, json: await res.json() };
}

function signedCharge(chain: readonly DelegationToken[], amountMinor: number, memo: string): SentRequest {
  const body = JSON.stringify({ amount: amountMinor, currency: "USD", memo });
  const proof = createAgentProofHeader({
    issuerDomain: ACME_DOMAIN,
    delegationChain: chain,
    leafPrivateKey: agentKey,
    method: "POST",
    target: `${cloudbankOrigin}/v1/charge`,
    body,
  });
  return { body, proof };
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

interface Outcome {
  readonly label: string;
  readonly expected: number;
  readonly status: number;
  readonly detail: string;
}

async function main(): Promise<void> {
  const started = performance.now();
  out();
  out(c.bold("GateZero Trust Network: two companies, one open verification standard"));
  out(c.dim("Acme Corp's AI agent buys from CloudBank. CloudBank has never seen this agent before."));

  const acmeUrl = await listen(acmeServer);
  const registry = new TrustRegistry({
    discovery: {
      issuers: [ACME_DOMAIN],
      urlOverrides: { [ACME_DOMAIN]: `${acmeUrl}/.well-known/gatezero-keys.json` },
      cacheTtlSeconds: 1,
      allowInsecureLoopback: true, // demo only: plain http:// on 127.0.0.1
    },
  });
  const app = cloudbankApp(registry);
  const cloudbank = createServer((req, res) => {
    app(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(400).end();
    });
  });
  cloudbankOrigin = await listen(cloudbank);

  header("ACME", "Company A: Acme Corp (issuer)", c.inverseBlue);
  out(`  publishes   ${c.cyan(`https://${ACME_DOMAIN}/.well-known/gatezero-keys.json`)} ${c.dim(`(served at ${acmeUrl})`)}`);
  out(`  root key    ${acmeRegistry.keys[0]?.keyId ?? "?"} ${c.green("active")}`);
  const chain = [
    createRootDelegation(signingKeyFromPem(acmeRoot.privateKeyPem), {
      rootPrincipal: "user:alice",
      subject: "shopping-agent",
      subjectPublicKeyPem: agentKeys.publicKeyPem,
      scope: { servers: ["cloudbank"], tools: ["charge"] },
      maxDepth: 0,
      ttlSeconds: 3600,
      budget: { currency: "USD", maxPerCallMinor: 5000, maxTotalMinor: 5000 },
    }),
  ];
  out(`  delegates   ${c.bold("user:alice -> shopping-agent")}  scope cloudbank/charge, spend mandate ${c.bold("USD 50.00")}`);
  out(`  agent key   Ed25519, held only by shopping-agent (Proof-of-Possession on every request)`);

  header("BANK", "Company B: CloudBank API (counterparty)", c.inverseBlue);
  out(`  POST ${cloudbankOrigin}/v1/charge, protected by:`);
  out(c.cyan(`    const verifier = createGateZeroVerifier({ registry, server: "cloudbank" });`));
  out(c.cyan(`    const { result } = await verifyNodeHttpRequest(verifier, req, { origin, tool: "charge", spend });`));
  out(c.cyan(`    if (!result.ok) return rejectUnverified(res, result);`));

  header("LIVE", "Five requests over real HTTP", c.inverseBlue);
  const outcomes: Outcome[] = [];
  const run = async (n: number, label: string, expected: number, request: SentRequest): Promise<void> => {
    serverLog.length = 0;
    const { status, json } = await send(request);
    const error = typeof json === "object" && json !== null && "error" in json ? String((json as { error: unknown }).error) : "";
    const ok = status === 200;
    const badge = ok ? c.inverseGreen(` ${status} ACCEPTED `) : c.inverseRed(` ${status} REJECTED `);
    out(`  ${c.bold(`${n}.`)} ${label}`);
    out(`     ${badge} ${ok ? "" : c.red(error)}`);
    for (const line of serverLog) out(`     ${c.dim("CloudBank:")} ${line}`);
    outcomes.push({ label, expected, status, detail: ok ? "charged" : error });
    out();
  };

  // 1. A rogue agent with no proof at all.
  await run(1, "Rogue agent, no X-GateZero-Proof header, charges $25.00", 401, {
    body: JSON.stringify({ amount: 2500, currency: "USD", memo: "totally legit" }),
    proof: undefined,
  });

  // 2. The real agent, inside its mandate.
  const legit = signedCharge(chain, 2500, "office supplies");
  await run(2, "shopping-agent (Acme) charges $25.00 with a signed proof", 200, legit);

  // 3. An attacker captured request 2 off the wire and replays it byte-for-byte.
  await run(3, "Attacker replays the captured header + body of request 2", 401, legit);

  // 4. The real agent tries to exceed its $50 mandate.
  await run(4, "shopping-agent charges $75.00 (mandate is $50.00)", 403, signedCharge(chain, 7500, "big order"));

  // 5. Acme revokes the agent's delegation token.
  const tokenId = chain[0]?.id ?? "";
  acmeRegistry = createRegistryDocument({ issuerDomain: ACME_DOMAIN, keys: [{ publicKeyPem: acmeRoot.publicKeyPem }], revokedTokenIds: [tokenId] });
  out(`  ${c.yellow("⚠")}  Acme revokes token ${c.bold(tokenId.slice(0, 12))}… in its registry; CloudBank's 1 s discovery cache expires`);
  await sleep(1100);
  out();
  await run(5, "shopping-agent charges $10.00 after revocation", 401, signedCharge(chain, 1000, "after revoke"));

  acmeServer.close();
  cloudbank.close();

  header("SUMMARY", "What CloudBank learned, with no shared secrets and no account at Acme", c.inverseBlue);
  for (const [i, o] of outcomes.entries()) {
    const pass = o.status === o.expected;
    out(`  ${pass ? c.green("✓") : c.red("✗")} ${String(i + 1)}. ${o.label.padEnd(58)} ${String(o.status)} ${c.dim(o.detail)}`);
  }
  out();
  out(`  CloudBank ledger: ${c.bold(usd(ledgerMinor))} charged (exactly one legitimate request)`);
  out(c.dim(`  finished in ${((performance.now() - started) / 1000).toFixed(1)} s`));
  out();
  if (outcomes.some((o) => o.status !== o.expected)) {
    out(c.red("Unexpected outcome: the demo did not behave as documented."));
    process.exitCode = 1;
  }
}

main().catch((err: unknown) => {
  process.stderr.write(`demo failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
