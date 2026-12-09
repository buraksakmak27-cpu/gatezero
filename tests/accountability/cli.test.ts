/**
 * CLI: `gatezero rollback` runs the sealed compensation against a real
 * downstream MCP server (spawned over stdio), exactly once; `claim`,
 * `verify-reversal` and `verify-claim` work offline on the JSON artifacts.
 */
import { randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { main, type CliIO } from "../../src/cli.js";
import { generateSigningKeyPair, signingKeyFromPem } from "../../src/audit/index.js";
import { issueActionReceipt, type ActionReceipt } from "../../src/receipts/index.js";
import { canonicalJson, sha256Hex } from "../../src/utils/canonical.js";
import { tempDir } from "../audit/helpers.js";
import { MOCK_PATH, policyYaml } from "../proxy/harness.js";

function captureIO(env: Record<string, string> = {}): CliIO & { out: () => string; err: () => string } {
  let out = "";
  let err = "";
  return { stdout: { write: (s: string) => (out += s) }, stderr: { write: (s: string) => (err += s) }, env, out: () => out, err: () => err };
}

const HEX = "c".repeat(64);
const keys = generateSigningKeyPair();
const signer = signingKeyFromPem(keys.privateKeyPem);
const PLAN_ARGS = { owner: "my-org", repo: "app", title: "Revert: duplicate deploy issue" };

function receipt(overrides: Partial<Parameters<typeof issueActionReceipt>[0]> = {}): ActionReceipt {
  return issueActionReceipt(
    {
      receiptId: randomUUID(),
      requestId: randomUUID(),
      issuedAt: new Date().toISOString(),
      server: "mock",
      tool: "delete_repository",
      argsHash: HEX,
      resultHash: HEX,
      isError: false,
      policyHash: HEX,
      matchedRuleId: "allow-delete",
      effect: "allow",
      integrity: "trusted",
      reversibility: "compensable",
      accountability: { owner: "platform-team", liabilityCapMinor: 100000, currency: "USD" },
      compensationPlan: {
        server: "mock",
        tool: "create_issue",
        arguments: PLAN_ARGS,
        argumentsHash: sha256Hex(canonicalJson(PLAN_ARGS)),
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      },
      auditSeq: 3,
      auditEntryHash: HEX,
      ...overrides,
    },
    signer,
  );
}

async function fixture() {
  const dir = await tempDir();
  const callsFile = join(dir, "calls.jsonl");
  const policyPath = join(dir, "policy.yaml");
  await writeFile(policyPath, policyYaml({ mockArgs: ["--import", "tsx", MOCK_PATH, "--calls-file", callsFile], auditPath: join(dir, "audit.jsonl") }));
  const privPath = join(dir, "gateway.key");
  const pubPath = join(dir, "gateway.pub");
  await writeFile(privPath, keys.privateKeyPem, { mode: 0o600 });
  await writeFile(pubPath, keys.publicKeyPem);
  const write = async (name: string, value: unknown): Promise<string> => {
    const path = join(dir, name);
    await writeFile(path, JSON.stringify(value, null, 2));
    return path;
  };
  const mockCalls = async (): Promise<{ event: string; tool?: string; arguments?: unknown }[]> => {
    try {
      return (await readFile(callsFile, "utf8")).split("\n").filter(Boolean).map((l) => JSON.parse(l) as { event: string });
    } catch {
      return [];
    }
  };
  return { dir, policyPath, privPath, pubPath, write, mockCalls };
}

describe("CLI accountability commands", () => {
  it("rollback compensates exactly once against the real downstream; verify-reversal checks the link", async () => {
    const f = await fixture();
    const original = receipt();
    const receiptPath = await f.write("receipt.json", original);
    const reversalPath = join(f.dir, "reversal.json");
    const argv = (out: string) => [
      "rollback",
      "--receipt", receiptPath,
      "--public-key", f.pubPath,
      "--policy", f.policyPath,
      "--server", "mock",
      "--signing-key-file", f.privPath,
      "--actor", "ops:dana",
      "--reason", "deleted the wrong repo",
      "--ledger-dir", join(f.dir, "reversals"),
      "--out", out,
    ];

    const io = captureIO({ GZ_TEST_MOCK_TOKEN: "x" });
    expect(await main(argv(reversalPath), io)).toBe(0);
    expect(io.err()).toMatch(/OK: compensated with mock\/create_issue/);
    expect((await f.mockCalls()).filter((e) => e.event === "call")).toEqual([{ event: "call", tool: "create_issue", arguments: PLAN_ARGS }]);

    const again = captureIO({ GZ_TEST_MOCK_TOKEN: "x" });
    expect(await main(argv(join(f.dir, "reversal2.json")), again)).toBe(1);
    expect(again.err()).toMatch(/ALREADY_REVERSED/);
    expect((await f.mockCalls()).filter((e) => e.event === "call")).toHaveLength(1);

    const verify = captureIO();
    expect(await main(["verify-reversal", "--file", reversalPath, "--public-key", f.pubPath, "--receipt", receiptPath], verify)).toBe(0);
    expect(verify.out()).toMatch(/OK: reversal receipt is valid[\s\S]*outcome:\s+compensated[\s\S]*LINK VERIFIED/);

    const reversal = JSON.parse(await readFile(reversalPath, "utf8")) as Record<string, unknown>;
    const tampered = await f.write("tampered.json", { ...reversal, actor: "nobody" });
    const bad = captureIO();
    expect(await main(["verify-reversal", "--file", tampered, "--public-key", f.pubPath], bad)).toBe(1);
    expect(bad.out()).toMatch(/INVALID[\s\S]*BAD_SIGNATURE/);
  }, 60_000);

  it("rollback refuses an expired window without touching the downstream server", async () => {
    const f = await fixture();
    const expired = receipt({
      issuedAt: new Date(Date.now() - 7200_000).toISOString(),
      compensationPlan: { server: "mock", tool: "create_issue", arguments: PLAN_ARGS, argumentsHash: sha256Hex(canonicalJson(PLAN_ARGS)), expiresAt: new Date(Date.now() - 3600_000).toISOString() },
    });
    const io = captureIO({ GZ_TEST_MOCK_TOKEN: "x" });
    const code = await main(
      ["rollback", "--receipt", await f.write("r.json", expired), "--public-key", f.pubPath, "--policy", f.policyPath, "--server", "mock", "--signing-key-file", f.privPath, "--actor", "a", "--reason", "r", "--ledger-dir", join(f.dir, "l")],
      io,
    );
    expect(code).toBe(1);
    expect(io.err()).toMatch(/COMPENSATION_WINDOW_EXPIRED/);
    expect((await f.mockCalls()).filter((e) => e.event === "call")).toHaveLength(0);
  }, 60_000);

  it("claim + verify-claim for an irreversible action", async () => {
    const f = await fixture();
    const irreversible = receipt({ reversibility: "irreversible", compensationPlan: undefined });
    const claimPath = join(f.dir, "claim.json");
    const io = captureIO();
    const code = await main(
      [
        "claim", "--receipt", await f.write("r.json", irreversible), "--public-key", f.pubPath, "--signing-key-file", f.privPath,
        "--claimant", "acme-legal", "--kind", "irreversible_action", "--reason", "Production repo deleted", "--amount-minor", "50000", "--currency", "USD", "--out", claimPath,
      ],
      io,
    );
    expect(code).toBe(0);
    const verify = captureIO();
    expect(await main(["verify-claim", "--file", claimPath, "--public-key", f.pubPath], verify)).toBe(0);
    expect(verify.out()).toMatch(/OK: remediation claim is valid[\s\S]*USD 500\.00[\s\S]*platform-team \(liability cap USD 1000\.00\)[\s\S]*irreversible/);

    const claim = JSON.parse(await readFile(claimPath, "utf8")) as Record<string, unknown>;
    const bad = captureIO();
    expect(await main(["verify-claim", "--file", await f.write("bad.json", { ...claim, kind: "dispute" }), "--public-key", f.pubPath], bad)).toBe(1);
    expect(bad.out()).toMatch(/BAD_SIGNATURE/);

    const over = captureIO();
    expect(
      await main(
        ["claim", "--receipt", join(f.dir, "r.json"), "--public-key", f.pubPath, "--signing-key-file", f.privPath, "--claimant", "x", "--kind", "irreversible_action", "--reason", "r", "--amount-minor", "100001", "--currency", "USD"],
        over,
      ),
    ).toBe(1);
    expect(over.err()).toMatch(/EXCEEDS_LIABILITY_CAP/);

    const usage = captureIO();
    expect(await main(["claim", "--kind", "refund_please"], usage)).toBe(2);
  });
});
