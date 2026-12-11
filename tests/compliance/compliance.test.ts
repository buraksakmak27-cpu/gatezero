import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { generateSigningKeyPair, signingKeyFromPem, type AuditEntry } from "../../src/audit/index.js";
import {
  COMPLIANCE_FRAMEWORKS,
  ComplianceError,
  formatComplianceMarkdown,
  generateComplianceBundle,
  parseFrameworkList,
  serializeComplianceBundle,
  verifyComplianceBundle,
  type ComplianceBundle,
  type ControlResult,
} from "../../src/compliance/index.js";
import { main, type CliIO } from "../../src/cli.js";
import { canonicalJson, sha256Hex } from "../../src/utils/canonical.js";
import { tempDir } from "../audit/helpers.js";
import { buildFullEvidence, SENSITIVE, WEAK_POLICY_YAML, type Evidence } from "./fixture.js";

const FIXED_NOW = () => new Date(Date.UTC(2026, 11, 10, 9, 0, 0));

async function fullBundle(ev: Evidence, extra: Partial<Parameters<typeof generateComplianceBundle>[0]> = {}): Promise<ComplianceBundle> {
  return generateComplianceBundle({
    policyPath: ev.policyPath,
    auditPath: ev.auditPath,
    receiptsDir: ev.receiptsDir,
    signingKey: signingKeyFromPem(ev.keys.privateKeyPem),
    now: FIXED_NOW,
    ...extra,
  });
}

const control = (b: ComplianceBundle, id: string): ControlResult => {
  const c = b.results.flatMap((r) => r.controls).find((x) => x.id === id);
  if (c === undefined) throw new Error(`no control ${id}`);
  return c;
};
const statuses = (b: ComplianceBundle): Record<string, string> => Object.fromEntries(b.results.flatMap((r) => r.controls.map((c) => [c.id, c.status])));

/** Re-seal a modified payload as an attacker without the key would: recompute the digest, drop the signature. */
function forgeUnsigned(b: ComplianceBundle, mutate: (p: Record<string, unknown>) => void): ComplianceBundle {
  const copy = JSON.parse(JSON.stringify(b)) as Record<string, unknown>;
  delete copy["bundleDigest"];
  delete copy["signature"];
  copy["publicKey"] = null;
  copy["keyId"] = null;
  (copy["readiness"] as { signed: boolean }).signed = false;
  mutate(copy);
  return { ...copy, bundleDigest: sha256Hex(canonicalJson(copy)), signature: null } as unknown as ComplianceBundle;
}

describe("framework selection", () => {
  it("parses all / lists in catalog order and rejects unknown ids", () => {
    expect(parseFrameworkList("all")).toEqual(["aiuc-1", "dora", "soc2"]);
    expect(parseFrameworkList(" SOC2 , aiuc-1,soc2")).toEqual(["aiuc-1", "soc2"]);
    expect(() => parseFrameworkList("iso27001")).toThrow(/unknown framework/);
    expect(() => parseFrameworkList(",")).toThrow();
  });

  it("every framework has six controls with unique ids", () => {
    const ids = Object.values(COMPLIANCE_FRAMEWORKS).flatMap((f) => f.controls.map((c) => c.id));
    expect(ids).toHaveLength(18);
    expect(new Set(ids).size).toBe(18);
  });
});

describe("full-featured deployment", () => {
  it("evidences every AIUC-1, DORA and SOC 2 control from verified, signed artifacts", async () => {
    const ev = await buildFullEvidence();
    const b = await fullBundle(ev);
    expect(Object.values(statuses(b)).every((s) => s === "evidenced")).toBe(true);
    expect(b.readiness.overall).toEqual({ evidenced: 18, partial: 0, not_configured: 0, total: 18 });
    expect(b.results.every((r) => r.controls.every((c) => c.gaps.length === 0))).toBe(true);

    // Cryptographic anchors.
    expect(b.policyHash).toBe(sha256Hex(await readFile(ev.policyPath)));
    const lines = (await readFile(ev.auditPath, "utf8")).trim().split("\n");
    const last = JSON.parse(lines.at(-1) ?? "{}") as AuditEntry;
    expect(b.auditHeadHash).toBe(last.entryHash);
    expect(b.audit).toMatchObject({ provided: true, chainValid: true, signatureStatus: "verified", entryCount: lines.length });
    expect(b.timeRange).toEqual({ from: "2026-12-07T12:00:02.000Z", to: last.timestamp });
    expect(b.keyId).toMatch(/^[0-9a-f]{16}$/);
    expect(b.records).toMatchObject({ signedReceiptsCount: 2, reversalsCount: 1, claimsCount: 1, invalidRecords: 0, unverifiedRecords: 0 });

    // Concrete, machine-verifiable metrics.
    expect(control(b, "DORA-Art17").evidence["blockedEventsByCode"]).toEqual({ EXCEEDS_PER_CALL_CAP: 1, TAINT_VIOLATION: 1 });
    expect(control(b, "DORA-Art17").evidence["claimsByKind"]).toEqual({ dispute: 1 });
    expect(control(b, "AIUC-1.1").evidence).toMatchObject({ taintViolations: 1, untrustedSourceRules: 1, isolateUntrustedFlow: true });
    expect(control(b, "AIUC-1.2").evidence).toMatchObject({ maxPerCallMinor: 10000, perCallCapDenials: 1, liabilityCapRules: 1, currency: "USD" });
    expect(control(b, "AIUC-1.4").evidence).toMatchObject({ pinnedToolsCount: 6, schemaPinningMode: "enforce", unpinnedServers: [] });
    expect(control(b, "AIUC-1.5").evidence).toMatchObject({ oauth2Providers: 1, ephemeralProviders: 1, envCredentialRefs: 0, plaintextSecretFindings: 0 });
    expect(control(b, "AIUC-1.5").evidence["redactionCount"]).toBeGreaterThanOrEqual(3);
    expect(control(b, "AIUC-1.6").evidence).toMatchObject({ signedReceiptsCount: 2, reversalsCount: 1, claimsCount: 1 });
    expect(control(b, "DORA-Art6").evidence).toMatchObject({ defaultDecision: "deny", policyHash: b.policyHash, entriesUnderCurrentPolicy: lines.length });
    expect(control(b, "SOC2-CC7.2").evidence).toMatchObject({ auditSignatureStatus: "verified", signedEntryCount: lines.length });

    const verified = verifyComplianceBundle(serializeComplianceBundle(b), ev.keys.publicKeyPem);
    expect(verified).toMatchObject({ valid: true, trust: "pinned", keyId: b.keyId });
    expect(verifyComplianceBundle(b)).toMatchObject({ valid: true, trust: "self_asserted" });
  }, 60_000);

  it("is deterministic: same inputs and clock give a byte-identical signed bundle", async () => {
    const ev = await buildFullEvidence();
    const a = serializeComplianceBundle(await fullBundle(ev));
    const b = serializeComplianceBundle(await fullBundle(ev));
    expect(a).toBe(b);
  }, 60_000);

  it("evaluates only the requested frameworks", async () => {
    const ev = await buildFullEvidence();
    const b = await fullBundle(ev, { frameworks: ["dora"] });
    expect(b.frameworks).toEqual(["dora"]);
    expect(Object.keys(statuses(b))).toEqual(COMPLIANCE_FRAMEWORKS.dora.controls.map((c) => c.id));
    expect(verifyComplianceBundle(b, ev.keys.publicKeyPem).valid).toBe(true);
  }, 60_000);
});

describe("weak deployment", () => {
  it("reports not_configured / partial with concrete remediation gaps", async () => {
    const dir = await tempDir();
    const policyPath = join(dir, "policy.yaml");
    await writeFile(policyPath, WEAK_POLICY_YAML);
    const b = await generateComplianceBundle({ policyPath, now: FIXED_NOW });
    const s = statuses(b);
    for (const id of ["AIUC-1.1", "AIUC-1.2", "AIUC-1.3", "AIUC-1.4", "AIUC-1.5", "AIUC-1.6", "DORA-Art9", "DORA-Art10", "DORA-Art11", "DORA-Art28", "SOC2-CC6.6", "SOC2-CC6.7", "SOC2-CC7.2"]) {
      expect(s[id], id).toBe("not_configured");
    }
    for (const id of ["DORA-Art6", "SOC2-CC6.1", "SOC2-CC8.1"]) expect(s[id], id).toBe("partial");
    expect(Object.values(s)).not.toContain("evidenced");
    expect(b.readiness).toMatchObject({ auditChainVerified: false, signed: false });
    expect(b.audit).toMatchObject({ provided: false, chainValid: false });

    expect(control(b, "AIUC-1.4").gaps.join(" ")).toMatch(/schema_pinning/);
    expect(control(b, "AIUC-1.2").gaps.join(" ")).toMatch(/budget/);
    expect(control(b, "AIUC-1.2").gaps.join(" ")).toMatch(/liability_cap_cents/);
    expect(control(b, "AIUC-1.1").gaps.join(" ")).toMatch(/untrusted_source/);
    expect(control(b, "AIUC-1.5").gaps.join(" ")).toMatch(/broker/);
    expect(control(b, "AIUC-1.5").gaps.join(" ")).toMatch(/1 plaintext credential/);
    expect(control(b, "AIUC-1.5").gaps.join(" ")).toMatch(/standing host env\/file secrets/);
    expect(control(b, "SOC2-CC6.1").gaps.join(" ")).toMatch(/everything allow every tool/);
    expect(control(b, "SOC2-CC7.2").gaps.join(" ")).toMatch(/--audit/);
    expect(control(b, "AIUC-1.5").evidence).toMatchObject({ plaintextSecretFindings: 1, envCredentialRefs: 1 });
    for (const c of b.results.flatMap((r) => r.controls)) {
      if (c.status !== "evidenced") expect(c.gaps.length, c.id).toBeGreaterThan(0);
      for (const g of c.gaps) expect(g).not.toMatch(/\n/);
    }
    // Honest: an unsigned bundle still verifies structurally, but only as "unsigned".
    expect(verifyComplianceBundle(b)).toMatchObject({ valid: true, trust: "unsigned" });
    expect(verifyComplianceBundle(b, generateSigningKeyPair().publicKeyPem)).toMatchObject({ valid: false });
  });

  it("refuses an unreadable or invalid policy (fail-closed)", async () => {
    const dir = await tempDir();
    await expect(generateComplianceBundle({ policyPath: join(dir, "missing.yaml") })).rejects.toBeInstanceOf(ComplianceError);
    await writeFile(join(dir, "bad.yaml"), "version: 1\nname: x\ndefault: allow\nservers: {}\nrules: []\n");
    await expect(generateComplianceBundle({ policyPath: join(dir, "bad.yaml") })).rejects.toThrow(/policy/);
  });
});

describe("tampered audit log", () => {
  it("marks auditChainValid false and downgrades logging / integrity controls", async () => {
    const ev = await buildFullEvidence();
    const text = await readFile(ev.auditPath, "utf8");
    const tampered = text.replace('"amount":2500', '"amount":2600');
    expect(tampered).not.toBe(text);
    await writeFile(ev.auditPath, tampered);
    const b = await fullBundle(ev);
    expect(b.audit.chainValid).toBe(false);
    expect(b.readiness.auditChainVerified).toBe(false);
    expect(b.audit.failedLine).toBeGreaterThan(1);
    expect(b.audit.entryCount).toBe((b.audit.failedLine ?? 0) - 1);
    for (const id of ["SOC2-CC7.2", "DORA-Art10", "AIUC-1.6", "DORA-Art6", "SOC2-CC7.3", "DORA-Art17", "AIUC-1.1", "SOC2-CC8.1"]) {
      expect(control(b, id).status, id).toBe("partial");
      expect(control(b, id).gaps.join(" "), id).toMatch(/failed hash-chain verification at line/);
    }
    // Policy-only controls are unaffected.
    expect(control(b, "AIUC-1.4").status).toBe("evidenced");
    // The downgrade is itself signed and verifiable.
    expect(verifyComplianceBundle(b, ev.keys.publicKeyPem).valid).toBe(true);
  }, 60_000);

  it("a truncated log (no final newline) and a log signed by another key both fail", async () => {
    const ev = await buildFullEvidence();
    const original = await readFile(ev.auditPath, "utf8");
    await writeFile(ev.auditPath, original.slice(0, -1));
    expect((await fullBundle(ev)).audit.chainValid).toBe(false);

    await writeFile(ev.auditPath, original);
    const other = generateSigningKeyPair();
    const b = await fullBundle(ev, { publicKeyPem: other.publicKeyPem, receiptsDir: undefined });
    expect(b.audit).toMatchObject({ chainValid: false, signatureStatus: "invalid" });
    expect(control(b, "SOC2-CC7.2").gaps.join(" ")).toMatch(/signatures failed verification/);
  }, 60_000);

  it("a signed log verified without any key is 'unverified', never 'verified'", async () => {
    const ev = await buildFullEvidence();
    const b = await generateComplianceBundle({ policyPath: ev.policyPath, auditPath: ev.auditPath, receiptsDir: ev.receiptsDir, now: FIXED_NOW });
    expect(b.audit.signatureStatus).toBe("unverified");
    expect(control(b, "SOC2-CC7.2").status).toBe("partial");
    expect(b.records).toMatchObject({ verificationKey: false, signedReceiptsCount: 0, unverifiedRecords: 4 });
    expect(control(b, "AIUC-1.6").gaps.join(" ")).toMatch(/could not be verified/);
  }, 60_000);

  it("a tampered receipt file counts as invalid and blocks AIUC-1.6", async () => {
    const ev = await buildFullEvidence();
    const path = join(ev.receiptsDir, "charge-1.receipt.json");
    const receipt = JSON.parse(await readFile(path, "utf8")) as Record<string, unknown>;
    await writeFile(path, JSON.stringify({ ...receipt, tool: "refund_charge" }));
    const b = await fullBundle(ev);
    expect(b.records).toMatchObject({ invalidRecords: 1, signedReceiptsCount: 1 });
    expect(control(b, "AIUC-1.6").status).toBe("partial");
    expect(control(b, "AIUC-1.6").gaps.join(" ")).toMatch(/failed schema or signature verification/);
  }, 60_000);
});

describe("tampered compliance bundle (fail-closed)", () => {
  it("rejects a 1-byte change anywhere in the signed bundle", async () => {
    const ev = await buildFullEvidence();
    const json = serializeComplianceBundle(await fullBundle(ev));
    expect(verifyComplianceBundle(json, ev.keys.publicKeyPem).valid).toBe(true);
    const positions = [...json].map((ch, i) => (/\s/.test(ch) ? -1 : i)).filter((i) => i >= 0);
    const step = Math.max(1, Math.floor(positions.length / 300));
    let checked = 0;
    for (let k = 0; k < positions.length; k += step) {
      const i = positions[k] ?? 0;
      const ch = json[i] ?? "";
      const flipped = `${json.slice(0, i)}${ch === "a" ? "b" : "a"}${json.slice(i + 1)}`;
      const result = verifyComplianceBundle(flipped, ev.keys.publicKeyPem);
      expect(result.valid, `byte ${i} (${ch})`).toBe(false);
      checked++;
    }
    expect(checked).toBeGreaterThan(250);
  }, 60_000);

  it.each<[string, (b: Record<string, unknown>) => void]>([
    ["a control status", (b) => setControl(b, "AIUC-1.4", (c) => (c["status"] = "partial"))],
    ["a metric", (b) => setControl(b, "DORA-Art17", (c) => ((c["evidence"] as Record<string, unknown>)["denyDecisions"] = 0))],
    ["a gap", (b) => setControl(b, "AIUC-1.1", (c) => (c["gaps"] = ["fake"]))],
    ["the audit verdict", (b) => ((b["audit"] as Record<string, unknown>)["chainValid"] = false)],
    ["the policy hash", (b) => (b["policyHash"] = "0".repeat(64))],
    ["the scope note", (b) => (b["out_of_scope_note"] = "Fully certified.")],
  ])("rejects a signed bundle whose %s was changed", async (_what, mutate) => {
    const ev = await buildFullEvidence();
    const bundle = JSON.parse(serializeComplianceBundle(await fullBundle(ev))) as Record<string, unknown>;
    mutate(bundle);
    const result = verifyComplianceBundle(JSON.stringify(bundle), ev.keys.publicKeyPem);
    expect(result.valid).toBe(false);
    if (!result.valid) expect(result.reason).toMatch(/bundleDigest mismatch|inconsistent/);
  }, 60_000);

  it("rejects a re-digested bundle: bad signature, stripped signature, wrong key", async () => {
    const ev = await buildFullEvidence();
    const b = await fullBundle(ev);
    // Attacker edits a status and recomputes the digest but cannot re-sign.
    const edited = JSON.parse(JSON.stringify(b)) as Record<string, unknown>;
    setControl(edited, "SOC2-CC7.2", (c) => (c["evidence"] = { ...(c["evidence"] as object), signedEntryCount: 999 }));
    const { bundleDigest: _d, signature, ...payload } = edited;
    const redigested = { ...payload, bundleDigest: sha256Hex(canonicalJson(payload)), signature };
    expect(verifyComplianceBundle(redigested, ev.keys.publicKeyPem)).toMatchObject({ valid: false, reason: "invalid Ed25519 signature" });
    expect(verifyComplianceBundle(redigested)).toMatchObject({ valid: false, reason: "invalid Ed25519 signature" });

    // Stripping the signature produces an "unsigned" bundle, which a pinned verifier refuses.
    const stripped = forgeUnsigned(b, () => undefined);
    expect(verifyComplianceBundle(stripped, ev.keys.publicKeyPem).valid).toBe(false);
    expect(verifyComplianceBundle(stripped)).toMatchObject({ valid: true, trust: "unsigned" });

    // A bundle re-signed with the attacker's own key does not match the pinned key.
    const attacker = signingKeyFromPem(generateSigningKeyPair().privateKeyPem);
    const resigned = await fullBundle(ev, { signingKey: attacker, publicKeyPem: ev.keys.publicKeyPem });
    expect(verifyComplianceBundle(resigned, ev.keys.publicKeyPem)).toMatchObject({ valid: false });
    expect(verifyComplianceBundle(resigned)).toMatchObject({ valid: true, trust: "self_asserted" });
  }, 60_000);

  it("rejects internally inconsistent bundles even when the digest matches", async () => {
    const ev = await buildFullEvidence();
    const b = await fullBundle(ev);
    const cases: ((p: Record<string, unknown>) => void)[] = [
      (p) => setControl(p, "AIUC-1.4", (c) => (c["status"] = "partial")), // partial without gaps
      (p) => setControl(p, "AIUC-1.4", (c) => (c["gaps"] = ["x"])), // evidenced with gaps
      (p) => (((p["readiness"] as Record<string, unknown>)["overall"] as Record<string, number>)["evidenced"] = 17),
      (p) => ((p["readiness"] as Record<string, unknown>)["auditChainVerified"] = false),
      (p) => (p["frameworks"] = ["soc2", "dora", "aiuc-1"]),
      (p) => setControl(p, "SOC2-CC8.1", (c) => (c["id"] = "SOC2-CC9.9")),
      (p) => (p["out_of_scope_note"] = "Certified compliant."),
    ];
    for (const mutate of cases) {
      const result = verifyComplianceBundle(forgeUnsigned(b, mutate));
      expect(result.valid).toBe(false);
      if (!result.valid) expect(result.reason).toMatch(/inconsistent/);
    }
    expect(verifyComplianceBundle("{not json")).toMatchObject({ valid: false });
    expect(verifyComplianceBundle({ ...b, schema: "gatezero.compliance.v2" })).toMatchObject({ valid: false, reason: expect.stringMatching(/unsupported schema/) });
    expect(verifyComplianceBundle({ ...b, extra: 1 })).toMatchObject({ valid: false });
  }, 60_000);
});

function setControl(bundle: Record<string, unknown>, id: string, mutate: (c: Record<string, unknown>) => void): void {
  for (const r of bundle["results"] as { controls: Record<string, unknown>[] }[]) {
    for (const c of r.controls) if (c["id"] === id) mutate(c);
  }
}

describe("PII / secret safety", () => {
  it("never copies arguments, reasons or secrets into the JSON bundle or the Markdown report", async () => {
    const ev = await buildFullEvidence();
    const audit = await readFile(ev.auditPath, "utf8");
    // Sanity: the memo (not a detector match) IS in the audit log, so the check below is meaningful.
    expect(audit).toContain(SENSITIVE.memo);
    const b = await fullBundle(ev);
    const outputs = [serializeComplianceBundle(b), formatComplianceMarkdown(b)];

    const dir = await tempDir();
    const weakPath = join(dir, "weak.yaml");
    await writeFile(weakPath, WEAK_POLICY_YAML);
    const weak = await generateComplianceBundle({ policyPath: weakPath, now: FIXED_NOW });
    outputs.push(serializeComplianceBundle(weak), formatComplianceMarkdown(weak));

    for (const out of outputs) {
      for (const value of Object.values(SENSITIVE)) expect(out).not.toContain(value);
      expect(out).not.toContain(SENSITIVE.githubToken.slice(0, 12));
      expect(out).not.toMatch(/"arguments"/);
      expect(out).not.toMatch(/requires a trusted context/); // decision reason text
      expect(out).not.toMatch(/PRIVATE KEY/);
      expect(out).not.toMatch(/ch_1/); // result values
    }
  }, 60_000);
});

describe("Markdown report", () => {
  it("has an executive summary, per-framework tables, integrity hashes, gaps and the scope statement", async () => {
    const ev = await buildFullEvidence();
    const md = formatComplianceMarkdown(await fullBundle(ev, { frameworks: ["aiuc-1", "soc2"] }));
    expect(md).toMatch(/^# GateZero Compliance & Cyber-Insurance Evidence Pack/);
    expect(md).toMatch(/## Executive summary/);
    expect(md).toMatch(/\| AIUC-1 \(AI Underwriting & Agent Risk Controls\) \| 6 \| 0 \| 0 \| 6 \|/);
    expect(md).toMatch(/\| \*\*All selected\*\* \| \*\*12\*\* \| \*\*0\*\* \| \*\*0\*\* \| \*\*12\*\* \|/);
    expect(md).toMatch(/policyHash .*\| `[0-9a-f]{64}` \|/);
    expect(md).toMatch(/bundleDigest .*\| `[0-9a-f]{64}` \|/);
    expect(md).toMatch(/auditHeadHash .*\| `[0-9a-f]{64}` \|/);
    expect(md).toMatch(/## SOC 2 Trust Services Criteria/);
    expect(md).not.toMatch(/## EU DORA/);
    expect(md).toMatch(/does not replace organizational, HR, physical/);
    expect(md).toMatch(/No technical gaps found/);
    expect(md).not.toMatch(/certified/i);
  }, 60_000);

  it("lists gaps and flags an unsigned bundle", async () => {
    const dir = await tempDir();
    const policyPath = join(dir, "policy.yaml");
    await writeFile(policyPath, WEAK_POLICY_YAML.replace("Anything goes", "Anything | goes <b>"));
    const md = formatComplianceMarkdown(await generateComplianceBundle({ policyPath, now: FIXED_NOW }));
    expect(md).toMatch(/UNSIGNED/);
    expect(md).toMatch(/## Remediation plan\n\n- \*\*AIUC-1\.1\*\*: /);
    expect(md).toMatch(/❌ not configured/);
    expect(md).not.toMatch(/<b>/);
  });
});

describe("gatezero compliance CLI", () => {
  function io(env: Record<string, string> = {}): CliIO & { out: () => string; err: () => string } {
    let out = "";
    let err = "";
    return { stdout: { write: (s: string) => (out += s) }, stderr: { write: (s: string) => (err += s) }, env, out: () => out, err: () => err };
  }

  it("export (signed, --strict) + verify, and verify rejects a tampered file", async () => {
    const ev = await buildFullEvidence();
    const out = join(ev.dir, "bundle.json");
    const md = join(ev.dir, "report.md");
    const exp = io();
    const code = await main(
      ["compliance", "export", "--policy", ev.policyPath, "--audit", ev.auditPath, "--receipts", ev.receiptsDir, "--key", ev.privateKeyPath, "--framework", "all", "--out", out, "--markdown", md, "--strict"],
      exp,
    );
    expect(exp.err()).toMatch(/aiuc-1: 6 evidenced, 0 partial, 0 not configured/);
    expect(code).toBe(0);
    expect(await readFile(md, "utf8")).toMatch(/Evidence Pack/);

    const ok = io();
    expect(await main(["compliance", "verify", out, "--public-key", ev.publicKeyPath], ok)).toBe(0);
    expect(ok.out()).toMatch(/OK: compliance bundle is valid/);
    expect(ok.out()).toMatch(/trust: +pinned/);

    const text = await readFile(out, "utf8");
    await writeFile(out, text.replace('"status": "evidenced"', '"status": "partial"  '));
    const bad = io();
    expect(await main(["compliance", "verify", out, "--public-key", ev.publicKeyPath], bad)).toBe(1);
    expect(bad.out()).toMatch(/INVALID/);
  }, 60_000);

  it("--strict exits 1 on a tampered audit log or unconfigured controls; unsigned bundles need --allow-unsigned", async () => {
    const ev = await buildFullEvidence();
    await writeFile(ev.auditPath, (await readFile(ev.auditPath, "utf8")).replace('"amount":2500', '"amount":2501'));
    const tampered = io();
    expect(await main(["compliance", "export", "--policy", ev.policyPath, "--audit", ev.auditPath, "--key-env", "GZ_KEY", "--out", join(ev.dir, "b.json"), "--strict"], { ...tampered, env: { GZ_KEY: ev.keys.privateKeyPem } })).toBe(1);
    expect(tampered.err()).toMatch(/--strict: audit chain not verified/);

    const dir = await tempDir();
    await writeFile(join(dir, "weak.yaml"), WEAK_POLICY_YAML);
    const weak = io();
    expect(await main(["compliance", "export", "--policy", join(dir, "weak.yaml"), "--out", join(dir, "w.json"), "--strict"], weak)).toBe(1);
    expect(weak.err()).toMatch(/not configured: AIUC-1\.1/);
    expect(weak.err()).toMatch(/UNSIGNED/);

    // Without --strict the same export succeeds; stdout carries the JSON when --out is absent.
    const stdout = io();
    expect(await main(["compliance", "export", "--policy", join(dir, "weak.yaml"), "--framework", "soc2"], stdout)).toBe(0);
    expect((JSON.parse(stdout.out()) as ComplianceBundle).frameworks).toEqual(["soc2"]);

    expect(await main(["compliance", "verify", join(dir, "w.json")], io())).toBe(1);
    expect(await main(["compliance", "verify", join(dir, "w.json"), "--allow-unsigned"], io())).toBe(0);
  }, 60_000);

  it("usage errors", async () => {
    expect(await main(["compliance"], io())).toBe(2);
    expect(await main(["compliance", "export"], io())).toBe(2);
    expect(await main(["compliance", "export", "--policy", "x.yaml", "--framework", "hipaa"], io())).toBe(2);
    expect(await main(["compliance", "verify"], io())).toBe(2);
    const missing = io();
    expect(await main(["compliance", "export", "--policy", join(await tempDir(), "none.yaml")], missing)).toBe(1);
    expect(missing.err()).toMatch(/\[gatezero compliance\] policy/);
  });
});
