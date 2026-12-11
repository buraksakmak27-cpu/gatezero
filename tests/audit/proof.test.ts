import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AuditLogger,
  ProofExportError,
  computeEntryHash,
  exportProofBundle,
  generateSigningKeyPair,
  serializeProofBundle,
  signHash,
  signingKeyFromPem,
  verifyProofBundle,
  GENESIS_HASH,
  type AuditEntry,
  type ProofBundle,
  type SigningKey,
} from "../../src/audit/index.js";
import { canonicalJson, sha256Hex } from "../../src/utils/canonical.js";
import { event, loggerOptions, tempDir } from "./helpers.js";
import { VERSION } from "../../src/version.js";

const PAIR = generateSigningKeyPair();
const KEY = signingKeyFromPem(PAIR.privateKeyPem);
const ATTACKER = signingKeyFromPem(generateSigningKeyPair().privateKeyPem);
const NOW = () => new Date(Date.UTC(2026, 11, 31, 23, 59, 59));

async function makeLog(signer?: SigningKey) {
  const path = join(await tempDir(), "audit.jsonl");
  const logger = await AuditLogger.open(loggerOptions(path, signer ? { signer } : {}));
  await logger.log(event(1));
  await logger.log(event(2, { effect: "deny", matchedRuleId: "deny-destructive", tool: "delete_repository" }));
  await logger.log(event(3, { effect: "require_approval", matchedRuleId: "approve-writes", tool: "create_issue", policyHash: "b".repeat(64) }));
  await logger.log(event(4, { eventType: "approval_requested", effect: undefined }));
  await logger.log(event(5, { eventType: "approval_granted", effect: undefined }));
  await logger.log(event(6, { eventType: "execution_result", effect: undefined }));
  return { path, logger };
}

async function signedBundle() {
  const { path, logger } = await makeLog(KEY);
  const checkpoint = await logger.checkpoint("a".repeat(64));
  const bundle = await exportProofBundle({
    auditFilePath: path,
    publicKeyPem: PAIR.publicKeyPem,
    checkpoint,
    metadata: { system: "prod-gateway", period: "2026-Q4" },
    now: NOW,
  });
  return { bundle, json: serializeProofBundle(bundle), path };
}

const rehash = (b: Record<string, unknown>): Record<string, unknown> => {
  const { bundleHash: _h, ...rest } = b;
  return { ...rest, bundleHash: sha256Hex(canonicalJson(rest)) };
};

describe("exportProofBundle", () => {
  it("produces a complete, self-describing bundle", async () => {
    const { bundle } = await signedBundle();
    expect(bundle).toMatchObject({
      bundleVersion: "1.0",
      generatedAt: "2026-12-31T23:59:59.000Z",
      generator: { name: "gatezero-core", version: VERSION },
      metadata: { system: "prod-gateway", period: "2026-Q4" },
      keyId: PAIR.keyId,
      checkpoint: { seq: 6, keyId: PAIR.keyId },
    });
    expect(bundle.publicKeyPem).toBe(PAIR.publicKeyPem);
    expect(bundle.entries).toHaveLength(6);
    expect(bundle.verificationSummary).toEqual({
      entryCount: 6,
      firstSeq: 1,
      lastSeq: 6,
      firstTimestamp: "2026-12-07T12:00:01.000Z",
      lastTimestamp: "2026-12-07T12:00:06.000Z",
      lastHash: (bundle.entries[5] as AuditEntry).entryHash,
      policyHashes: ["a".repeat(64), "b".repeat(64)],
      eventCounts: {
        decision: 3,
        approval_requested: 1,
        approval_granted: 1,
        approval_denied: 0,
        approval_expired: 0,
        execution_result: 1,
        gateway_error: 0,
        circuit_breaker: 0,
        tool_integrity: 0,
        broker_token_issued: 0,
        broker_scope_denied: 0,
        broker_taint_revoked: 0,
        process_isolation_applied: 0,
        isolation_degraded: 0,
        isolation_violation: 0,
        a2a_task: 0,
        a2a_integrity: 0,
      },
      decisionCounts: { allow: 1, deny: 1, require_approval: 1 },
      signatureStatus: "verified",
      keyId: PAIR.keyId,
      checkpointSeq: 6,
    });
  });

  it("is deterministic: same log + same clock -> identical bytes", async () => {
    const { path } = await makeLog(KEY);
    const a = serializeProofBundle(await exportProofBundle({ auditFilePath: path, publicKeyPem: PAIR.publicKeyPem, now: NOW }));
    const b = serializeProofBundle(await exportProofBundle({ auditFilePath: path, publicKeyPem: PAIR.publicKeyPem, now: NOW }));
    expect(a).toBe(b);
    expect(a.endsWith("}\n")).toBe(true);
    expect(canonicalJson(JSON.parse(a))).toBe(a.slice(0, -1));
  });

  it("FAIL-CLOSED: refuses to export a tampered log", async () => {
    const { path } = await makeLog(KEY);
    const text = await readFile(path, "utf8");
    await writeFile(path, text.replace('"effect":"deny"', '"effect":"allow"'));
    await expect(exportProofBundle({ auditFilePath: path, publicKeyPem: PAIR.publicKeyPem })).rejects.toThrow(
      /Refusing to export: audit log failed verification at line 2/,
    );
  });

  it("FAIL-CLOSED: refuses a truncated log (checkpoint), a wrong key, an incomplete last line", async () => {
    const { path, logger } = await makeLog(KEY);
    const checkpoint = await logger.checkpoint("p");
    const lines = (await readFile(path, "utf8")).split("\n").slice(0, -1);
    await writeFile(path, lines.slice(0, 4).map((l) => `${l}\n`).join(""));
    await expect(exportProofBundle({ auditFilePath: path, publicKeyPem: PAIR.publicKeyPem, checkpoint })).rejects.toThrow(/newest entries were removed/);
    await expect(exportProofBundle({ auditFilePath: path, publicKeyPem: ATTACKER.publicKeyPem })).rejects.toThrow(ProofExportError);
    await writeFile(path, `${lines[0] ?? ""}\n${(lines[1] ?? "").slice(0, 20)}`);
    await expect(exportProofBundle({ auditFilePath: path, publicKeyPem: PAIR.publicKeyPem })).rejects.toThrow(/does not end with a newline/);
  });

  it("refuses to export a signed log without its public key (signatures would go unverified)", async () => {
    const { path } = await makeLog(KEY);
    await expect(exportProofBundle({ auditFilePath: path })).rejects.toThrow(/pass its public key/);
  });

  it("exports unsigned v0.1 logs as hash-chain-only bundles", async () => {
    const { path } = await makeLog();
    const bundle = await exportProofBundle({ auditFilePath: path, now: NOW });
    expect(bundle).toMatchObject({ publicKeyPem: null, keyId: null, checkpoint: null, verificationSummary: { signatureStatus: "unsigned" } });
    expect(verifyProofBundle(serializeProofBundle(bundle))).toMatchObject({ valid: true, trust: "unsigned", keyId: null });
    expect(verifyProofBundle(serializeProofBundle(bundle), { trustedKeyId: PAIR.keyId })).toMatchObject({ valid: false, reason: expect.stringMatching(/unsigned/) });
  });
});

describe("verifyProofBundle (offline, zero trust in the gateway)", () => {
  it("a genuine bundle verifies; pinning the key upgrades trust to 'pinned'", async () => {
    const { json, bundle } = await signedBundle();
    expect(verifyProofBundle(json)).toEqual({ valid: true, trust: "self_asserted", keyId: PAIR.keyId, summary: bundle.verificationSummary });
    expect(verifyProofBundle(json, { trustedPublicKeyPem: PAIR.publicKeyPem })).toMatchObject({ valid: true, trust: "pinned" });
    expect(verifyProofBundle(json, { trustedKeyId: PAIR.keyId })).toMatchObject({ valid: true, trust: "pinned" });
    expect(verifyProofBundle(JSON.parse(json) as unknown)).toMatchObject({ valid: true }); // parsed input works too
  });

  it("changing ANY single byte of the exported bundle makes verification fail", async () => {
    const { json } = await signedBundle();
    const body = json.slice(0, -1); // keep the trailing newline out of the loop
    let checked = 0;
    for (let pos = 0; pos < body.length; pos++) {
      const replacement = body[pos] === "a" ? "b" : "a";
      const tampered = `${body.slice(0, pos)}${replacement}${body.slice(pos + 1)}\n`;
      const result = verifyProofBundle(tampered);
      if (result.valid) throw new Error(`byte ${pos} (${JSON.stringify(body.slice(pos - 20, pos + 20))}) changed without detection`);
      checked++;
    }
    expect(checked).toBe(body.length);
  }, 120_000);

  it("ATTACK: editing an entry and recomputing bundleHash still fails (entry hash / signature)", async () => {
    const { bundle } = await signedBundle();
    const entries = (bundle.entries as AuditEntry[]).map((e, i) => (i === 1 ? { ...e, effect: "allow" as const } : e));
    const result = verifyProofBundle(canonicalJson(rehash({ ...bundle, entries })));
    expect(result).toMatchObject({ valid: false, reason: expect.stringMatching(/entry 2: entryHash mismatch/) });
  });

  it("ATTACK: rewriting history, re-signing with a fresh key and swapping the bundle's public key is caught by pinning", async () => {
    const { bundle } = await signedBundle();
    // Attacker drops the denial and rebuilds a fully consistent bundle with their own key.
    let prevHash = GENESIS_HASH;
    const entries = (bundle.entries as AuditEntry[])
      .filter((e) => e.effect !== "deny")
      .map((e, i) => {
        const { entryHash: _h, keyId: _k, signature: _s, ...rest } = e;
        const unhashed = { ...rest, seq: i + 1, prevHash };
        const entryHash = computeEntryHash(unhashed);
        prevHash = entryHash;
        return { ...unhashed, entryHash, keyId: ATTACKER.keyId, signature: signHash(entryHash, ATTACKER) };
      });
    const exported = await (async () => {
      const path = join(await tempDir(), "forged.jsonl");
      await writeFile(path, entries.map((e) => `${canonicalJson(e)}\n`).join(""));
      return exportProofBundle({ auditFilePath: path, publicKeyPem: ATTACKER.publicKeyPem, now: NOW });
    })();
    const forged = serializeProofBundle(exported);
    expect(verifyProofBundle(forged)).toMatchObject({ valid: true, trust: "self_asserted" }); // internally consistent...
    expect(verifyProofBundle(forged, { trustedPublicKeyPem: PAIR.publicKeyPem })).toMatchObject({
      valid: false,
      reason: expect.stringMatching(new RegExp(`signed by key ${ATTACKER.keyId}, not the trusted key ${PAIR.keyId}`)),
    }); // ...but not by the key the auditor trusts.
  });

  it.each<[string, (b: ProofBundle) => Record<string, unknown>, RegExp]>([
    ["summary inflated (rehashed)", (b) => rehash({ ...b, verificationSummary: { ...b.verificationSummary, decisionCounts: { allow: 1, deny: 0, require_approval: 1 } } }), /verificationSummary does not match/],
    ["entries truncated (rehashed)", (b) => rehash({ ...b, entries: b.entries.slice(0, 4) }), /newest entries were removed/],
    ["checkpoint removed and entries truncated (rehashed)", (b) => rehash({ ...b, checkpoint: null, entries: b.entries.slice(0, 4) }), /verificationSummary does not match/],
    ["keyId swapped (rehashed)", (b) => rehash({ ...b, keyId: "0".repeat(16) }), /keyId does not match its public key/],
    ["public key removed (rehashed)", (b) => rehash({ ...b, publicKeyPem: null, keyId: null }), /checkpoint can only be verified with a public key|signed entries but no public key/],
    ["unknown field (rehashed)", (b) => rehash({ ...b, extra: 1 }), /schema/],
    ["metadata edited, hash not updated", (b) => ({ ...b, metadata: { system: "other" } }), /bundleHash mismatch/],
  ])("%s -> invalid", async (_l, mutate, reason) => {
    const { bundle } = await signedBundle();
    const result = verifyProofBundle(canonicalJson(mutate(bundle)));
    expect(result.valid).toBe(false);
    if (!result.valid) expect(result.reason).toMatch(reason);
  });

  it("non-canonical bytes, invalid JSON and non-objects are rejected without throwing", async () => {
    const { json } = await signedBundle();
    expect(verifyProofBundle(JSON.stringify(JSON.parse(json), null, 2))).toMatchObject({ valid: false, reason: expect.stringMatching(/canonical/) });
    expect(verifyProofBundle("{")).toMatchObject({ valid: false });
    expect(verifyProofBundle("[]")).toMatchObject({ valid: false });
    expect(verifyProofBundle(null)).toMatchObject({ valid: false });
  });
});
