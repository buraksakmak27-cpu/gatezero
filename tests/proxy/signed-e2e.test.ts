import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { exportProofBundle, generateSigningKeyPair, serializeProofBundle, verifyAuditLog, verifyProofBundle } from "../../src/audit/index.js";
import { startGateway, textOf, type Gateway } from "./harness.js";

const PAIR = generateSigningKeyPair();

describe("e2e: gatezero run --signing-key-env signs every audit entry", () => {
  let gw: Gateway;
  beforeAll(async () => {
    gw = await startGateway({ extraArgs: ["--signing-key-env", "GZ_E2E_SIGNING_KEY"], extraEnv: { GZ_E2E_SIGNING_KEY: PAIR.privateKeyPem } });
  }, 60_000);
  afterAll(async () => {
    await gw?.close();
  });

  it("logs the keyId (never the key) on stderr", () => {
    expect(gw.stderr()).toContain(`audit entries are signed with Ed25519 key ${PAIR.keyId}`);
    for (const line of PAIR.privateKeyPem.split("\n").filter((l) => l.length > 0 && !l.startsWith("-----"))) {
      expect(gw.stderr()).not.toContain(line);
    }
  });

  it("the signing key is not passed to the downstream server", async () => {
    await gw.call("get_repo", { owner: "my-org", repo: "x" });
    const startup = (await gw.mockEvents()).find((e) => e.event === "startup");
    expect(startup?.envKeys ?? []).not.toContain("GZ_E2E_SIGNING_KEY");
  });

  it("allowed and denied calls produce signed entries that verify with the public key", async () => {
    const denied = await gw.call("delete_repository", { owner: "my-org", repo: "x" });
    expect(textOf(denied)).toMatch(/denied/i);
    const entries = await gw.auditEntries();
    expect(entries.length).toBeGreaterThanOrEqual(3);
    for (const entry of entries) expect(entry.keyId).toBe(PAIR.keyId);
    expect(await verifyAuditLog(gw.auditPath, { publicKeyPem: PAIR.publicKeyPem, requireSignatures: true })).toMatchObject({
      valid: true,
      signatureStatus: "verified",
      entryCount: entries.length,
    });
    const bundle = await exportProofBundle({ auditFilePath: gw.auditPath, publicKeyPem: PAIR.publicKeyPem });
    expect(verifyProofBundle(serializeProofBundle(bundle), { trustedKeyId: PAIR.keyId })).toMatchObject({ valid: true, trust: "pinned" });
  });
});
