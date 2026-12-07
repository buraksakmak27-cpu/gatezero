import { generateKeyPairSync } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  AuditChainError,
  AuditLogger,
  GENESIS_HASH,
  SigningKeyError,
  computeEntryHash,
  createSignedCheckpoint,
  generateSigningKeyPair,
  loadPublicKey,
  loadSigningKey,
  signHash,
  signingKeyFromPem,
  verifyAuditLines,
  verifyAuditLog,
  verifyHashSignature,
  verifySignedCheckpoint,
  type AuditEntry,
  type SignedCheckpoint,
  type SigningKey,
  type VerifyResult,
} from "../../src/audit/index.js";
import { canonicalJson, sha256Hex } from "../../src/utils/canonical.js";
import { event, loggerOptions, tempDir } from "./helpers.js";

const PAIR = generateSigningKeyPair();
const KEY = signingKeyFromPem(PAIR.privateKeyPem);
const OTHER = generateSigningKeyPair();
const OTHER_KEY = signingKeyFromPem(OTHER.privateKeyPem);
const HASH = "ab".repeat(32);
/** Body of the PEM: the actual key bytes, which must never appear in errors. */
const keyBody = (pem: string): string[] => pem.split("\n").filter((l) => l.length > 0 && !l.startsWith("-----"));

async function signedLog(count = 6, signer: SigningKey = KEY) {
  const dir = await tempDir();
  const path = join(dir, "audit.jsonl");
  const logger = await AuditLogger.open(loggerOptions(path, { signer }));
  for (let i = 1; i <= count; i++) await logger.log(event(i));
  const lines = (await readFile(path, "utf8")).split("\n").slice(0, -1);
  return { dir, path, logger, lines };
}

const writeLines = (path: string, lines: readonly string[]): Promise<void> => writeFile(path, lines.map((l) => `${l}\n`).join(""));
const entryOf = (line: string): AuditEntry => JSON.parse(line) as AuditEntry;

function expectFailure(result: VerifyResult, line: number, reason: RegExp): void {
  expect(result).toMatchObject({ valid: false, failedLine: line });
  if (!result.valid) expect(result.reason).toMatch(reason);
}

/** Rebuild a valid hash chain from (possibly edited) entries, optionally signing with some key. */
function rebuildChain(entries: readonly AuditEntry[], signer?: SigningKey): string[] {
  let prevHash = GENESIS_HASH;
  return entries.map((original, i) => {
    const { entryHash: _h, keyId: _k, signature: _s, ...rest } = original;
    const unhashed = { ...rest, seq: i + 1, prevHash };
    const entryHash = computeEntryHash(unhashed);
    prevHash = entryHash;
    const entry = signer ? { ...unhashed, entryHash, keyId: signer.keyId, signature: signHash(entryHash, signer) } : { ...unhashed, entryHash };
    return canonicalJson(entry);
  });
}

describe("key generation", () => {
  it("produces Ed25519 PEMs and a keyId = first 16 hex of sha256(SPKI DER)", () => {
    expect(PAIR.privateKeyPem).toMatch(/^-----BEGIN PRIVATE KEY-----\n/);
    expect(PAIR.publicKeyPem).toMatch(/^-----BEGIN PUBLIC KEY-----\n/);
    expect(PAIR.keyId).toMatch(/^[0-9a-f]{16}$/);
    const der = loadPublicKey(PAIR.publicKeyPem).publicKey.export({ type: "spki", format: "der" });
    expect(PAIR.keyId).toBe(sha256Hex(der).slice(0, 16));
  });

  it("keyId is deterministic for a key and differs between keys", () => {
    expect(signingKeyFromPem(PAIR.privateKeyPem).keyId).toBe(PAIR.keyId);
    expect(loadPublicKey(PAIR.publicKeyPem).keyId).toBe(PAIR.keyId);
    expect(OTHER.keyId).not.toBe(PAIR.keyId);
  });

  it("a loaded key never prints or serializes its material", () => {
    expect(JSON.stringify(KEY)).toBe('"[SigningKey: REDACTED]"');
    expect(inspect(KEY)).toBe("[SigningKey: REDACTED]");
    for (const chunk of keyBody(PAIR.privateKeyPem)) expect(`${inspect(KEY)}${JSON.stringify({ KEY })}`).not.toContain(chunk);
  });
});

describe("loadSigningKey (fail-closed, secret-safe)", () => {
  it("loads from env (real newlines or \\n-escaped) and from file", async () => {
    expect((await loadSigningKey({ from: "env", key: "K" }, { env: { K: PAIR.privateKeyPem } })).keyId).toBe(PAIR.keyId);
    const escaped = PAIR.privateKeyPem.replace(/\n/g, "\\n");
    expect((await loadSigningKey({ from: "env", key: "K" }, { env: { K: escaped } })).keyId).toBe(PAIR.keyId);
    const dir = await tempDir();
    await writeFile(join(dir, "k.pem"), PAIR.privateKeyPem);
    expect((await loadSigningKey({ from: "file", key: "k.pem" }, { baseDir: dir })).keyId).toBe(PAIR.keyId);
  });

  const rsaPem = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const truncated = PAIR.privateKeyPem.slice(0, 60) + PAIR.privateKeyPem.slice(-30);

  it.each<[string, () => Promise<unknown>, string, string[]]>([
    ["env missing", () => loadSigningKey({ from: "env", key: "NOPE" }, { env: {} }), "ENV_MISSING", []],
    ["env empty", () => loadSigningKey({ from: "env", key: "K" }, { env: { K: "  " } }), "ENV_EMPTY", []],
    ["garbage", () => loadSigningKey({ from: "env", key: "K" }, { env: { K: "sk-live-SUPERSECRETVALUE123" } }), "INVALID_KEY", ["SUPERSECRETVALUE123"]],
    ["truncated PEM", () => loadSigningKey({ from: "env", key: "K" }, { env: { K: truncated } }), "INVALID_KEY", keyBody(truncated)],
    ["public key given as private", () => loadSigningKey({ from: "env", key: "K" }, { env: { K: PAIR.publicKeyPem } }), "INVALID_KEY", keyBody(PAIR.publicKeyPem)],
    ["wrong algorithm (P-256)", () => loadSigningKey({ from: "env", key: "K" }, { env: { K: rsaPem } }), "WRONG_KEY_TYPE", keyBody(rsaPem)],
    ["missing file", () => loadSigningKey({ from: "file", key: "/definitely/not/here.pem" }), "FILE_UNREADABLE", []],
  ])("%s -> SigningKeyError without key material", async (_label, load, code, forbidden) => {
    const err = await load().then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(SigningKeyError);
    expect((err as SigningKeyError).code).toBe(code);
    const text = `${(err as Error).message} ${inspect(err)}`;
    for (const chunk of forbidden) expect(text).not.toContain(chunk);
  });

  it("file-based errors: directory, empty, too large", async () => {
    const dir = await tempDir();
    await writeFile(join(dir, "empty.pem"), "\n");
    await writeFile(join(dir, "big.pem"), "x".repeat(20_000));
    const code = (p: Promise<unknown>) => p.then(() => "ok", (e: unknown) => (e as SigningKeyError).code);
    expect(await code(loadSigningKey({ from: "file", key: dir }))).toBe("FILE_NOT_REGULAR");
    expect(await code(loadSigningKey({ from: "file", key: join(dir, "empty.pem") }))).toBe("FILE_EMPTY");
    expect(await code(loadSigningKey({ from: "file", key: join(dir, "big.pem") }))).toBe("FILE_TOO_LARGE");
  });

  it("loadPublicKey refuses a private key (never distribute it as 'the public key')", () => {
    expect(() => loadPublicKey(PAIR.privateKeyPem)).toThrow(SigningKeyError);
    expect(() => loadPublicKey("not a key")).toThrow(/not a valid PEM/);
  });
});

describe("signHash / verifyHashSignature", () => {
  it("round-trips and returns an 86-char base64url signature", () => {
    const sig = signHash(HASH, KEY);
    expect(sig).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(verifyHashSignature(HASH, sig, PAIR.publicKeyPem)).toBe(true);
    expect(verifyHashSignature(HASH, sig, KEY.publicKey)).toBe(true);
    expect(verifyHashSignature(HASH, signHash(HASH, KEY.privateKey), KEY)).toBe(true);
  });

  it("is fail-closed on every kind of bad input (false, never throws)", () => {
    const sig = signHash(HASH, KEY);
    const flipped = (sig[10] === "A" ? "B" : "A");
    expect(verifyHashSignature("cd".repeat(32), sig, KEY)).toBe(false);
    expect(verifyHashSignature(HASH, sig.slice(0, 10) + flipped + sig.slice(11), KEY)).toBe(false);
    expect(verifyHashSignature(HASH, sig, OTHER.publicKeyPem)).toBe(false);
    for (const bad of [undefined, null, 42, "", "x".repeat(86), sig + "=", sig.slice(0, -1)]) expect(verifyHashSignature(HASH, bad, KEY)).toBe(false);
    for (const bad of [undefined, "", HASH.toUpperCase(), HASH.slice(1), {}]) expect(verifyHashSignature(bad, sig, KEY)).toBe(false);
    expect(verifyHashSignature(HASH, sig, "garbage")).toBe(false);
    // Non-canonical base64url of the same bytes (last char with non-zero padding bits).
    const last = sig.at(-1) ?? "A";
    const alias = sig.slice(0, -1) + (last === "A" ? "B" : last === "Q" ? "R" : last === "g" ? "h" : last === "w" ? "x" : "?");
    if (!alias.endsWith("?")) expect(verifyHashSignature(HASH, alias, KEY)).toBe(false);
  });

  it("refuses to sign anything but a lowercase SHA-256 hex digest", () => {
    expect(() => signHash("not-a-hash", KEY)).toThrow();
    expect(() => signHash(HASH, KEY.publicKey)).toThrow();
  });
});

describe("signed checkpoints", () => {
  const input = { seq: 6, lastHash: HASH, policyHash: "p".repeat(64), timestamp: new Date(Date.UTC(2026, 11, 7)) };

  it("create + verify round-trips", () => {
    const cp = createSignedCheckpoint(input, KEY);
    expect(cp).toMatchObject({ checkpointVersion: 1, seq: 6, lastHash: HASH, keyId: PAIR.keyId, timestamp: "2026-12-07T00:00:00.000Z" });
    expect(verifySignedCheckpoint(JSON.parse(JSON.stringify(cp)), PAIR.publicKeyPem)).toEqual({ valid: true, checkpoint: cp });
  });

  it.each<[string, (cp: SignedCheckpoint) => unknown, RegExp]>([
    ["seq changed", (cp) => ({ ...cp, seq: 5 }), /signature is invalid/],
    ["lastHash changed", (cp) => ({ ...cp, lastHash: "cd".repeat(32) }), /signature is invalid/],
    ["timestamp changed", (cp) => ({ ...cp, timestamp: "2027-01-01T00:00:00.000Z" }), /signature is invalid/],
    ["extra field", (cp) => ({ ...cp, note: "x" }), /schema/],
    ["not an object", () => "checkpoint", /schema/],
    ["entry signature replayed as checkpoint signature", (cp) => ({ ...cp, signature: signHash(HASH, KEY) }), /signature is invalid/],
  ])("%s -> invalid", (_l, mutate, reason) => {
    const result = verifySignedCheckpoint(mutate(createSignedCheckpoint(input, KEY)), KEY);
    expect(result.valid).toBe(false);
    if (!result.valid) expect(result.reason).toMatch(reason);
  });

  it("a checkpoint signed by another key is rejected", () => {
    const result = verifySignedCheckpoint(createSignedCheckpoint(input, OTHER_KEY), KEY);
    expect(result).toMatchObject({ valid: false, reason: expect.stringMatching(/not by the given public key/) });
  });
});

describe("signed audit log", () => {
  it("every entry carries keyId + signature over its entryHash; the chain verifies with the public key", async () => {
    const { path, lines, logger } = await signedLog();
    for (const line of lines) {
      const entry = entryOf(line);
      expect(entry.keyId).toBe(PAIR.keyId);
      expect(verifyHashSignature(entry.entryHash, entry.signature, KEY)).toBe(true);
      // entryHash covers the unsigned body only.
      const { entryHash, keyId: _k, signature: _s, ...body } = entry;
      expect(computeEntryHash(body)).toBe(entryHash);
    }
    expect(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, requireSignatures: true })).toEqual({
      valid: true,
      entryCount: 6,
      lastHash: logger.lastHash,
      signatureStatus: "verified",
      keyId: PAIR.keyId,
      checkpointSeq: null,
    });
    // Without a key: chain still valid, signatures reported as unverified.
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, signatureStatus: "unverified", keyId: null });
  });

  it("unsigned v0.1 logs stay valid without a key, and fail when signatures are required", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    for (let i = 1; i <= 3; i++) await logger.log(event(i));
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, signatureStatus: "unsigned" });
    expectFailure(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, requireSignatures: true }), 1, /not signed/);
  });

  it("ATTACK: rebuilding the whole hash chain without the private key passes the plain chain check but fails signature verification at line 1", async () => {
    const { path, lines } = await signedLog();
    // The attacker flips a deny into an allow and rewrites history consistently.
    const forged = lines.map(entryOf).map((e, i) => (i === 2 ? { ...e, effect: "deny" as const, reason: "attacker rewrote this" } : e));
    // Variant A: drop the signatures (they no longer match).
    const unsigned = rebuildChain(forged);
    expect(verifyAuditLines(unsigned)).toMatchObject({ valid: true });
    await writeLines(path, unsigned);
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true });
    expectFailure(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, requireSignatures: true }), 1, /not signed/);
    // Variant B: re-sign with the attacker's own key.
    const resigned = rebuildChain(forged, OTHER_KEY);
    await writeLines(path, resigned);
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true });
    expectFailure(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem }), 1, new RegExp(`signed by key ${OTHER.keyId}, expected ${PAIR.keyId}`));
    // Variant C: keep the victim's keyId but forge the signature bytes.
    const fakeSig = rebuildChain(forged, OTHER_KEY).map((l) => canonicalJson({ ...entryOf(l), keyId: PAIR.keyId }));
    expectFailure(verifyAuditLines(fakeSig, { publicKeyPem: PAIR.publicKeyPem }), 1, /Invalid Ed25519 signature/);
  });

  it("a forged signature on one line is caught at exactly that line", async () => {
    const { lines } = await signedLog();
    for (let target = 1; target <= lines.length; target++) {
      const copy = [...lines];
      const e = entryOf(copy[target - 1] ?? "");
      copy[target - 1] = canonicalJson({ ...e, signature: signHash(e.entryHash, OTHER_KEY) });
      expectFailure(verifyAuditLines(copy, { publicKeyPem: PAIR.publicKeyPem }), target, /Invalid Ed25519 signature/);
    }
  });

  it("a missing signature on one line is caught at exactly that line", async () => {
    const { lines } = await signedLog();
    const copy = [...lines];
    const { keyId: _k, signature: _s, ...rest } = entryOf(copy[3] ?? "");
    copy[3] = canonicalJson(rest);
    expect(verifyAuditLines(copy)).toMatchObject({ valid: true }); // hash chain alone can't tell
    expectFailure(verifyAuditLines(copy, { publicKeyPem: PAIR.publicKeyPem, requireSignatures: true }), 4, /not signed/);
  });

  it("keyId without signature (or vice versa) is malformed even without a key", async () => {
    const { lines } = await signedLog(2);
    const { signature: _s, ...rest } = entryOf(lines[1] ?? "");
    expectFailure(verifyAuditLines([lines[0] ?? "", canonicalJson(rest)]), 2, /must appear together/);
  });

  it("the wrong public key fails at line 1", async () => {
    const { path } = await signedLog();
    expectFailure(await verifyAuditLog(path, { publicKeyPem: OTHER.publicKeyPem }), 1, /expected/);
  });

  it("options are validated before reading (failedLine 0, fail-closed)", async () => {
    const { path } = await signedLog(1);
    expectFailure(await verifyAuditLog(path, { requireSignatures: true }), 0, /needs a public key/);
    expectFailure(await verifyAuditLog(path, { publicKeyPem: "garbage" }), 0, /Invalid public key/);
    expectFailure(await verifyAuditLog(path, { publicKeyPem: PAIR.privateKeyPem }), 0, /private key/);
    expectFailure(await verifyAuditLog(path, { checkpoint: {} }), 0, /only be verified with a public key/);
  });
});

describe("truncation and rewrite detection with signed checkpoints", () => {
  it("ATTACK: deleting the last 2 entries passes the chain check but is caught by the checkpoint", async () => {
    const { path, lines, logger } = await signedLog(10);
    const checkpoint = await logger.checkpoint("a".repeat(64));
    expect(checkpoint).toMatchObject({ seq: 10, lastHash: logger.lastHash, keyId: PAIR.keyId });
    const options = { publicKeyPem: PAIR.publicKeyPem, checkpoint: JSON.parse(JSON.stringify(checkpoint)) as unknown };
    expect(await verifyAuditLog(path, options)).toMatchObject({ valid: true, checkpointSeq: 10 });

    await writeLines(path, lines.slice(0, 8));
    expect(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, requireSignatures: true })).toMatchObject({ valid: true });
    expectFailure(await verifyAuditLog(path, options), 9, /ends at seq 8 but the signed checkpoint covers seq 10/);
  });

  it("entries appended after the checkpoint are fine (log only grows)", async () => {
    const { path, logger } = await signedLog(4);
    const checkpoint = await logger.checkpoint("p");
    await logger.log(event(5));
    await logger.log(event(6));
    expect(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, checkpoint })).toMatchObject({ valid: true, entryCount: 6, checkpointSeq: 4 });
  });

  it("ATTACK: a full rewrite re-signed with the real key is still caught at the checkpoint seq", async () => {
    // Worst case: the attacker HAS the private key, but the checkpoint was stored elsewhere first.
    const { path, lines, logger } = await signedLog(6);
    const checkpoint = await logger.checkpoint("p");
    const forged = rebuildChain(lines.map(entryOf).map((e, i) => (i === 1 ? { ...e, reason: "rewritten" } : e)), KEY);
    await writeLines(path, forged);
    expect(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, requireSignatures: true })).toMatchObject({ valid: true });
    expectFailure(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, checkpoint }), 6, /does not match the signed checkpoint/);
  });

  it("a tampered or foreign checkpoint is rejected before any line is read", async () => {
    const { path, logger } = await signedLog(3);
    const checkpoint = await logger.checkpoint("p");
    expectFailure(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, checkpoint: { ...checkpoint, seq: 2 } }), 0, /Checkpoint rejected/);
    const foreign = createSignedCheckpoint({ seq: 3, lastHash: logger.lastHash, policyHash: "p", timestamp: new Date() }, OTHER_KEY);
    expectFailure(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem, checkpoint: foreign }), 0, /Checkpoint rejected/);
  });

  it("checkpoints require a signer", async () => {
    const logger = await AuditLogger.open(loggerOptions(join(await tempDir(), "a.jsonl")));
    await expect(logger.checkpoint("p")).rejects.toThrow(/signing key/);
  });
});

describe("AuditLogger: no silent downgrade, no mixed logs", () => {
  it("resumes a signed log with the same key", async () => {
    const { path } = await signedLog(3);
    const again = await AuditLogger.open(loggerOptions(path, { signer: KEY, verifyOnOpen: true }));
    await again.log(event(4));
    expect(await verifyAuditLog(path, { publicKeyPem: PAIR.publicKeyPem })).toMatchObject({ valid: true, entryCount: 4 });
  });

  it.each<[string, Partial<Parameters<typeof loggerOptions>[1]>, RegExp]>([
    ["signed log opened without a key", {}, /is signed .* no signing key is configured/],
    ["signed log opened with another key", { signer: OTHER_KEY }, /signed by key .* not the configured key/],
  ])("%s -> AuditChainError", async (_l, overrides, message) => {
    const { path } = await signedLog(2);
    await expect(AuditLogger.open(loggerOptions(path, overrides))).rejects.toThrow(AuditChainError);
    await expect(AuditLogger.open(loggerOptions(path, overrides))).rejects.toThrow(message);
  });

  it("an unsigned log cannot be continued with signing (would create a mixed log)", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    await logger.log(event(1));
    await expect(AuditLogger.open(loggerOptions(path, { signer: KEY }))).rejects.toThrow(/unsigned entries/);
  });

  it("verifyOnOpen with a signer catches a forged signature anywhere in the file", async () => {
    const { path, lines } = await signedLog(4);
    const copy = [...lines];
    const e = entryOf(copy[1] ?? "");
    copy[1] = canonicalJson({ ...e, signature: signHash(e.entryHash, OTHER_KEY) });
    await writeLines(path, copy);
    await expect(AuditLogger.open(loggerOptions(path, { signer: KEY, verifyOnOpen: true }))).rejects.toThrow(/line 2: Invalid Ed25519 signature/);
  });

  it("a forged signature on the last line is caught on open even without verifyOnOpen", async () => {
    const { path, lines } = await signedLog(2);
    const e = entryOf(lines[1] ?? "");
    await writeLines(path, [lines[0] ?? "", canonicalJson({ ...e, signature: signHash(e.entryHash, OTHER_KEY) })]);
    await expect(AuditLogger.open(loggerOptions(path, { signer: KEY }))).rejects.toThrow(/invalid signature/);
  });
});
