import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  computeCodeChallenge,
  createPkcePair,
  decryptVault,
  encryptVault,
  generateCodeVerifier,
  PkceError,
  Vault,
  VaultError,
  verifyCodeChallenge,
} from "../../src/broker/index.js";
import { main, type CliIO } from "../../src/cli.js";

const FAST_KDF = { N: 2 ** 10, r: 8, p: 1 };
const PASSPHRASE = "correct horse battery staple";
const SECRET = `sk-live-vault-secret-${"Z9y8X7".repeat(4)}`;

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-vault-"));
  dirs.push(dir);
  return dir;
}

describe("PKCE (RFC 7636, S256)", () => {
  it("matches the RFC 7636 Appendix B test vector", () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    expect(computeCodeChallenge(verifier)).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    expect(verifyCodeChallenge(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")).toBe(true);
  });

  it("generates unique, well-formed verifiers (43-128 unreserved characters)", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const v = generateCodeVerifier();
      expect(v).toMatch(/^[A-Za-z0-9\-._~]{43}$/);
      seen.add(v);
    }
    expect(seen.size).toBe(50);
    expect(generateCodeVerifier(96)).toHaveLength(128);
    expect(() => generateCodeVerifier(16)).toThrow(PkceError);
  });

  it("verifies only the matching verifier with S256", () => {
    const pair = createPkcePair();
    expect(pair.codeChallengeMethod).toBe("S256");
    expect(verifyCodeChallenge(pair.codeVerifier, pair.codeChallenge)).toBe(true);
    expect(verifyCodeChallenge(generateCodeVerifier(), pair.codeChallenge)).toBe(false);
    expect(verifyCodeChallenge(pair.codeVerifier, pair.codeChallenge, "plain")).toBe(false);
    expect(verifyCodeChallenge(pair.codeVerifier, pair.codeVerifier)).toBe(false);
    expect(verifyCodeChallenge("short", pair.codeChallenge)).toBe(false);
    expect(() => computeCodeChallenge("has space ".repeat(5))).toThrow(PkceError);
  });
});

describe("encrypted vault (AES-256-GCM + scrypt)", () => {
  it("round-trips secrets and never writes them in plaintext", async () => {
    const path = join(await tempDir(), "sub", "vault.enc");
    const vault = await Vault.openOrCreate(path, PASSPHRASE, { kdf: FAST_KDF });
    vault.set("stripe", SECRET);
    vault.set("github", "ghp_value_123456789\n");
    await vault.save();
    const raw = await readFile(path, "utf8");
    expect(raw).not.toContain(SECRET);
    expect(raw).not.toContain("stripe");
    const file = JSON.parse(raw) as { format: string; cipher: string; kdf: { name: string } };
    expect(file).toMatchObject({ format: "gatezero-vault", cipher: "aes-256-gcm", kdf: { name: "scrypt" } });

    const reopened = await Vault.open(path, PASSPHRASE);
    expect(reopened.get("stripe")).toBe(SECRET);
    expect(reopened.get("github")).toBe("ghp_value_123456789");
    expect(reopened.get("missing")).toBeUndefined();
    expect(reopened.list().map((e) => e.name)).toEqual(["github", "stripe"]);
    expect(JSON.stringify(reopened.list())).not.toContain(SECRET);
    expect(JSON.stringify(reopened)).not.toContain(SECRET);
  });

  it("uses a fresh salt and IV on every save", async () => {
    const a = encryptVault({ secrets: {} }, PASSPHRASE, FAST_KDF);
    const b = encryptVault({ secrets: {} }, PASSPHRASE, FAST_KDF);
    expect(a.iv).not.toBe(b.iv);
    expect(a.kdf.salt).not.toBe(b.kdf.salt);
  });

  it("rejects a wrong passphrase", async () => {
    const file = encryptVault({ secrets: { k: { value: SECRET, updatedAt: "t" } } }, PASSPHRASE, FAST_KDF);
    expect(() => decryptVault(file, "wrong passphrase!!")).toThrow(expect.objectContaining({ code: "VAULT_AUTH_FAILED" }));
  });

  it.each<[string, (f: ReturnType<typeof encryptVault>) => unknown]>([
    ["a ciphertext byte", (f) => ({ ...f, ciphertext: flipFirst(f.ciphertext) })],
    ["the auth tag", (f) => ({ ...f, tag: flipFirst(f.tag) })],
    ["the IV", (f) => ({ ...f, iv: flipFirst(f.iv) })],
    ["the salt", (f) => ({ ...f, kdf: { ...f.kdf, salt: flipFirst(f.kdf.salt) } })],
    ["the KDF cost (authenticated header)", (f) => ({ ...f, kdf: { ...f.kdf, r: 4 } })],
  ])("detects tampering with %s", (_what, tamper) => {
    const file = encryptVault({ secrets: { k: { value: SECRET, updatedAt: "t" } } }, PASSPHRASE, FAST_KDF);
    expect(() => decryptVault(tamper(file), PASSPHRASE)).toThrow(expect.objectContaining({ code: "VAULT_AUTH_FAILED" }));
  });

  it("rejects malformed files and hostile KDF parameters", async () => {
    const file = encryptVault({ secrets: {} }, PASSPHRASE, FAST_KDF);
    for (const bad of [{}, { ...file, cipher: "aes-128-cbc" }, { ...file, kdf: { ...file.kdf, N: 2 ** 30 } }, { ...file, kdf: { ...file.kdf, N: 1000 } }, { ...file, extra: 1 }]) {
      expect(() => decryptVault(bad, PASSPHRASE)).toThrow(expect.objectContaining({ code: "VAULT_CORRUPT" }));
    }
    const path = join(await tempDir(), "v.enc");
    await writeFile(path, "not json");
    await expect(Vault.open(path, PASSPHRASE)).rejects.toMatchObject({ code: "VAULT_CORRUPT" });
    await expect(Vault.open(join(path, "..", "none.enc"), PASSPHRASE)).rejects.toMatchObject({ code: "VAULT_NOT_FOUND" });
  });

  it("validates names, values and passphrase strength", async () => {
    const vault = await Vault.openOrCreate(join(await tempDir(), "v.enc"), PASSPHRASE, { kdf: FAST_KDF });
    expect(() => vault.set("__proto__", "x".repeat(10))).toThrow(VaultError);
    expect(() => vault.set("bad name", "x".repeat(10))).toThrow(VaultError);
    expect(() => vault.set("ok", "")).toThrow(VaultError);
    await expect(Vault.openOrCreate(join(await tempDir(), "v.enc"), "short")).rejects.toMatchObject({ code: "VAULT_WEAK_PASSPHRASE" });
  });
});

function flipFirst(b64: string): string {
  const buf = Buffer.from(b64, "base64");
  buf[0] = (buf[0] ?? 0) ^ 0x01;
  return buf.toString("base64");
}

describe("gatezero vault CLI", () => {
  function io(env: Record<string, string>, stdin?: string): CliIO & { out: () => string; err: () => string } {
    let out = "";
    let err = "";
    return {
      stdout: { write: (s: string) => (out += s) },
      stderr: { write: (s: string) => (err += s) },
      env,
      ...(stdin !== undefined ? { readStdin: () => Promise.resolve(stdin) } : {}),
      out: () => out,
      err: () => err,
    };
  }

  it("set (stdin and --from-env), list and remove; never prints values", async () => {
    const path = join(await tempDir(), "vault.enc");
    const env = { GATEZERO_VAULT_PATH: path, GATEZERO_VAULT_PASSPHRASE: PASSPHRASE, MY_KEY: "from-env-secret-value-42" };

    const set1 = io(env, `${SECRET}\n`);
    expect(await main(["vault", "set", "stripe"], set1)).toBe(0);
    expect(set1.out()).toMatch(/stored secret "stripe"/);
    const set2 = io(env);
    expect(await main(["vault", "set", "other", "--from-env", "MY_KEY"], set2)).toBe(0);

    const list = io(env);
    expect(await main(["vault", "list"], list)).toBe(0);
    expect(list.out()).toMatch(/^other\t.*\nstripe\t/);
    for (const o of [set1, set2, list]) {
      expect(o.out() + o.err()).not.toContain(SECRET);
      expect(o.out() + o.err()).not.toContain("from-env-secret-value-42");
    }
    expect((await Vault.open(path, PASSPHRASE)).get("stripe")).toBe(SECRET);

    expect(await main(["vault", "remove", "stripe"], io(env))).toBe(0);
    expect(await main(["vault", "remove", "stripe"], io(env))).toBe(1);
    expect((await Vault.open(path, PASSPHRASE)).list().map((e) => e.name)).toEqual(["other"]);
  });

  it("fails closed without a passphrase or with the wrong one", async () => {
    const path = join(await tempDir(), "vault.enc");
    expect(await main(["vault", "set", "a"], io({ GATEZERO_VAULT_PATH: path }, "value-123456789"))).toBe(1);
    expect(await main(["vault", "set", "a"], io({ GATEZERO_VAULT_PATH: path, GATEZERO_VAULT_PASSPHRASE: PASSPHRASE }, "value-123456789"))).toBe(0);
    const wrong = io({ GATEZERO_VAULT_PATH: path, GATEZERO_VAULT_PASSPHRASE: "not the right passphrase" });
    expect(await main(["vault", "list"], wrong)).toBe(1);
    expect(wrong.err()).toMatch(/wrong passphrase or the file was tampered with/);
  });

  it("rejects bad usage", async () => {
    const env = { GATEZERO_VAULT_PASSPHRASE: PASSPHRASE, GATEZERO_VAULT_PATH: join(await tempDir(), "v.enc") };
    expect(await main(["vault"], io(env))).toBe(2);
    expect(await main(["vault", "set", "bad name"], io(env, "x"))).toBe(2);
    expect(await main(["vault", "set", "a", "--from-env", "UNSET_VAR"], io(env))).toBe(2);
  });
});
