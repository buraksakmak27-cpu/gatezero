/**
 * Zero-dependency encrypted local secret vault (`~/.gatezero/vault.enc`).
 *
 * Lets developers move plaintext API keys out of MCP client configs. The
 * file is JSON with an authenticated frame:
 *
 *   { format, version, kdf: { name: "scrypt", N, r, p, salt }, cipher: "aes-256-gcm",
 *     iv, tag, ciphertext }
 *
 * - key = scrypt(passphrase, salt, 32) (`node:crypto`), fresh salt and IV on every save;
 * - AES-256-GCM with the canonical header (format, version, kdf, cipher) as
 *   additional authenticated data, so changing ANY parameter (e.g. lowering N)
 *   or byte of the ciphertext fails authentication;
 * - KDF parameters are bounded on read (a hostile file cannot make scrypt
 *   allocate gigabytes);
 * - writes are atomic (temp file + rename) with mode 0600.
 *
 * A wrong passphrase and a tampered file are indistinguishable by design:
 * both are VAULT_AUTH_FAILED. Secret values never appear in errors.
 */
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { chmod, mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { inspect } from "node:util";
import { z } from "zod";
import { canonicalJson } from "../utils/canonical.js";

export const VAULT_FORMAT = "gatezero-vault" as const;
export const VAULT_VERSION = 1 as const;
export const DEFAULT_VAULT_PATH = (): string => join(homedir(), ".gatezero", "vault.enc");
/** Environment variables the CLI reads (host-only; never passed to downstream servers). */
export const VAULT_PATH_ENV = "GATEZERO_VAULT_PATH";
export const VAULT_PASSPHRASE_ENV = "GATEZERO_VAULT_PASSPHRASE";

/** Default scrypt cost (N=2^15, r=8, p=1: ~32 MiB, ~100 ms). */
export const DEFAULT_KDF = { N: 2 ** 15, r: 8, p: 1 } as const;
const MAX_N = 2 ** 20;
const MAX_VAULT_BYTES = 8 * 1024 * 1024;
const MAX_SECRET_BYTES = 64 * 1024;
export const MIN_PASSPHRASE_LENGTH = 12;

export const VaultSecretNameSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/, "Vault secret names may contain only letters, digits, '_', '.' and '-'")
  .refine((n) => !["__proto__", "constructor", "prototype"].includes(n), "Reserved name");

const B64 = z.string().regex(/^[A-Za-z0-9+/]*={0,2}$/);

const KdfSchema = z.strictObject({
  name: z.literal("scrypt"),
  N: z.number().int().min(2 ** 10).max(MAX_N).refine((n) => (n & (n - 1)) === 0, "N must be a power of two"),
  r: z.number().int().min(1).max(32),
  p: z.number().int().min(1).max(16),
  salt: B64,
});

const VaultFileSchema = z.strictObject({
  format: z.literal(VAULT_FORMAT),
  version: z.literal(VAULT_VERSION),
  kdf: KdfSchema,
  cipher: z.literal("aes-256-gcm"),
  iv: B64,
  tag: B64,
  ciphertext: B64,
});

const PayloadSchema = z.strictObject({
  secrets: z.record(
    VaultSecretNameSchema,
    z.strictObject({ value: z.string().min(1).max(MAX_SECRET_BYTES), updatedAt: z.string().max(64) }),
  ),
});

type VaultFile = z.infer<typeof VaultFileSchema>;
type Payload = z.infer<typeof PayloadSchema>;

export type VaultErrorCode = "VAULT_NOT_FOUND" | "VAULT_AUTH_FAILED" | "VAULT_CORRUPT" | "VAULT_IO" | "VAULT_INVALID_NAME" | "VAULT_WEAK_PASSPHRASE" | "VAULT_INVALID_VALUE";

export class VaultError extends Error {
  override readonly name = "VaultError";
  constructor(
    readonly code: VaultErrorCode,
    message: string,
  ) {
    super(message);
  }
}

export interface KdfParams {
  readonly N: number;
  readonly r: number;
  readonly p: number;
}

function deriveKey(passphrase: string, salt: Buffer, kdf: KdfParams): Buffer {
  return scryptSync(passphrase.normalize("NFC"), salt, 32, { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: 256 * kdf.N * kdf.r + 1024 * 1024 });
}

/** Additional authenticated data: every header field that is not itself secret output. */
function aad(file: Pick<VaultFile, "format" | "version" | "kdf" | "cipher">): Buffer {
  return Buffer.from(canonicalJson({ format: file.format, version: file.version, kdf: file.kdf, cipher: file.cipher }), "utf8");
}

export function encryptVault(payload: Payload, passphrase: string, kdf: KdfParams = DEFAULT_KDF): VaultFile {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const header = { format: VAULT_FORMAT, version: VAULT_VERSION, kdf: { name: "scrypt" as const, N: kdf.N, r: kdf.r, p: kdf.p, salt: salt.toString("base64") }, cipher: "aes-256-gcm" as const };
  const key = deriveKey(passphrase, salt, kdf);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad(header));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
  key.fill(0);
  return { ...header, iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), ciphertext: ciphertext.toString("base64") };
}

export function decryptVault(raw: unknown, passphrase: string): Payload {
  const parsed = VaultFileSchema.safeParse(raw);
  if (!parsed.success) throw new VaultError("VAULT_CORRUPT", "vault file is not a valid GateZero vault");
  const file = parsed.data;
  const salt = Buffer.from(file.kdf.salt, "base64");
  const iv = Buffer.from(file.iv, "base64");
  const tag = Buffer.from(file.tag, "base64");
  if (salt.length < 16 || iv.length !== 12 || tag.length !== 16) throw new VaultError("VAULT_CORRUPT", "vault file has invalid salt, IV or tag");
  const key = deriveKey(passphrase, salt, file.kdf);
  let plaintext: string;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    decipher.setAAD(aad(file));
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(Buffer.from(file.ciphertext, "base64")), decipher.final()]).toString("utf8");
  } catch {
    throw new VaultError("VAULT_AUTH_FAILED", "cannot decrypt the vault: wrong passphrase or the file was tampered with");
  } finally {
    key.fill(0);
  }
  let payload: unknown;
  try {
    payload = JSON.parse(plaintext) as unknown;
  } catch {
    throw new VaultError("VAULT_CORRUPT", "vault payload is not valid JSON");
  }
  const checked = PayloadSchema.safeParse(payload);
  if (!checked.success) throw new VaultError("VAULT_CORRUPT", "vault payload does not match the expected schema");
  return checked.data;
}

/** Read-only view used by credential resolution. */
export interface VaultReader {
  get(name: string): string | undefined;
}

export interface VaultOptions {
  /** scrypt parameters for the next save (tests use a lower N). */
  readonly kdf?: KdfParams;
  readonly now?: () => Date;
}

const SAFE_PLACEHOLDER = "[Vault: REDACTED]";

export class Vault implements VaultReader {
  readonly path: string;
  readonly #passphrase: string;
  readonly #secrets: Map<string, { value: string; updatedAt: string }>;
  readonly #kdf: KdfParams;
  readonly #now: () => Date;

  private constructor(path: string, passphrase: string, payload: Payload, options: VaultOptions) {
    this.path = path;
    this.#passphrase = passphrase;
    this.#secrets = new Map(Object.entries(payload.secrets));
    this.#kdf = options.kdf ?? DEFAULT_KDF;
    this.#now = options.now ?? (() => new Date());
  }

  /** Open an existing vault (VAULT_NOT_FOUND if missing). */
  static async open(path: string, passphrase: string, options: VaultOptions = {}): Promise<Vault> {
    let info;
    try {
      info = await stat(path);
    } catch {
      throw new VaultError("VAULT_NOT_FOUND", `no vault at ${path} (create one with: gatezero vault set <name>)`);
    }
    if (!info.isFile() || info.size > MAX_VAULT_BYTES) throw new VaultError("VAULT_CORRUPT", `${path} is not a vault file`);
    let raw: unknown;
    try {
      raw = JSON.parse(await readFile(path, "utf8")) as unknown;
    } catch (err: unknown) {
      if (err instanceof SyntaxError) throw new VaultError("VAULT_CORRUPT", "vault file is not valid JSON");
      throw new VaultError("VAULT_IO", `cannot read ${path}`);
    }
    return new Vault(path, passphrase, decryptVault(raw, passphrase), options);
  }

  /** Open, or start an empty vault if the file does not exist yet (written on save). */
  static async openOrCreate(path: string, passphrase: string, options: VaultOptions = {}): Promise<Vault> {
    try {
      return await Vault.open(path, passphrase, options);
    } catch (err: unknown) {
      if (!(err instanceof VaultError) || err.code !== "VAULT_NOT_FOUND") throw err;
      if (passphrase.length < MIN_PASSPHRASE_LENGTH) throw new VaultError("VAULT_WEAK_PASSPHRASE", `the vault passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
      return new Vault(path, passphrase, { secrets: {} }, options);
    }
  }

  get(name: string): string | undefined {
    return this.#secrets.get(name)?.value;
  }

  has(name: string): boolean {
    return this.#secrets.has(name);
  }

  /** Names and update times only; never values. */
  list(): { readonly name: string; readonly updatedAt: string }[] {
    return [...this.#secrets.entries()].map(([name, s]) => ({ name, updatedAt: s.updatedAt })).sort((a, b) => a.name.localeCompare(b.name));
  }

  set(name: string, value: string): void {
    if (!VaultSecretNameSchema.safeParse(name).success) throw new VaultError("VAULT_INVALID_NAME", "invalid secret name (letters, digits, '_', '.', '-'; max 128)");
    const trimmed = value.replace(/[\r\n]+$/, "");
    if (trimmed.length === 0 || Buffer.byteLength(trimmed) > MAX_SECRET_BYTES) throw new VaultError("VAULT_INVALID_VALUE", `secret value must be 1-${MAX_SECRET_BYTES} bytes`);
    this.#secrets.set(name, { value: trimmed, updatedAt: this.#now().toISOString() });
  }

  remove(name: string): boolean {
    return this.#secrets.delete(name);
  }

  /** Encrypt and write atomically (0600). */
  async save(): Promise<void> {
    const file = encryptVault({ secrets: Object.fromEntries(this.#secrets) }, this.#passphrase, this.#kdf);
    const dir = dirname(this.path);
    const tmp = `${this.path}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      await mkdir(dir, { recursive: true, mode: 0o700 });
      await writeFile(tmp, `${JSON.stringify(file, null, 2)}\n`, { encoding: "utf8", mode: 0o600, flag: "wx" });
      await chmod(tmp, 0o600).catch(() => undefined);
      await rename(tmp, this.path);
    } catch {
      await rm(tmp, { force: true }).catch(() => undefined);
      throw new VaultError("VAULT_IO", `cannot write ${this.path}`);
    }
  }

  toJSON(): string {
    return SAFE_PLACEHOLDER;
  }

  [inspect.custom](): string {
    return SAFE_PLACEHOLDER;
  }
}

/** Vault location: GATEZERO_VAULT_PATH, else ~/.gatezero/vault.enc. */
export function vaultPathFrom(env: Readonly<Record<string, string | undefined>>): string {
  const fromEnv = env[VAULT_PATH_ENV];
  return fromEnv !== undefined && fromEnv.length > 0 ? fromEnv : DEFAULT_VAULT_PATH();
}

/** The vault passphrase from a host-only environment variable (VAULT_AUTH_FAILED-safe: never echoed). */
export function vaultPassphraseFrom(env: Readonly<Record<string, string | undefined>>, envName: string = VAULT_PASSPHRASE_ENV): string {
  const value = Object.hasOwn(env, envName) ? env[envName] : undefined;
  if (value === undefined || value.length === 0) throw new VaultError("VAULT_AUTH_FAILED", `environment variable ${envName} (vault passphrase) is not set`);
  return value;
}
