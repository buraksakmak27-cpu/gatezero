/**
 * Trust registry & key discovery.
 *
 * An issuer (a company running agents) publishes which Ed25519 root keys may
 * mint delegation chains for it, and which keys / tokens it has revoked:
 *
 *   https://<issuerDomain>/.well-known/gatezero-keys.json
 *
 * A counterparty trusts an issuer either
 *   - statically ("pinned"): the document is configured locally (offline,
 *     zero network; enterprise peering and tests), or
 *   - dynamically ("discovered"): fetched over HTTPS from the issuer's domain,
 *     with an SSRF guard, no redirects, a size cap, a timeout and a TTL cache.
 *
 * Fail-closed throughout: an unknown issuer, an unreachable or invalid
 * document, or an expired cache entry that cannot be refreshed all mean
 * "not trusted". Stale documents are never used (a revocation may be pending).
 */

import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import { z } from "zod";
import { loadPublicKey, type PublicVerificationKey } from "../audit/signing.js";
import { IssuerDomainSchema } from "./envelope.js";

export const REGISTRY_VERSION = "1.0";
export const WELL_KNOWN_PATH = "/.well-known/gatezero-keys.json";
export const MAX_REGISTRY_DOCUMENT_BYTES = 64 * 1024;

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const KEY_ID = /^[0-9a-f]{16}$/;
const TOKEN_ID = /^[0-9a-f]{32}$/;

const RegistryKeySchema = z
  .strictObject({
    keyId: z.string().regex(KEY_ID),
    publicKeyPem: z.string().min(1).max(4096),
    status: z.enum(["active", "revoked"]),
    revokedAt: z.string().regex(ISO).optional(),
  })
  .superRefine((key, ctx) => {
    if (key.status === "active" && key.revokedAt !== undefined) {
      ctx.addIssue({ code: "custom", path: ["revokedAt"], message: "an active key cannot have revokedAt" });
    }
    let loaded: PublicVerificationKey;
    try {
      loaded = loadPublicKey(key.publicKeyPem);
    } catch {
      ctx.addIssue({ code: "custom", path: ["publicKeyPem"], message: "must be an Ed25519 SPKI public key" });
      return;
    }
    // A mislabeled key would let "revoke keyId X" miss the key that actually signs.
    if (loaded.keyId !== key.keyId) ctx.addIssue({ code: "custom", path: ["keyId"], message: "keyId does not match publicKeyPem" });
  });

export const RegistryDocumentSchema = z
  .strictObject({
    registryVersion: z.literal(REGISTRY_VERSION),
    issuerDomain: IssuerDomainSchema,
    updatedAt: z.string().regex(ISO),
    keys: z.array(RegistryKeySchema).min(1).max(64),
    revokedTokenIds: z.array(z.string().regex(TOKEN_ID)).max(100_000).optional(),
  })
  .superRefine((doc, ctx) => {
    const seen = new Set<string>();
    for (const [i, key] of doc.keys.entries()) {
      if (seen.has(key.keyId)) ctx.addIssue({ code: "custom", path: ["keys", i, "keyId"], message: "duplicate keyId" });
      seen.add(key.keyId);
    }
  });

export type RegistryDocument = z.infer<typeof RegistryDocumentSchema>;
export type RegistryKey = z.infer<typeof RegistryKeySchema>;

/** Issuer-side helper: build a valid discovery document (computes keyIds). */
export function createRegistryDocument(params: {
  readonly issuerDomain: string;
  readonly keys: readonly { readonly publicKeyPem: string; readonly status?: "active" | "revoked"; readonly revokedAt?: Date }[];
  readonly revokedTokenIds?: readonly string[];
  readonly now?: Date;
}): RegistryDocument {
  return RegistryDocumentSchema.parse({
    registryVersion: REGISTRY_VERSION,
    issuerDomain: params.issuerDomain,
    updatedAt: (params.now ?? new Date()).toISOString(),
    keys: params.keys.map((k) => {
      const loaded = loadPublicKey(k.publicKeyPem);
      const status = k.status ?? "active";
      return {
        keyId: loaded.keyId,
        publicKeyPem: loaded.publicKeyPem,
        status,
        ...(status === "revoked" ? { revokedAt: (k.revokedAt ?? params.now ?? new Date()).toISOString() } : {}),
      };
    }),
    ...(params.revokedTokenIds !== undefined ? { revokedTokenIds: [...params.revokedTokenIds] } : {}),
  });
}

/** What a verifier needs to know about one issuer. */
export interface TrustedIssuer {
  readonly issuerDomain: string;
  readonly source: "pinned" | "discovered";
  readonly activeKeys: readonly PublicVerificationKey[];
  readonly revokedKeyIds: ReadonlySet<string>;
  readonly revokedTokenIds: ReadonlySet<string>;
  readonly updatedAt: string;
}

export type ResolveIssuerResult =
  | { readonly ok: true; readonly issuer: TrustedIssuer }
  | { readonly ok: false; readonly code: "UNKNOWN_ISSUER" | "ISSUER_UNAVAILABLE"; readonly reason: string };

export interface DiscoveryOptions {
  /** Issuers that may be discovered over HTTPS, or "*" for any domain (an open network). */
  readonly issuers: readonly string[] | "*";
  /** How long a fetched document is trusted (revocation latency). Default 300 s. */
  readonly cacheTtlSeconds?: number;
  /** How long a failed fetch is remembered before retrying. Default 30 s. */
  readonly failureCacheSeconds?: number;
  readonly timeoutMs?: number;
  readonly maxDocumentBytes?: number;
  /** Bound on cached issuers (oldest evicted). Default 1024. */
  readonly maxCachedIssuers?: number;
  /** Per-issuer discovery URL instead of https://<domain>/.well-known/gatezero-keys.json. */
  readonly urlOverrides?: Readonly<Record<string, string>>;
  /**
   * DEVELOPMENT/TEST ONLY: allow plain http:// and loopback addresses
   * (127.0.0.0/8, ::1). Every other private range stays blocked.
   */
  readonly allowInsecureLoopback?: boolean;
}

export interface TrustRegistryOptions {
  /** Statically trusted issuer documents (offline verification). */
  readonly pinned?: readonly unknown[];
  readonly discovery?: DiscoveryOptions;
  /** Injectable clock (ms). */
  readonly now?: () => number;
}

type CacheEntry =
  | { readonly kind: "ok"; readonly issuer: TrustedIssuer; readonly expiresAt: number }
  | { readonly kind: "failed"; readonly reason: string; readonly expiresAt: number };

export class TrustRegistryError extends Error {
  override readonly name = "TrustRegistryError";
}

export class TrustRegistry {
  readonly #pinned = new Map<string, TrustedIssuer>();
  readonly #cache = new Map<string, CacheEntry>();
  readonly #inflight = new Map<string, Promise<CacheEntry>>();
  readonly #discovery: Required<Omit<DiscoveryOptions, "urlOverrides" | "issuers">> & {
    readonly issuers: ReadonlySet<string> | "*";
    readonly urlOverrides: ReadonlyMap<string, string>;
  } | undefined;
  readonly #now: () => number;

  constructor(options: TrustRegistryOptions = {}) {
    this.#now = options.now ?? Date.now;
    for (const doc of options.pinned ?? []) this.pin(doc);
    const d = options.discovery;
    if (d !== undefined) {
      const issuers = d.issuers === "*" ? "*" : new Set(d.issuers.map((i) => IssuerDomainSchema.parse(i)));
      const overrides = new Map<string, string>();
      for (const [domain, url] of Object.entries(d.urlOverrides ?? {})) {
        const check = checkDiscoveryUrl(url, d.allowInsecureLoopback === true);
        if (check !== null) throw new TrustRegistryError(`urlOverrides[${domain}]: ${check}`);
        overrides.set(IssuerDomainSchema.parse(domain), url);
      }
      this.#discovery = {
        issuers,
        urlOverrides: overrides,
        cacheTtlSeconds: boundedInt(d.cacheTtlSeconds, 300, 0, 86_400, "cacheTtlSeconds"),
        failureCacheSeconds: boundedInt(d.failureCacheSeconds, 30, 0, 3600, "failureCacheSeconds"),
        timeoutMs: boundedInt(d.timeoutMs, 5000, 100, 60_000, "timeoutMs"),
        maxDocumentBytes: boundedInt(d.maxDocumentBytes, MAX_REGISTRY_DOCUMENT_BYTES, 1024, 1024 * 1024, "maxDocumentBytes"),
        maxCachedIssuers: boundedInt(d.maxCachedIssuers, 1024, 1, 100_000, "maxCachedIssuers"),
        allowInsecureLoopback: d.allowInsecureLoopback === true,
      };
    }
  }

  /** Trust (or replace) a pinned issuer document. Throws if it is invalid. */
  pin(document: unknown): TrustedIssuer {
    const parsed = RegistryDocumentSchema.safeParse(document);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      throw new TrustRegistryError(`invalid registry document (${issue?.path.map(String).join(".") ?? ""}: ${issue?.message ?? "invalid"})`);
    }
    const issuer = toTrustedIssuer(parsed.data, "pinned");
    this.#pinned.set(issuer.issuerDomain, issuer);
    return issuer;
  }

  /** Drop the cached document for an issuer so the next lookup refetches it. */
  invalidate(issuerDomain: string): void {
    this.#cache.delete(issuerDomain);
  }

  /** Resolve an issuer. Never throws; every failure is a refusal. */
  async resolve(issuerDomain: string): Promise<ResolveIssuerResult> {
    const pinned = this.#pinned.get(issuerDomain);
    if (pinned !== undefined) return { ok: true, issuer: pinned };
    const d = this.#discovery;
    if (d === undefined || (d.issuers !== "*" && !d.issuers.has(issuerDomain)) || !IssuerDomainSchema.safeParse(issuerDomain).success) {
      return { ok: false, code: "UNKNOWN_ISSUER", reason: `issuer ${issuerDomain} is not trusted by this verifier` };
    }

    const now = this.#now();
    let entry = this.#cache.get(issuerDomain);
    if (entry === undefined || now >= entry.expiresAt) {
      let pending = this.#inflight.get(issuerDomain);
      if (pending === undefined) {
        pending = this.#fetch(issuerDomain).finally(() => this.#inflight.delete(issuerDomain));
        this.#inflight.set(issuerDomain, pending);
      }
      entry = await pending;
    }
    return entry.kind === "ok"
      ? { ok: true, issuer: entry.issuer }
      : { ok: false, code: "ISSUER_UNAVAILABLE", reason: entry.reason };
  }

  async #fetch(issuerDomain: string): Promise<CacheEntry> {
    const d = this.#discovery;
    if (d === undefined) return { kind: "failed", reason: "discovery is disabled", expiresAt: 0 };
    const url = d.urlOverrides.get(issuerDomain) ?? `https://${issuerDomain}${WELL_KNOWN_PATH}`;
    let entry: CacheEntry;
    try {
      const json = await fetchJson(url, d);
      const parsed = RegistryDocumentSchema.safeParse(json);
      if (!parsed.success) throw new TrustRegistryError("the discovery document does not match the gatezero-keys schema");
      if (parsed.data.issuerDomain !== issuerDomain) {
        throw new TrustRegistryError(`the discovery document is for ${parsed.data.issuerDomain}, not ${issuerDomain}`);
      }
      entry = { kind: "ok", issuer: toTrustedIssuer(parsed.data, "discovered"), expiresAt: this.#now() + d.cacheTtlSeconds * 1000 };
    } catch (err: unknown) {
      const reason = err instanceof TrustRegistryError ? err.message : "the discovery document could not be fetched";
      entry = { kind: "failed", reason: `issuer ${issuerDomain} is unavailable: ${reason}`, expiresAt: this.#now() + d.failureCacheSeconds * 1000 };
    }
    this.#cache.delete(issuerDomain);
    this.#cache.set(issuerDomain, entry);
    while (this.#cache.size > d.maxCachedIssuers) {
      const oldest = this.#cache.keys().next().value;
      if (oldest === undefined) break;
      this.#cache.delete(oldest);
    }
    return entry;
  }
}

function toTrustedIssuer(doc: RegistryDocument, source: TrustedIssuer["source"]): TrustedIssuer {
  return Object.freeze({
    issuerDomain: doc.issuerDomain,
    source,
    activeKeys: Object.freeze(doc.keys.filter((k) => k.status === "active").map((k) => loadPublicKey(k.publicKeyPem))),
    revokedKeyIds: new Set(doc.keys.filter((k) => k.status === "revoked").map((k) => k.keyId)),
    revokedTokenIds: new Set(doc.revokedTokenIds ?? []),
    updatedAt: doc.updatedAt,
  });
}

function boundedInt(value: number | undefined, fallback: number, min: number, max: number, name: string): number {
  const v = value ?? fallback;
  if (!Number.isInteger(v) || v < min || v > max) throw new TrustRegistryError(`${name} must be an integer in [${min}, ${max}]`);
  return v;
}

// ---------------------------------------------------------------------------
// SSRF-guarded fetch
// ---------------------------------------------------------------------------

/**
 * Ranges a discovery fetch may never connect to (fail-closed: when in doubt, block).
 * Separate lists per family: BlockList matches IPv4 addresses against IPv6
 * rules via ::ffff:0:0/96, which would otherwise block every IPv4 address.
 */
const BLOCKED_V4 = new BlockList();
const BLOCKED_V6 = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) BLOCKED_V4.addSubnet(net, prefix, "ipv4");
for (const [net, prefix] of [
  ["::", 128], ["::1", 128], ["::ffff:0:0", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 23],
  ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
] as const) BLOCKED_V6.addSubnet(net, prefix, "ipv6");

const LOOPBACK = new BlockList();
LOOPBACK.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK.addAddress("::1", "ipv6");

/** May a discovery fetch connect to this IP address? */
export function isAllowedDiscoveryAddress(address: string, allowInsecureLoopback = false): boolean {
  const family = isIP(address);
  if (family === 0) return false;
  const type = family === 4 ? "ipv4" : "ipv6";
  if (allowInsecureLoopback && LOOPBACK.check(address, type)) return true;
  return !(family === 4 ? BLOCKED_V4 : BLOCKED_V6).check(address, type);
}

const LOOPBACK_NAMES = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Returns an error message, or null if the URL may be used for discovery. */
export function checkDiscoveryUrl(value: string, allowInsecureLoopback: boolean): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return "not an absolute URL";
  }
  if (url.username !== "" || url.password !== "") return "credentials in the URL are not allowed";
  if (url.hash !== "") return "fragments are not allowed";
  if (url.protocol === "https:") return null;
  if (url.protocol === "http:" && allowInsecureLoopback && LOOPBACK_NAMES.has(url.hostname.toLowerCase())) return null;
  return "discovery requires https:// (plain http:// only to loopback with allowInsecureLoopback, for local testing)";
}

type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void;

function guardedLookup(allowInsecureLoopback: boolean) {
  return (hostname: string, options: { all?: boolean; family?: number | string }, callback: LookupCallback): void => {
    dnsLookup(hostname, { ...options, all: true, verbatim: true } as { all: true }, (err, addresses) => {
      if (err !== null) return callback(err, []);
      const list = addresses;
      // Check the addresses we will ACTUALLY connect to: no DNS-rebinding gap.
      if (list.length === 0 || list.some((a) => !isAllowedDiscoveryAddress(a.address, allowInsecureLoopback))) {
        const blocked = new Error("discovery target resolves to a private, loopback or reserved address") as NodeJS.ErrnoException;
        blocked.code = "EGATEZERO_SSRF";
        return callback(blocked, []);
      }
      if (options.all === true) return callback(null, list);
      const first = list[0];
      if (first === undefined) return callback(new Error("no address"), []);
      return callback(null, first.address, first.family);
    });
  };
}

interface FetchLimits {
  readonly timeoutMs: number;
  readonly maxDocumentBytes: number;
  readonly allowInsecureLoopback: boolean;
}

/** GET a JSON document: HTTPS-only, no redirects, SSRF-guarded, size- and time-capped. */
export function fetchJson(urlText: string, limits: FetchLimits): Promise<unknown> {
  const problem = checkDiscoveryUrl(urlText, limits.allowInsecureLoopback);
  if (problem !== null) return Promise.reject(new TrustRegistryError(problem));
  const url = new URL(urlText);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  // IP literals skip DNS lookup entirely, so check them here.
  if (isIP(host) !== 0 && !isAllowedDiscoveryAddress(host, limits.allowInsecureLoopback)) {
    return Promise.reject(new TrustRegistryError("discovery target is a private, loopback or reserved address"));
  }
  const request = url.protocol === "https:" ? httpsRequest : httpRequest;

  return new Promise((resolve, reject) => {
    const fail = (message: string) => reject(new TrustRegistryError(message));
    const req = request(
      url,
      {
        method: "GET",
        headers: { accept: "application/json", "user-agent": "gatezero-verify/1.0" },
        lookup: guardedLookup(limits.allowInsecureLoopback) as never,
        timeout: limits.timeoutMs,
        // No shared agent: no connection reuse across issuers.
        agent: false,
      },
      (res: IncomingMessage) => {
        const status = res.statusCode ?? 0;
        if (status !== 200) {
          res.resume();
          req.destroy();
          return fail(status >= 300 && status < 400 ? "redirects are not followed" : `discovery returned HTTP ${status}`);
        }
        const type = String(res.headers["content-type"] ?? "").toLowerCase();
        if (!type.startsWith("application/json")) {
          res.resume();
          req.destroy();
          return fail("discovery document must be served as application/json");
        }
        const declared = Number(res.headers["content-length"] ?? "0");
        if (declared > limits.maxDocumentBytes) {
          req.destroy();
          return fail(`discovery document exceeds ${limits.maxDocumentBytes} bytes`);
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > limits.maxDocumentBytes) {
            req.destroy();
            fail(`discovery document exceeds ${limits.maxDocumentBytes} bytes`);
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (size > limits.maxDocumentBytes) return;
          try {
            resolve(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks))));
          } catch {
            fail("discovery document is not valid JSON");
          }
        });
        res.on("error", () => fail("discovery response failed"));
      },
    );
    req.on("timeout", () => {
      req.destroy();
      fail("discovery timed out");
    });
    req.on("error", (err: NodeJS.ErrnoException) => {
      fail(err.code === "EGATEZERO_SSRF" ? "discovery target resolves to a private, loopback or reserved address" : "discovery request failed");
    });
    req.end();
  });
}
