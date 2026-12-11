/**
 * Credential broker: zero standing secrets for downstream MCP calls.
 *
 * GateZero obtains the credential for a call only AFTER the call is
 * authorized, for exactly that call:
 * - oauth2 providers: an OAuth 2.1 token narrowed to the rule's scopes
 *   (client_credentials or RFC 8693 token exchange), cached in memory for at
 *   most max_ttl_seconds (minus a safety margin) under
 *   (provider, canonical scopes, subject); `single_use` bypasses the cache;
 * - ephemeral_secret providers: a secret held only by GateZero's host
 *   process (encrypted vault or GATEZERO_SECRET_<NAME>), never by the agent
 *   and never in a downstream process environment unless declared.
 *
 * Every credential is registered with the dynamic scrubber (`DynamicSecrets`)
 * before it is used, so an echo of it in a downstream response or an audit
 * entry becomes `[REDACTED:broker_token]`. Only SHA-256 fingerprints
 * (`tokenHash`) are ever reported.
 *
 * Information flow control: a tainted (untrusted) session cannot obtain
 * credentials (BROKER_TAINTED_SESSION) unless the binding allows it or a
 * human declassified the call; then the credential is minted single-use and
 * never cached. When a session becomes tainted, every cached token it used
 * is evicted (and revoked at the provider's RFC 7009 endpoint, if configured).
 */
import { sha256Hex } from "../utils/canonical.js";
import type { SessionTaint } from "../ifc/session.js";
import type { BrokerAuth, BrokerProvider, BrokerSecretRef, Policy } from "../policy/schema.js";
import { DynamicSecrets } from "../proxy/scrub.js";
import { resolveCredentials, SecretResolutionError, type SecretResolverOptions } from "../config/secrets.js";
import { attenuateScopes, BrokerError, canonicalScopes, OAuth2TokenClient, type FetchFn, type MintedToken } from "./oauth2.js";

export * from "./pkce.js";
export * from "./vault.js";
export * from "./oauth2.js";

/** Prefix of host-only environment variables read by `ephemeral_secret` host_env sources. */
export const HOST_SECRET_ENV_PREFIX = "GATEZERO_SECRET_";
/** Cached tokens stop being handed out this long before they expire (at most 30 s, at most 10 % of the TTL). */
export const MAX_SAFETY_MARGIN_MS = 30_000;

export interface BrokerCallContext {
  /** Taint state of the calling session. */
  readonly session: SessionTaint;
  /** Who the token is for (delegation root principal / user id). Part of the cache key. */
  readonly subject?: string | undefined;
  /** A human declassified this exact call out of a tainted session. */
  readonly declassified?: boolean | undefined;
  readonly signal?: AbortSignal | undefined;
}

export interface BrokerGrant {
  readonly provider: string;
  readonly kind: BrokerProvider["type"];
  /** The raw credential. Injected into the downstream call only; never logged or returned. */
  readonly credential: string;
  /** SHA-256 fingerprint of the credential (safe to audit). */
  readonly tokenHash: string;
  readonly scopes: readonly string[];
  readonly ttlSeconds?: number | undefined;
  /** True if freshly obtained for this call (false = served from the cache / ephemeral store). */
  readonly minted: boolean;
  readonly singleUse: boolean;
}

export interface RevokedToken {
  readonly provider: string;
  readonly tokenHash: string;
  readonly scopes: readonly string[];
}

interface CacheEntry {
  readonly provider: string;
  readonly token: MintedToken;
  readonly tokenHash: string;
  readonly usableUntilMs: number;
  /** Sessions this token was handed to (evicted when any of them is tainted). */
  readonly sessions: Set<SessionTaint>;
}

export interface CredentialBrokerOptions {
  readonly providers: Readonly<Record<string, BrokerProvider>>;
  /** Resolved client secrets of oauth2 providers (by provider id). */
  readonly clientSecrets?: ReadonlyMap<string, string>;
  /** Resolved RFC 8693 subject tokens (by provider id). */
  readonly subjectTokens?: ReadonlyMap<string, string>;
  /** Resolved ephemeral secrets (by provider id). */
  readonly ephemeralSecrets?: ReadonlyMap<string, string>;
  readonly fetch?: FetchFn;
  readonly now?: () => number;
  readonly timeoutMs?: number;
  /** Shared registry of runtime secrets (default: a new one). */
  readonly dynamicSecrets?: DynamicSecrets;
}

/** Read live (not narrowed by the compiler across awaits): taint can happen at any time. */
const isTainted = (session: SessionTaint): boolean => session.integrity === "untrusted";

const cacheKey = (provider: string, scopes: readonly string[], subject: string): string => JSON.stringify([provider, scopes.join(" "), subject]);

export class CredentialBroker {
  readonly dynamicSecrets: DynamicSecrets;
  readonly #providers: Readonly<Record<string, BrokerProvider>>;
  readonly #clients = new Map<string, OAuth2TokenClient>();
  readonly #ephemeral: ReadonlyMap<string, string>;
  readonly #cache = new Map<string, CacheEntry>();
  readonly #inflight = new Map<string, Promise<CacheEntry>>();
  readonly #now: () => number;

  constructor(options: CredentialBrokerOptions) {
    this.#providers = options.providers;
    this.#now = options.now ?? Date.now;
    this.dynamicSecrets = options.dynamicSecrets ?? new DynamicSecrets();
    this.#ephemeral = options.ephemeralSecrets ?? new Map();
    for (const [id, provider] of Object.entries(options.providers)) {
      if (provider.type !== "oauth2") continue;
      const clientSecret = options.clientSecrets?.get(id);
      const subjectToken = options.subjectTokens?.get(id);
      if (clientSecret !== undefined) this.dynamicSecrets.add(clientSecret);
      if (subjectToken !== undefined) this.dynamicSecrets.add(subjectToken);
      this.#clients.set(
        id,
        new OAuth2TokenClient({ providerId: id, config: provider, clientSecret, subjectToken, fetch: options.fetch, timeoutMs: options.timeoutMs, now: this.#now }),
      );
    }
    for (const value of this.#ephemeral.values()) this.dynamicSecrets.add(value);
  }

  /** Build a broker from a policy's `broker` block, resolving every secret reference now (fail-closed). */
  static async fromPolicy(
    policy: Pick<Policy, "broker">,
    options: SecretResolverOptions & { readonly fetch?: FetchFn; readonly now?: () => number; readonly timeoutMs?: number; readonly dynamicSecrets?: DynamicSecrets } = {},
  ): Promise<CredentialBroker> {
    const providers = policy.broker?.providers ?? {};
    const refs: Record<string, BrokerSecretRef> = {};
    const env = options.env ?? process.env;
    const ephemeral = new Map<string, string>();
    const missing: string[] = [];
    for (const [id, provider] of Object.entries(providers)) {
      if (provider.type === "oauth2") {
        if (provider.client_secret_ref !== undefined) refs[`client:${id}`] = provider.client_secret_ref;
        if (provider.subject_token_ref !== undefined) refs[`subject:${id}`] = provider.subject_token_ref;
      } else if (provider.source.from === "vault") {
        refs[`ephemeral:${id}`] = { from: "vault", name: provider.source.name };
      } else {
        const name = `${HOST_SECRET_ENV_PREFIX}${provider.source.name}`;
        const value = Object.hasOwn(env, name) ? env[name] : undefined;
        if (value === undefined || value.trim().length === 0) missing.push(`provider ${id}: host-only variable ${name} is not set`);
        else ephemeral.set(id, value);
      }
    }
    let resolved: Readonly<Record<string, string>> = {};
    try {
      resolved = await resolveCredentials(refs, options);
    } catch (err: unknown) {
      if (err instanceof SecretResolutionError) missing.push(...err.issues.map((i) => `${i.credential}: ${i.message}`));
      else throw err;
    }
    if (missing.length > 0) throw new BrokerError("BROKER_NOT_CONFIGURED", `cannot resolve broker secrets: ${missing.join("; ")}`);
    const pick = (prefix: string): Map<string, string> =>
      new Map(Object.entries(resolved).filter(([k]) => k.startsWith(prefix)).map(([k, v]) => [k.slice(prefix.length), v]));
    for (const [id, value] of pick("ephemeral:")) ephemeral.set(id, value);
    return new CredentialBroker({
      providers,
      clientSecrets: pick("client:"),
      subjectTokens: pick("subject:"),
      ephemeralSecrets: ephemeral,
      ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.dynamicSecrets !== undefined ? { dynamicSecrets: options.dynamicSecrets } : {}),
    });
  }

  /** Value of an ephemeral_secret provider (for `credentials: { X: { from: broker } }`). */
  ephemeralSecret(provider: string): string | undefined {
    return this.#ephemeral.get(provider);
  }

  /** Number of cached tokens (for tests and status). */
  get cachedTokens(): number {
    return this.#cache.size;
  }

  /**
   * The credential for one authorized call. Throws BrokerError (the caller
   * denies the call): BROKER_UNKNOWN_PROVIDER, BROKER_SCOPE_DENIED,
   * BROKER_TAINTED_SESSION, BROKER_TOKEN_UNAVAILABLE, BROKER_NOT_CONFIGURED.
   */
  async acquire(binding: BrokerAuth, ctx: BrokerCallContext): Promise<BrokerGrant> {
    const provider = Object.hasOwn(this.#providers, binding.provider) ? this.#providers[binding.provider] : undefined;
    if (provider === undefined) throw new BrokerError("BROKER_UNKNOWN_PROVIDER", `unknown broker provider "${binding.provider}"`);

    const tainted = isTainted(ctx.session);
    if (tainted && !binding.allow_tainted_session && ctx.declassified !== true) {
      throw new BrokerError("BROKER_TAINTED_SESSION", `session is tainted by untrusted data; provider "${binding.provider}" credentials are withheld`);
    }

    if (provider.type === "ephemeral_secret") {
      if (binding.scopes.length > 0) throw new BrokerError("BROKER_SCOPE_DENIED", `ephemeral_secret provider "${binding.provider}" has no scopes`);
      const value = this.#ephemeral.get(binding.provider);
      if (value === undefined) throw new BrokerError("BROKER_NOT_CONFIGURED", `ephemeral secret of provider "${binding.provider}" is not available`);
      return { provider: binding.provider, kind: provider.type, credential: value, tokenHash: sha256Hex(value), scopes: [], minted: false, singleUse: false };
    }

    const scopes = attenuateScopes(binding.scopes, provider.allowed_scopes);
    const client = this.#clients.get(binding.provider);
    if (client === undefined) throw new BrokerError("BROKER_NOT_CONFIGURED", `provider "${binding.provider}" has no token client`);
    // A tainted session never shares or creates a cached token.
    const singleUse = binding.single_use || tainted;
    const grant = (entry: CacheEntry, minted: boolean): BrokerGrant => ({
      provider: binding.provider,
      kind: "oauth2",
      credential: entry.token.accessToken,
      tokenHash: entry.tokenHash,
      scopes: entry.token.scopes,
      ttlSeconds: entry.token.ttlSeconds,
      minted,
      singleUse,
    });

    if (singleUse) return grant(await this.#mint(binding.provider, client, scopes, ctx.signal), true);

    const key = cacheKey(binding.provider, scopes, ctx.subject ?? "");
    const cached = this.#cache.get(key);
    if (cached !== undefined) {
      if (this.#now() < cached.usableUntilMs) {
        cached.sessions.add(ctx.session);
        return grant(cached, false);
      }
      this.#cache.delete(key);
    }
    let pending = this.#inflight.get(key);
    let minted = false;
    if (pending === undefined) {
      minted = true;
      pending = this.#mint(binding.provider, client, scopes, ctx.signal).finally(() => this.#inflight.delete(key));
      this.#inflight.set(key, pending);
    }
    const entry = await pending;
    // The session may have been tainted while the token was being minted.
    if (isTainted(ctx.session) && !binding.allow_tainted_session && ctx.declassified !== true) {
      throw new BrokerError("BROKER_TAINTED_SESSION", `session became tainted while a "${binding.provider}" token was being obtained`);
    }
    if (minted) this.#cache.set(key, entry);
    entry.sessions.add(ctx.session);
    return grant(entry, minted);
  }

  async #mint(provider: string, client: OAuth2TokenClient, scopes: readonly string[], signal: AbortSignal | undefined): Promise<CacheEntry> {
    const token = await client.requestToken(scopes, signal);
    // Registered BEFORE anyone can use it: any echo is scrubbed from then on.
    this.dynamicSecrets.add(token.accessToken);
    const ttlMs = token.ttlSeconds * 1000;
    const margin = Math.min(MAX_SAFETY_MARGIN_MS, Math.floor(ttlMs / 10));
    return { provider, token, tokenHash: sha256Hex(token.accessToken), usableUntilMs: token.issuedAtMs + ttlMs - margin, sessions: new Set() };
  }

  /**
   * The session became untrusted: evict every cached token handed to it (they
   * can never be reused) and revoke them at the provider (best effort, async).
   */
  revokeSession(session: SessionTaint): RevokedToken[] {
    const revoked: RevokedToken[] = [];
    for (const [key, entry] of this.#cache) {
      if (!entry.sessions.has(session)) continue;
      this.#cache.delete(key);
      revoked.push({ provider: entry.provider, tokenHash: entry.tokenHash, scopes: entry.token.scopes });
      void this.#clients.get(entry.provider)?.revoke(entry.token.accessToken);
    }
    return revoked;
  }

  /** Drop every cached token (e.g. on shutdown or kill-switch). */
  clear(): void {
    this.#cache.clear();
  }
}

/** The broker binding of the rule that authorized a call, if any. */
export function brokerBindingForRule(policy: Pick<Policy, "rules">, ruleId: string): BrokerAuth | undefined {
  const rule = policy.rules.find((r) => r.id === ruleId);
  return rule !== undefined && rule.effect !== "deny" ? rule.broker_auth : undefined;
}

/** Does the policy need the broker or the vault at all? */
export function policyNeedsVault(policy: Policy): boolean {
  const refs: { from: string }[] = [];
  for (const server of Object.values(policy.servers)) if (server.transport === "stdio") refs.push(...Object.values(server.credentials));
  for (const provider of Object.values(policy.broker?.providers ?? {})) {
    if (provider.type === "oauth2") {
      if (provider.client_secret_ref !== undefined) refs.push(provider.client_secret_ref);
      if (provider.subject_token_ref !== undefined) refs.push(provider.subject_token_ref);
    } else refs.push(provider.source);
  }
  for (const peer of Object.values(policy.a2a?.peers ?? {})) refs.push(...Object.values(peer.headers));
  return refs.some((r) => r.from === "vault");
}

export { canonicalScopes };
