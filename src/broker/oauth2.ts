/**
 * OAuth 2.1 token client for the credential broker.
 *
 * Grants: `client_credentials` and RFC 8693 token exchange
 * (`urn:ietf:params:oauth:grant-type:token-exchange`). Confidential clients
 * authenticate with HTTP Basic (client_secret_basic); public clients send
 * `client_id` in the body.
 *
 * Fail-closed rules:
 * - scopes are attenuated BEFORE any request: a scope outside the provider's
 *   allowed_scopes is BROKER_SCOPE_DENIED and nothing is sent;
 * - a server that grants MORE than was requested is BROKER_SCOPE_DENIED (the
 *   token is discarded and never used);
 * - lifetime = min(expires_in, max_ttl_seconds);
 * - no redirects, bounded response size, timeout; any other failure is
 *   BROKER_TOKEN_UNAVAILABLE. Error messages never contain the token, the
 *   client secret or the response body (only a validated OAuth `error` code).
 */
import { z } from "zod";
import { TOKEN_EXCHANGE_GRANT, type OAuth2Provider } from "../policy/schema.js";

export type BrokerErrorCode =
  | "BROKER_SCOPE_DENIED"
  | "BROKER_TAINTED_SESSION"
  | "BROKER_TOKEN_UNAVAILABLE"
  | "BROKER_UNKNOWN_PROVIDER"
  | "BROKER_NOT_CONFIGURED";

export class BrokerError extends Error {
  override readonly name = "BrokerError";
  constructor(
    readonly code: BrokerErrorCode,
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}

export type FetchFn = (input: string, init: RequestInit) => Promise<Response>;

export const DEFAULT_TOKEN_TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 64 * 1024;
const OAUTH_ERROR_CODE = /^[\x20\x21\x23-\x5B\x5D-\x7E]{1,64}$/;

/** Sorted, de-duplicated scopes: the canonical form used for requests and cache keys. */
export function canonicalScopes(scopes: readonly string[]): string[] {
  return [...new Set(scopes)].sort();
}

/**
 * Scope attenuation: the requested scopes, if (and only if) they are a
 * non-empty subset of `allowed`. Otherwise BROKER_SCOPE_DENIED.
 */
export function attenuateScopes(requested: readonly string[], allowed: readonly string[]): string[] {
  const wanted = canonicalScopes(requested);
  if (wanted.length === 0) throw new BrokerError("BROKER_SCOPE_DENIED", "no scopes requested");
  const allow = new Set(allowed);
  const excess = wanted.filter((s) => !allow.has(s));
  if (excess.length > 0) throw new BrokerError("BROKER_SCOPE_DENIED", `requested scopes ${excess.join(", ")} exceed allowed_scopes`);
  return wanted;
}

const TokenResponseSchema = z.object({
  access_token: z.string().min(8).max(16_384).regex(/^[\x21-\x7E]+$/, "token must be printable ASCII"),
  token_type: z.string().min(1).max(64),
  expires_in: z.number().finite().optional(),
  scope: z.string().max(8192).optional(),
  issued_token_type: z.string().max(256).optional(),
});

export interface MintedToken {
  readonly accessToken: string;
  /** Scopes actually granted (subset of the requested ones). */
  readonly scopes: readonly string[];
  /** Lifetime GateZero will use the token for (seconds, capped by max_ttl_seconds). */
  readonly ttlSeconds: number;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}

export interface OAuth2ClientOptions {
  readonly providerId: string;
  readonly config: OAuth2Provider;
  readonly clientSecret?: string | undefined;
  readonly subjectToken?: string | undefined;
  readonly fetch?: FetchFn | undefined;
  readonly timeoutMs?: number | undefined;
  readonly now?: (() => number) | undefined;
}

async function readBounded(res: Response): Promise<string> {
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > MAX_RESPONSE_BYTES) throw new Error("response too large");
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > MAX_RESPONSE_BYTES) throw new Error("response too large");
  return buf.toString("utf8");
}

export class OAuth2TokenClient {
  readonly #o: OAuth2ClientOptions;
  readonly #fetch: FetchFn;
  readonly #now: () => number;

  constructor(options: OAuth2ClientOptions) {
    this.#o = options;
    this.#fetch = options.fetch ?? ((input, init) => fetch(input, init));
    this.#now = options.now ?? Date.now;
  }

  get providerId(): string {
    return this.#o.providerId;
  }

  #clientAuth(body: URLSearchParams): Record<string, string> {
    const { config, clientSecret } = this.#o;
    if (clientSecret === undefined) {
      body.set("client_id", config.client_id);
      return {};
    }
    // RFC 6749 2.3.1: form-urlencode id and secret, then Basic.
    const basic = Buffer.from(`${encodeURIComponent(config.client_id)}:${encodeURIComponent(clientSecret)}`, "utf8").toString("base64");
    return { Authorization: `Basic ${basic}` };
  }

  async #post(url: string, body: URLSearchParams, signal: AbortSignal | undefined): Promise<Response> {
    const timeout = AbortSignal.timeout(this.#o.timeoutMs ?? DEFAULT_TOKEN_TIMEOUT_MS);
    return this.#fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json", ...this.#clientAuth(body) },
      body: body.toString(),
      redirect: "error",
      credentials: "omit",
      signal: signal !== undefined ? AbortSignal.any([signal, timeout]) : timeout,
    });
  }

  /** Request a token for exactly `scopes` (already attenuated by the caller). */
  async requestToken(scopes: readonly string[], signal?: AbortSignal): Promise<MintedToken> {
    const { config, providerId } = this.#o;
    const requested = canonicalScopes(scopes);
    attenuateScopes(requested, config.allowed_scopes);

    const body = new URLSearchParams();
    if (config.grant_type === "client_credentials") {
      body.set("grant_type", "client_credentials");
    } else {
      if (this.#o.subjectToken === undefined) throw new BrokerError("BROKER_NOT_CONFIGURED", `provider "${providerId}" has no subject token for token exchange`);
      body.set("grant_type", TOKEN_EXCHANGE_GRANT);
      body.set("subject_token", this.#o.subjectToken);
      body.set("subject_token_type", config.subject_token_type);
      if (config.audience !== undefined) body.set("audience", config.audience);
      if (config.resource !== undefined) body.set("resource", config.resource);
    }
    body.set("scope", requested.join(" "));

    const issuedAtMs = this.#now();
    let res: Response;
    let text: string;
    try {
      res = await this.#post(config.token_url, body, signal);
      text = await readBounded(res);
    } catch (err: unknown) {
      const reason = err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError") ? "timed out or was cancelled" : "request failed";
      throw new BrokerError("BROKER_TOKEN_UNAVAILABLE", `token endpoint of "${providerId}" ${reason}`);
    }

    let json: unknown;
    try {
      json = JSON.parse(text) as unknown;
    } catch {
      json = undefined;
    }
    if (!res.ok) {
      const code = typeof json === "object" && json !== null ? (json as { error?: unknown }).error : undefined;
      const oauthError = typeof code === "string" && OAUTH_ERROR_CODE.test(code) ? code : undefined;
      const message = `token endpoint of "${providerId}" returned HTTP ${res.status}${oauthError !== undefined ? ` (${oauthError})` : ""}`;
      throw new BrokerError(oauthError === "invalid_scope" ? "BROKER_SCOPE_DENIED" : "BROKER_TOKEN_UNAVAILABLE", message);
    }
    const parsed = TokenResponseSchema.safeParse(json);
    if (!parsed.success) throw new BrokerError("BROKER_TOKEN_UNAVAILABLE", `token endpoint of "${providerId}" returned an invalid token response`);
    const token = parsed.data;
    if (token.token_type.toLowerCase() !== "bearer") {
      throw new BrokerError("BROKER_TOKEN_UNAVAILABLE", `token endpoint of "${providerId}" returned unsupported token_type`);
    }

    // RFC 6749 5.1: an omitted scope means the requested scope was granted.
    const granted = token.scope !== undefined ? canonicalScopes(token.scope.split(" ").filter((s) => s.length > 0)) : requested;
    const req = new Set(requested);
    const escalated = granted.filter((s) => !req.has(s));
    if (escalated.length > 0) {
      void this.revoke(token.access_token);
      throw new BrokerError("BROKER_SCOPE_DENIED", `token endpoint of "${providerId}" granted scopes beyond the request (${escalated.join(", ")}); token discarded`);
    }
    if (granted.length === 0) throw new BrokerError("BROKER_SCOPE_DENIED", `token endpoint of "${providerId}" granted no scopes`);

    const serverTtl = token.expires_in ?? config.max_ttl_seconds;
    if (!(serverTtl > 0)) throw new BrokerError("BROKER_TOKEN_UNAVAILABLE", `token endpoint of "${providerId}" returned an already-expired token`);
    const ttlSeconds = Math.max(1, Math.min(Math.floor(serverTtl), config.max_ttl_seconds));
    return { accessToken: token.access_token, scopes: granted, ttlSeconds, issuedAtMs, expiresAtMs: issuedAtMs + ttlSeconds * 1000 };
  }

  /** RFC 7009 revocation (best effort; never throws). No-op without revocation_url. */
  async revoke(token: string): Promise<boolean> {
    const url = this.#o.config.revocation_url;
    if (url === undefined) return false;
    try {
      const body = new URLSearchParams({ token, token_type_hint: "access_token" });
      const res = await this.#post(url, body, undefined);
      await res.arrayBuffer().catch(() => undefined);
      return res.ok;
    } catch {
      return false;
    }
  }
}
