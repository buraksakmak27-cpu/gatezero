import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { attenuateScopes, BrokerError, CredentialBroker, type BrokerCallContext } from "../../src/broker/index.js";
import { SessionTaint } from "../../src/ifc/session.js";
import { BrokerAuthSchema, OAuth2ProviderSchema, parsePolicy, type BrokerAuth, type BrokerProvider } from "../../src/policy/index.js";
import { buildDownstreamEnv } from "../../src/proxy/env.js";
import { sha256Hex } from "../../src/utils/canonical.js";
import { startMockOAuthServer, type MockOAuthServer } from "../fixtures/mock-oauth-server.js";

const CLIENT_SECRET = "client-secret-value-0123456789";
const SUBJECT_TOKEN = "subject-token-value-abcdefghij";

let oauth: MockOAuthServer;
beforeEach(async () => {
  oauth = await startMockOAuthServer();
});
afterEach(async () => {
  await oauth.close();
});

const provider = (overrides: Record<string, unknown> = {}): BrokerProvider =>
  OAuth2ProviderSchema.parse({
    type: "oauth2",
    token_url: oauth.tokenUrl,
    revocation_url: oauth.revokeUrl,
    client_id: "gatezero-client",
    grant_type: "client_credentials",
    allowed_scopes: ["repo:read", "repo:write", "issues:read"],
    allow_insecure_localhost: true,
    ...overrides,
  });

const binding = (overrides: Partial<BrokerAuth> = {}): BrokerAuth => BrokerAuthSchema.parse({ provider: "gh", scopes: ["repo:read"], inject_as: "arg", ...overrides });

function makeBroker(p: BrokerProvider = provider(), now?: () => number): CredentialBroker {
  return new CredentialBroker({
    providers: { gh: p },
    clientSecrets: new Map([["gh", CLIENT_SECRET]]),
    subjectTokens: new Map([["gh", SUBJECT_TOKEN]]),
    ...(now !== undefined ? { now } : {}),
  });
}

const ctx = (session = new SessionTaint(), extra: Partial<BrokerCallContext> = {}): BrokerCallContext => ({ session, subject: "alice", ...extra });
const tokenRequests = () => oauth.requests.filter((r) => r.path === "/token");
const taint = (s: SessionTaint) => s.taint({ tool: "read_email", server: "mail", requestId: "r1", labels: ["external-email"], timestamp: new Date(0).toISOString() });

describe("OAuth 2.1 grants", () => {
  it("client_credentials: Basic client auth, canonical scope, registered for scrubbing, fingerprint only", async () => {
    const broker = makeBroker();
    const grant = await broker.acquire(binding({ scopes: ["repo:read", "issues:read", "repo:read"] }), ctx());
    const [req] = tokenRequests();
    expect(req?.form).toEqual({ grant_type: "client_credentials", scope: "issues:read repo:read" });
    expect(req?.authorization).toBe(`Basic ${Buffer.from(`gatezero-client:${CLIENT_SECRET}`).toString("base64")}`);
    expect(grant).toMatchObject({ provider: "gh", kind: "oauth2", scopes: ["issues:read", "repo:read"], minted: true, singleUse: false, ttlSeconds: 300 });
    expect(grant.credential).toBe(oauth.issued[0]);
    expect(grant.tokenHash).toBe(sha256Hex(grant.credential));
    expect(broker.dynamicSecrets.text(`echo ${grant.credential}`)).toBe("echo [REDACTED:broker_token]");
    expect(broker.dynamicSecrets.text(CLIENT_SECRET)).toBe("[REDACTED:broker_token]");
  });

  it("public client: client_id in the body, no Authorization header", async () => {
    const broker = new CredentialBroker({ providers: { gh: provider() } });
    await broker.acquire(binding(), ctx());
    expect(tokenRequests()[0]?.form["client_id"]).toBe("gatezero-client");
    expect(tokenRequests()[0]?.authorization).toBeUndefined();
  });

  it("RFC 8693 token exchange sends the subject token, audience and resource", async () => {
    const broker = makeBroker(
      provider({ grant_type: "token_exchange", subject_token_ref: { from: "env", key: "X" }, audience: "api.example.com", resource: "https://api.example.com/" }),
    );
    await broker.acquire(binding(), ctx());
    expect(tokenRequests()[0]?.form).toEqual({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: SUBJECT_TOKEN,
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      audience: "api.example.com",
      resource: "https://api.example.com/",
      scope: "repo:read",
    });
  });
});

describe("scope attenuation (BROKER_SCOPE_DENIED)", () => {
  it("refuses escalation before any request is sent", async () => {
    const broker = makeBroker();
    await expect(broker.acquire(binding({ scopes: ["repo:read", "admin:org"] }), ctx())).rejects.toMatchObject({ code: "BROKER_SCOPE_DENIED" });
    await expect(broker.acquire(binding({ scopes: [] }), ctx())).rejects.toMatchObject({ code: "BROKER_SCOPE_DENIED" });
    expect(tokenRequests()).toHaveLength(0);
    expect(() => attenuateScopes(["a", "b"], ["a"])).toThrow(BrokerError);
    expect(attenuateScopes(["b", "a", "a"], ["a", "b", "c"])).toEqual(["a", "b"]);
  });

  it("discards (and revokes) a token whose granted scope exceeds the request", async () => {
    oauth.behavior = { expiresIn: 300, grantScope: "repo:read repo:write" };
    const broker = makeBroker();
    await expect(broker.acquire(binding(), ctx())).rejects.toMatchObject({ code: "BROKER_SCOPE_DENIED" });
    expect(broker.cachedTokens).toBe(0);
    await new Promise((r) => setTimeout(r, 50));
    expect(oauth.revoked).toEqual([oauth.issued[0]]);
  });

  it("accepts a narrower grant and reports what was granted", async () => {
    oauth.behavior = { expiresIn: 300, grantScope: "repo:read" };
    const grant = await makeBroker().acquire(binding({ scopes: ["repo:read", "issues:read"] }), ctx());
    expect(grant.scopes).toEqual(["repo:read"]);
  });

  it("maps an invalid_scope error to BROKER_SCOPE_DENIED without relaying the server's text", async () => {
    oauth.behavior = { fail: { status: 400, error: "invalid_scope" } };
    const err = await makeBroker().acquire(binding(), ctx()).catch((e: unknown) => e);
    expect(err).toMatchObject({ code: "BROKER_SCOPE_DENIED" });
    expect(String(err)).not.toMatch(/details that must not be relayed/);
  });
});

describe("TTL cache, single_use and single-flight", () => {
  it("reuses a cached token until max_ttl minus the safety margin, then mints a new one", async () => {
    let now = 1_000_000;
    const broker = makeBroker(provider({ max_ttl_seconds: 100 }), () => now);
    const first = await broker.acquire(binding(), ctx());
    expect(first.ttlSeconds).toBe(100); // capped: the server said 3600
    const second = await broker.acquire(binding(), ctx());
    expect(second).toMatchObject({ minted: false, credential: first.credential });
    now += 89_000; // margin = 10 s
    expect((await broker.acquire(binding(), ctx())).minted).toBe(false);
    now += 2_000;
    const third = await broker.acquire(binding(), ctx());
    expect(third.minted).toBe(true);
    expect(third.credential).not.toBe(first.credential);
    expect(tokenRequests()).toHaveLength(2);
  });

  it("uses the server's shorter expires_in", async () => {
    oauth.behavior = { expiresIn: 42 };
    expect((await makeBroker().acquire(binding(), ctx())).ttlSeconds).toBe(42);
    oauth.behavior = { expiresIn: 0 };
    await expect(makeBroker().acquire(binding(), ctx())).rejects.toMatchObject({ code: "BROKER_TOKEN_UNAVAILABLE" });
  });

  it("keys the cache by provider, canonical scopes and subject", async () => {
    const broker = makeBroker();
    const a = await broker.acquire(binding({ scopes: ["repo:read", "issues:read"] }), ctx());
    expect((await broker.acquire(binding({ scopes: ["issues:read", "repo:read"] }), ctx())).credential).toBe(a.credential);
    expect((await broker.acquire(binding({ scopes: ["issues:read", "repo:read"] }), ctx(new SessionTaint(), { subject: "bob" }))).credential).not.toBe(a.credential);
    expect((await broker.acquire(binding({ scopes: ["repo:read"] }), ctx())).credential).not.toBe(a.credential);
    expect(tokenRequests()).toHaveLength(3);
  });

  it("single_use never reuses or caches a token", async () => {
    const broker = makeBroker();
    const a = await broker.acquire(binding({ single_use: true }), ctx());
    const b = await broker.acquire(binding({ single_use: true }), ctx());
    expect(a.credential).not.toBe(b.credential);
    expect(a.singleUse).toBe(true);
    expect(broker.cachedTokens).toBe(0);
  });

  it("concurrent requests for the same key share one token request", async () => {
    oauth.behavior = { expiresIn: 300, delayMs: 50 };
    const broker = makeBroker();
    const grants = await Promise.all(Array.from({ length: 10 }, () => broker.acquire(binding(), ctx())));
    expect(new Set(grants.map((g) => g.credential)).size).toBe(1);
    expect(tokenRequests()).toHaveLength(1);
  });
});

describe("session taint (BROKER_TAINTED_SESSION)", () => {
  it("a tainted session cannot obtain credentials, not even a cached one", async () => {
    const broker = makeBroker();
    const session = new SessionTaint();
    await broker.acquire(binding(), ctx(session));
    taint(session);
    await expect(broker.acquire(binding(), ctx(session))).rejects.toMatchObject({ code: "BROKER_TAINTED_SESSION" });
    expect(tokenRequests()).toHaveLength(1);
  });

  it("revokeSession evicts the session's cached tokens and revokes them at the provider", async () => {
    const broker = makeBroker();
    const session = new SessionTaint();
    const other = new SessionTaint();
    const grant = await broker.acquire(binding(), ctx(session));
    const unrelated = await broker.acquire(binding({ scopes: ["issues:read"] }), ctx(other));
    taint(session);
    const revoked = broker.revokeSession(session);
    expect(revoked).toEqual([{ provider: "gh", tokenHash: grant.tokenHash, scopes: ["repo:read"] }]);
    expect(broker.cachedTokens).toBe(1);
    await new Promise((r) => setTimeout(r, 50));
    expect(oauth.revoked).toEqual([grant.credential]);
    // A trusted session gets a NEW token; the revoked one is never handed out again.
    const fresh = await broker.acquire(binding(), ctx(new SessionTaint()));
    expect(fresh.credential).not.toBe(grant.credential);
    expect((await broker.acquire(binding({ scopes: ["issues:read"] }), ctx(other))).credential).toBe(unrelated.credential);
  });

  it("allow_tainted_session / a declassified call mint single-use tokens that are never cached", async () => {
    const broker = makeBroker();
    const session = new SessionTaint();
    taint(session);
    const a = await broker.acquire(binding({ allow_tainted_session: true }), ctx(session));
    const b = await broker.acquire(binding(), ctx(session, { declassified: true }));
    expect(a.singleUse && b.singleUse).toBe(true);
    expect(a.credential).not.toBe(b.credential);
    expect(broker.cachedTokens).toBe(0);
  });
});

describe("failures are BROKER_TOKEN_UNAVAILABLE (fail-closed)", () => {
  it.each<[string, Parameters<typeof Object.assign>[1]]>([
    ["HTTP 500", { fail: { status: 500 } }],
    ["a non-JSON body", { garbage: true }],
    ["a non-bearer token_type", { tokenType: "mac", expiresIn: 300 }],
  ])("%s", async (_name, behavior) => {
    oauth.behavior = behavior;
    await expect(makeBroker().acquire(binding(), ctx())).rejects.toMatchObject({ code: "BROKER_TOKEN_UNAVAILABLE" });
  });

  it("a timeout", async () => {
    oauth.behavior = { expiresIn: 300, delayMs: 500 };
    const broker = new CredentialBroker({ providers: { gh: provider() }, timeoutMs: 100 });
    await expect(broker.acquire(binding(), ctx())).rejects.toMatchObject({ code: "BROKER_TOKEN_UNAVAILABLE" });
  });

  it("an unreachable endpoint and an unknown provider", async () => {
    const broker = new CredentialBroker({ providers: { gh: provider({ token_url: "http://127.0.0.1:1/token" }) } });
    await expect(broker.acquire(binding(), ctx())).rejects.toMatchObject({ code: "BROKER_TOKEN_UNAVAILABLE" });
    await expect(broker.acquire(binding({ provider: "nope" }), ctx())).rejects.toMatchObject({ code: "BROKER_UNKNOWN_PROVIDER" });
  });
});

describe("CredentialBroker.fromPolicy", () => {
  it("resolves client secrets and ephemeral host secrets; fails closed when missing", async () => {
    const policy = {
      broker: {
        providers: {
          gh: provider({ client_secret_ref: { from: "env", key: "GH_CLIENT_SECRET" } }),
          stripe: { type: "ephemeral_secret" as const, source: { from: "host_env" as const, name: "STRIPE" } },
        },
      },
    };
    const broker = await CredentialBroker.fromPolicy(policy, { env: { GH_CLIENT_SECRET: CLIENT_SECRET, GATEZERO_SECRET_STRIPE: "sk_live_ephemeral_123456789" } });
    expect(broker.ephemeralSecret("stripe")).toBe("sk_live_ephemeral_123456789");
    const grant = await broker.acquire(BrokerAuthSchema.parse({ provider: "stripe", inject_as: "arg" }), ctx());
    expect(grant).toMatchObject({ kind: "ephemeral_secret", credential: "sk_live_ephemeral_123456789", scopes: [] });
    await expect(CredentialBroker.fromPolicy(policy, { env: {} })).rejects.toThrow(/GH_CLIENT_SECRET.*|GATEZERO_SECRET_STRIPE/);
  });
});

describe("policy schema", () => {
  const base = (providerYaml: string, rule: string, server = "    command: node") => `version: 1
name: broker
default: deny
broker:
  providers:
${providerYaml}
servers:
  s:
${server}
rules:
${rule}
`;
  const gh = `    gh:
      type: oauth2
      token_url: https://auth.example.com/token
      client_id: c
      client_secret_ref: { from: vault, name: gh-client }
      grant_type: client_credentials
      allowed_scopes: [repo:read, repo:write]`;
  const rule = (b: string) => `  - { id: r, effect: allow, server: s, tools: [t], reason: ok, broker_auth: ${b} }`;

  it("accepts a valid binding", () => {
    expect(parsePolicy(base(gh, rule("{ provider: gh, scopes: [repo:read], inject_as: arg }"))).ok).toBe(true);
  });

  it.each([
    ["scope escalation (BROKER_SCOPE_DENIED)", base(gh, rule("{ provider: gh, scopes: [admin], inject_as: arg }")), /BROKER_SCOPE_DENIED/],
    ["unknown provider", base(gh, rule("{ provider: nope, scopes: [repo:read], inject_as: arg }")), /Unknown broker provider/],
    ["header injection on a stdio server", base(gh, rule("{ provider: gh, scopes: [repo:read], inject_as: header }")), /transport: http/],
    ["env injection of an oauth2 token", base(gh, rule("{ provider: gh, scopes: [repo:read], inject_as: env }")), /inject_as/],
    ["plain http token_url", base(gh.replace("https://auth.example.com", "http://auth.example.com"), rule("{ provider: gh, scopes: [repo:read], inject_as: arg }")), /https/],
    ["http loopback without allow_insecure_localhost", base(gh.replace("https://auth.example.com", "http://127.0.0.1:9"), rule("{ provider: gh, scopes: [repo:read], inject_as: arg }")), /allow_insecure_localhost/],
    ["an inline client secret", base(`${gh}\n      client_secret: abc`, rule("{ provider: gh, scopes: [repo:read], inject_as: arg }")), /client_secret/],
    ["a GATEZERO_* downstream env var", base(gh, rule("{ provider: gh, scopes: [repo:read], inject_as: arg }"), "    command: node\n    credentials: { GATEZERO_SECRET_X: { from: env, key: X } }"), /GATEZERO_SECRET_X/],
    ["an oauth2 provider as a process credential", base(gh, rule("{ provider: gh, scopes: [repo:read], inject_as: arg }"), "    command: node\n    credentials: { TOKEN: { from: broker, provider: gh } }"), /ephemeral_secret/],
  ])("rejects %s", (_name, yaml, message) => {
    const result = parsePolicy(yaml);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.message).toMatch(message);
  });

  it("allows http loopback with allow_insecure_localhost and an ephemeral process credential", () => {
    const providers = `${gh.replace("https://auth.example.com", "http://127.0.0.1:9")}\n      allow_insecure_localhost: true\n    stripe:\n      type: ephemeral_secret\n      source: { from: host_env, name: STRIPE }`;
    const yaml = base(providers, rule("{ provider: gh, scopes: [repo:read], inject_as: arg }"), "    command: node\n    credentials: { STRIPE_KEY: { from: broker, provider: stripe } }");
    expect(parsePolicy(yaml).ok).toBe(true);
  });
});

describe("zero standing env", () => {
  it("buildDownstreamEnv strips every GATEZERO_* variable", () => {
    const env = buildDownstreamEnv({ API_TOKEN: "x", GATEZERO_SNEAKY: "y" }, { PATH: "/bin", GATEZERO_SECRET_STRIPE: "s", GATEZERO_VAULT_PASSPHRASE: "p", gatezero_secret_lower: "l" });
    expect(env).toEqual({ PATH: "/bin", API_TOKEN: "x" });
  });
});
