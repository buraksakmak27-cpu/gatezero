import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  RegistryDocumentSchema,
  TrustRegistry,
  TrustRegistryError,
  WELL_KNOWN_PATH,
  checkDiscoveryUrl,
  createRegistryDocument,
  fetchJson,
  isAllowedDiscoveryAddress,
} from "../../src/verify/index.js";
import { NOW, PLANNER, ROOT } from "../delegation/helpers.js";

const DOMAIN = "acme.example";
const doc = (overrides: { revokedTokenIds?: string[]; issuerDomain?: string } = {}) =>
  createRegistryDocument({ issuerDomain: overrides.issuerDomain ?? DOMAIN, keys: [{ publicKeyPem: ROOT.publicKeyPem }], now: NOW, ...overrides });

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
});

async function serve(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

const json = (body: unknown, type = "application/json") => (_req: IncomingMessage, res: ServerResponse) => {
  res.writeHead(200, { "content-type": type });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
};

const LIMITS = { timeoutMs: 2000, maxDocumentBytes: 64 * 1024, allowInsecureLoopback: true };

describe("discovery document schema", () => {
  it("accepts a well-formed document (keyIds computed by createRegistryDocument)", () => {
    const d = doc({ revokedTokenIds: ["a".repeat(32)] });
    expect(d).toMatchObject({ registryVersion: "1.0", issuerDomain: DOMAIN, keys: [{ keyId: ROOT.keyId, status: "active" }] });
    expect(RegistryDocumentSchema.safeParse(d).success).toBe(true);
  });

  it.each<[string, (d: Record<string, unknown>) => unknown]>([
    ["a keyId that does not match the key", (d) => ({ ...d, keys: [{ ...(d["keys"] as object[])[0], keyId: PLANNER.keyId }] })],
    ["an active key with revokedAt", (d) => ({ ...d, keys: [{ ...(d["keys"] as object[])[0], revokedAt: NOW.toISOString() }] })],
    ["duplicate keys", (d) => ({ ...d, keys: [...(d["keys"] as object[]), ...(d["keys"] as object[])] })],
    ["a private key", (d) => ({ ...d, keys: [{ ...(d["keys"] as object[])[0], publicKeyPem: "-----BEGIN PRIVATE KEY-----" }] })],
    ["no keys", (d) => ({ ...d, keys: [] })],
    ["malformed revoked token ids", (d) => ({ ...d, revokedTokenIds: ["xyz"] })],
    ["unknown fields", (d) => ({ ...d, trustEveryone: true })],
    ["another protocol version", (d) => ({ ...d, registryVersion: "2.0" })],
    ["an IP-literal issuer", (d) => ({ ...d, issuerDomain: "10.0.0.1" })],
  ])("rejects %s", (_name, mutate) => {
    expect(RegistryDocumentSchema.safeParse(mutate(doc() as unknown as Record<string, unknown>)).success).toBe(false);
  });

  it("pin() throws on an invalid document", () => {
    expect(() => new TrustRegistry({ pinned: [{ registryVersion: "1.0" }] })).toThrow(TrustRegistryError);
  });
});

describe("TrustRegistry", () => {
  it("pinned issuers resolve offline; unknown issuers are refused (no discovery configured)", async () => {
    const registry = new TrustRegistry({ pinned: [doc({ revokedTokenIds: ["b".repeat(32)] })] });
    const ok = await registry.resolve(DOMAIN);
    expect(ok.ok && ok.issuer).toMatchObject({ source: "pinned", issuerDomain: DOMAIN });
    if (ok.ok) {
      expect(ok.issuer.activeKeys.map((k) => k.keyId)).toEqual([ROOT.keyId]);
      expect(ok.issuer.revokedTokenIds.has("b".repeat(32))).toBe(true);
    }
    expect(await registry.resolve("evil.example")).toMatchObject({ ok: false, code: "UNKNOWN_ISSUER" });
  });

  it("revoked keys are not active keys", async () => {
    const registry = new TrustRegistry({
      pinned: [createRegistryDocument({ issuerDomain: DOMAIN, keys: [{ publicKeyPem: ROOT.publicKeyPem, status: "revoked" }, { publicKeyPem: PLANNER.publicKeyPem }] })],
    });
    const r = await registry.resolve(DOMAIN);
    expect(r.ok && r.issuer.activeKeys.map((k) => k.keyId)).toEqual([PLANNER.keyId]);
    expect(r.ok && [...r.issuer.revokedKeyIds]).toEqual([ROOT.keyId]);
  });

  it("discovers over HTTP(S), caches for the TTL, refetches after it (revocation propagates)", async () => {
    let current = doc();
    let hits = 0;
    const base = await serve((req, res) => {
      hits++;
      expect(req.url).toBe(WELL_KNOWN_PATH);
      json(current)(req, res);
    });
    let t = 0;
    const registry = new TrustRegistry({
      now: () => t,
      discovery: { issuers: [DOMAIN], urlOverrides: { [DOMAIN]: `${base}${WELL_KNOWN_PATH}` }, cacheTtlSeconds: 60, allowInsecureLoopback: true },
    });
    const [a, b] = await Promise.all([registry.resolve(DOMAIN), registry.resolve(DOMAIN)]);
    expect(a.ok && a.issuer.source).toBe("discovered");
    expect(b.ok).toBe(true);
    expect(hits).toBe(1); // concurrent lookups share one fetch

    current = doc({ revokedTokenIds: ["c".repeat(32)] });
    t = 59_000;
    const cached = await registry.resolve(DOMAIN);
    expect(cached.ok && cached.issuer.revokedTokenIds.size).toBe(0);
    t = 60_000;
    const fresh = await registry.resolve(DOMAIN);
    expect(fresh.ok && fresh.issuer.revokedTokenIds.has("c".repeat(32))).toBe(true);
    expect(hits).toBe(2);
  });

  it("never falls back to a stale document when a refresh fails (fail-closed)", async () => {
    let up = true;
    const base = await serve((req, res) => (up ? json(doc())(req, res) : res.writeHead(500).end()));
    let t = 0;
    const registry = new TrustRegistry({
      now: () => t,
      discovery: { issuers: [DOMAIN], urlOverrides: { [DOMAIN]: `${base}${WELL_KNOWN_PATH}` }, cacheTtlSeconds: 10, allowInsecureLoopback: true },
    });
    expect((await registry.resolve(DOMAIN)).ok).toBe(true);
    up = false;
    t = 11_000;
    expect(await registry.resolve(DOMAIN)).toMatchObject({ ok: false, code: "ISSUER_UNAVAILABLE", reason: expect.stringMatching(/HTTP 500/) });
  });

  it("refuses a document published for another domain", async () => {
    const base = await serve(json(doc({ issuerDomain: "other.example" })));
    const registry = new TrustRegistry({ discovery: { issuers: [DOMAIN], urlOverrides: { [DOMAIN]: base }, allowInsecureLoopback: true } });
    expect(await registry.resolve(DOMAIN)).toMatchObject({ ok: false, code: "ISSUER_UNAVAILABLE", reason: expect.stringMatching(/for other\.example/) });
  });

  it("only allowlisted issuers are discovered unless issuers is '*'", async () => {
    const registry = new TrustRegistry({ discovery: { issuers: [DOMAIN] } });
    expect(await registry.resolve("random.example")).toMatchObject({ ok: false, code: "UNKNOWN_ISSUER" });
  });
});

describe("SSRF guard on /.well-known/gatezero-keys.json discovery", () => {
  it.each([
    ["127.0.0.1", false], ["10.1.2.3", false], ["172.16.0.1", false], ["192.168.1.1", false], ["169.254.169.254", false], ["100.64.0.1", false],
    ["0.0.0.0", false], ["224.0.0.1", false], ["::1", false], ["::", false], ["fd00::1", false], ["fe80::1", false], ["::ffff:127.0.0.1", false],
    ["::ffff:10.0.0.1", false], ["64:ff9b::a00:1", false], ["2002:7f00:1::", false], ["not-an-ip", false],
    ["8.8.8.8", true], ["1.1.1.1", true], ["2606:4700:4700::1111", true],
  ])("%s allowed=%s", (address, allowed) => {
    expect(isAllowedDiscoveryAddress(address)).toBe(allowed);
  });

  it("allowInsecureLoopback opens loopback only, never other private ranges", () => {
    expect(isAllowedDiscoveryAddress("127.0.0.1", true)).toBe(true);
    expect(isAllowedDiscoveryAddress("::1", true)).toBe(true);
    expect(isAllowedDiscoveryAddress("10.0.0.1", true)).toBe(false);
    expect(isAllowedDiscoveryAddress("169.254.169.254", true)).toBe(false);
  });

  it("plaintext http:// is rejected (always for non-loopback; for loopback unless the dev flag is set)", async () => {
    expect(checkDiscoveryUrl("http://acme.example/.well-known/gatezero-keys.json", false)).toMatch(/https/);
    expect(checkDiscoveryUrl("http://acme.example/.well-known/gatezero-keys.json", true)).toMatch(/https/);
    expect(checkDiscoveryUrl("http://127.0.0.1:1/x", false)).toMatch(/https/);
    expect(checkDiscoveryUrl("https://u:p@acme.example/x", false)).toMatch(/credentials/);
    expect(checkDiscoveryUrl("file:///etc/passwd", true)).toMatch(/https/);
    await expect(fetchJson("http://acme.example/x", { ...LIMITS, allowInsecureLoopback: false })).rejects.toThrow(/https/);
    expect(() => new TrustRegistry({ discovery: { issuers: [DOMAIN], urlOverrides: { [DOMAIN]: "http://10.0.0.1/keys.json" }, allowInsecureLoopback: true } })).toThrow(
      TrustRegistryError,
    );
  });

  it("https:// to private / loopback / metadata IPs is refused before connecting", async () => {
    for (const url of ["https://127.0.0.1/x", "https://169.254.169.254/latest", "https://[::1]/x", "https://10.0.0.1/x"]) {
      await expect(fetchJson(url, { ...LIMITS, allowInsecureLoopback: false })).rejects.toThrow(/private, loopback or reserved/);
    }
  });

  it("a hostname that RESOLVES to loopback is refused at connect time (DNS-rebinding safe lookup hook)", async () => {
    await expect(fetchJson("https://localhost:1/x", { ...LIMITS, allowInsecureLoopback: false })).rejects.toThrow(/private, loopback or reserved/);
  });

  it("redirects are not followed; non-JSON content types, oversized and invalid documents are refused", async () => {
    const redirect = await serve((_req, res) => res.writeHead(302, { location: "http://169.254.169.254/" }).end());
    await expect(fetchJson(redirect, LIMITS)).rejects.toThrow(/redirects are not followed/);
    const html = await serve(json("<html/>", "text/html"));
    await expect(fetchJson(html, LIMITS)).rejects.toThrow(/application\/json/);
    const huge = await serve(json(JSON.stringify({ pad: "x".repeat(70_000) })));
    await expect(fetchJson(huge, LIMITS)).rejects.toThrow(/exceeds/);
    const chunked = await serve((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      for (let i = 0; i < 80; i++) res.write("x".repeat(1024));
      res.end();
    });
    await expect(fetchJson(chunked, LIMITS)).rejects.toThrow(/exceeds/);
    const broken = await serve(json("{nope"));
    await expect(fetchJson(broken, LIMITS)).rejects.toThrow(/not valid JSON/);
  });

  it("times out slow servers", async () => {
    const slow = await serve(() => undefined);
    await expect(fetchJson(slow, { ...LIMITS, timeoutMs: 200 })).rejects.toThrow(/timed out/);
  });
});
