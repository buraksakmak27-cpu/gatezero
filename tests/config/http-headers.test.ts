import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildHttpHeaders, resolveServerSecrets, SecretResolutionError } from "../../src/config/secrets.js";
import type { HttpServerConfig } from "../../src/policy/schema.js";

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

const server = (headers: HttpServerConfig["headers"]): HttpServerConfig => ({ transport: "http", url: "https://x.example/mcp", headers, require_delegation: false });

describe("HTTP header secrets", () => {
  it("resolves env and file references, applies prefixes, keeps static headers", async () => {
    const dir = await mkdtemp(join(tmpdir(), "gz-hdr-"));
    dirs.push(dir);
    await writeFile(join(dir, "key"), "file-secret-value\n");
    const config = server({
      Authorization: { from: "env", key: "TOKEN", prefix: "Bearer " },
      "X-Api-Key": { from: "file", path: "key" },
      "X-Team": "platform",
    });
    const secrets = await resolveServerSecrets(config, { env: { TOKEN: "env-secret-value" }, baseDir: dir });
    expect(Object.keys(secrets).sort()).toEqual(["header:Authorization", "header:X-Api-Key"]);
    expect(JSON.stringify(secrets)).not.toContain("secret-value"); // sealed
    expect(buildHttpHeaders(config, secrets)).toEqual({ Authorization: "Bearer env-secret-value", "X-Api-Key": "file-secret-value", "X-Team": "platform" });
  });

  it("fails closed on a missing secret, without leaking anything", async () => {
    const err = await resolveServerSecrets(server({ Authorization: { from: "env", key: "MISSING" } }), { env: { OTHER: "zzz" } }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SecretResolutionError);
    expect(String((err as Error).message)).toMatch(/header:Authorization: environment variable MISSING is not set/);
  });

  it("rejects secrets that would inject headers (CR/LF), naming only the header", async () => {
    const err = await resolveServerSecrets(server({ Authorization: { from: "env", key: "T" } }), { env: { T: "abc\r\nX-Evil: owned" } }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SecretResolutionError);
    expect((err as SecretResolutionError).issues[0]?.code).toBe("HEADER_UNSAFE");
    expect((err as Error).message).not.toContain("X-Evil");
  });
});
