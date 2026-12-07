import { describe, expect, it } from "vitest";
import { resolveCredentials } from "../../src/config/index.js";
import { CREDENTIAL_MARKER, buildDownstreamEnv, createResponseScrubber } from "../../src/proxy/index.js";

const SECRET = "p@ss/word+with=special&chars-0123456789";

const secretsOf = (value: string) => resolveCredentials({ API_TOKEN: { from: "env", key: "SRC" } }, { env: { SRC: value } });

describe("buildDownstreamEnv", () => {
  it("passes only allowlisted OS vars plus resolved credentials", async () => {
    const env = buildDownstreamEnv(await secretsOf(SECRET), {
      PATH: "/usr/bin",
      Path: "C:\\Windows",
      HOME: "/home/u",
      SystemRoot: "C:\\Windows",
      GATEZERO_APPROVAL_TOKEN: "approval",
      SRC: SECRET,
      AWS_SECRET_ACCESS_KEY: "aws",
      NODE_OPTIONS: "--require evil.js",
    });
    expect(env).toEqual({ PATH: "/usr/bin", Path: "C:\\Windows", HOME: "/home/u", SystemRoot: "C:\\Windows", API_TOKEN: SECRET });
  });

  it("credentials override a same-named base var", async () => {
    const secrets = await resolveCredentials({ PATH: { from: "env", key: "SRC" } }, { env: { SRC: "x" } });
    expect(buildDownstreamEnv(secrets, { PATH: "/bin" })).toEqual({ PATH: "x" });
  });
});

describe("createResponseScrubber", () => {
  it.each([
    ["raw", SECRET],
    ["JSON-escaped", JSON.stringify(SECRET).slice(1, -1)],
    ["URL-encoded", encodeURIComponent(SECRET)],
    ["base64", Buffer.from(SECRET).toString("base64")],
    ["base64url", Buffer.from(SECRET).toString("base64url")],
  ])("removes the %s form of a credential", async (_label, form) => {
    const scrub = createResponseScrubber(await secretsOf(SECRET), []);
    const out = scrub({ content: [{ type: "text", text: `value=${form};` }] });
    expect(JSON.stringify(out)).not.toContain(form);
    expect(out).toEqual({ content: [{ type: "text", text: `value=${CREDENTIAL_MARKER};` }] });
  });

  it("scrubs object keys, nested values and applies detectors", async () => {
    const scrub = createResponseScrubber(await secretsOf(SECRET), ["email"]);
    expect(scrub({ [SECRET]: { list: [`a ${SECRET} b`, "x@example.com"] } })).toEqual({
      [CREDENTIAL_MARKER]: { list: [`a ${CREDENTIAL_MARKER} b`, "[REDACTED:email]"] },
    });
  });

  it("does not mutate its input and handles cycles", async () => {
    const scrub = createResponseScrubber(await secretsOf(SECRET), []);
    const input: Record<string, unknown> = { a: SECRET };
    input["self"] = input;
    const out = scrub(input) as Record<string, unknown>;
    expect(input["a"]).toBe(SECRET);
    expect(out).toEqual({ a: CREDENTIAL_MARKER, self: "[REDACTED:circular]" });
  });
});
