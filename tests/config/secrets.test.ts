import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import {
  MAX_SECRET_FILE_BYTES,
  SecretResolutionError,
  resolveCredentials,
  resolveServerCredentials,
  type CredentialSource,
} from "../../src/config/index.js";
import { parsePolicy, unwrapPolicy } from "../../src/policy/index.js";

const SECRET = "s3cr3t-value-that-must-never-leak";
const UNRELATED = "unrelated-env-secret-should-never-appear";

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-secrets-"));
  dirs.push(dir);
  return dir;
}
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

async function expectIssue(
  promise: Promise<unknown>,
  code: SecretResolutionError["issues"][number]["code"],
): Promise<SecretResolutionError> {
  let caught: unknown;
  try {
    await promise;
  } catch (err: unknown) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(SecretResolutionError);
  const error = caught as SecretResolutionError;
  expect(error.issues.map((i) => i.code)).toContain(code);
  // Never leak secret values or unrelated environment variables.
  const rendered = `${error.message} ${JSON.stringify(error.issues)} ${inspect(error)} ${String(error.stack)}`;
  expect(rendered).not.toContain(SECRET);
  expect(rendered).not.toContain(UNRELATED);
  return error;
}

describe("resolveCredentials", () => {
  it("resolves env secrets", async () => {
    const secrets = await resolveCredentials(
      { GITHUB_PERSONAL_ACCESS_TOKEN: { from: "env", key: "GATEZERO_GITHUB_TOKEN" } },
      { env: { GATEZERO_GITHUB_TOKEN: SECRET, OTHER: UNRELATED } },
    );
    expect({ ...secrets }).toEqual({ GITHUB_PERSONAL_ACCESS_TOKEN: SECRET });
  });

  it("resolves file secrets (absolute and relative), stripping trailing newlines only", async () => {
    const dir = await tempDir();
    await writeFile(join(dir, "abs.txt"), `${SECRET}\n`);
    await mkdir(join(dir, "sub"));
    await writeFile(join(dir, "sub", "rel.txt"), `  ${SECRET}-2\r\n`);
    const secrets = await resolveCredentials(
      {
        A: { from: "file", path: join(dir, "abs.txt") },
        B: { from: "file", path: "sub/rel.txt" },
      },
      { baseDir: dir, env: {} },
    );
    expect({ ...secrets }).toEqual({ A: SECRET, B: `  ${SECRET}-2` });
  });

  it("returns only the declared credentials, never the rest of the environment", async () => {
    const secrets = await resolveCredentials({ TOKEN: { from: "env", key: "T" } }, { env: { T: SECRET, OTHER: UNRELATED } });
    expect(Object.keys(secrets)).toEqual(["TOKEN"]);
  });

  it("returns an empty map when no credentials are declared", async () => {
    expect({ ...(await resolveCredentials({}, { env: {} })) }).toEqual({});
  });

  it("result is frozen and never printable, but still spreadable into a child env", async () => {
    const secrets = await resolveCredentials({ TOKEN: { from: "env", key: "T" } }, { env: { T: SECRET } });
    expect(Object.isFrozen(secrets)).toBe(true);
    expect(JSON.stringify(secrets)).not.toContain(SECRET);
    expect(JSON.stringify({ nested: secrets })).not.toContain(SECRET);
    expect(inspect(secrets)).not.toContain(SECRET);
    expect(`${inspect({ secrets })}`).not.toContain(SECRET);
    const childEnv = { PATH: "/bin", ...secrets };
    expect(childEnv).toEqual({ PATH: "/bin", TOKEN: SECRET });
    expect(Object.entries(secrets)).toEqual([["TOKEN", SECRET]]);
  });

  it("fails closed on a missing env var", async () => {
    const error = await expectIssue(
      resolveCredentials({ TOKEN: { from: "env", key: "NOT_SET" } }, { env: { OTHER: UNRELATED } }),
      "ENV_MISSING",
    );
    expect(error.message).toContain("NOT_SET");
  });

  it.each(["", "   ", "\n"])("fails closed on an empty env var (%j)", async (value) => {
    await expectIssue(resolveCredentials({ TOKEN: { from: "env", key: "T" } }, { env: { T: value, OTHER: UNRELATED } }), "ENV_EMPTY");
  });

  it("does not read inherited properties of the env object", async () => {
    const env = Object.create({ T: SECRET }) as Record<string, string>;
    await expectIssue(resolveCredentials({ TOKEN: { from: "env", key: "T" } }, { env }), "ENV_MISSING");
  });

  it("fails closed on a missing file", async () => {
    const dir = await tempDir();
    await expectIssue(resolveCredentials({ TOKEN: { from: "file", path: join(dir, "missing") } }, { env: {} }), "FILE_UNREADABLE");
  });

  it("fails closed on a directory", async () => {
    const dir = await tempDir();
    await expectIssue(resolveCredentials({ TOKEN: { from: "file", path: dir } }, { env: {} }), "FILE_NOT_REGULAR");
  });

  it("fails closed on an empty file", async () => {
    const dir = await tempDir();
    await writeFile(join(dir, "empty"), "\n\n");
    await expectIssue(resolveCredentials({ TOKEN: { from: "file", path: join(dir, "empty") } }, { env: {} }), "FILE_EMPTY");
  });

  it("fails closed on an oversized file without echoing its content", async () => {
    const dir = await tempDir();
    await writeFile(join(dir, "big"), SECRET.repeat(Math.ceil((MAX_SECRET_FILE_BYTES + 1) / SECRET.length)));
    await expectIssue(resolveCredentials({ TOKEN: { from: "file", path: join(dir, "big") } }, { env: {} }), "FILE_TOO_LARGE");
  });

  it("is all-or-nothing and reports every failing credential", async () => {
    const dir = await tempDir();
    const credentials: Record<string, CredentialSource> = {
      GOOD: { from: "env", key: "GOOD_SRC" },
      BAD_ENV: { from: "env", key: "MISSING_SRC" },
      BAD_FILE: { from: "file", path: join(dir, "nope") },
    };
    const error = await expectIssue(resolveCredentials(credentials, { env: { GOOD_SRC: SECRET, OTHER: UNRELATED } }), "ENV_MISSING");
    expect(error.issues.map((i) => i.credential)).toEqual(["BAD_ENV", "BAD_FILE"]);
  });
});

describe("resolveServerCredentials", () => {
  const policy = unwrapPolicy(
    parsePolicy(`version: 1
name: p
default: deny
servers:
  github:
    command: npx
    credentials:
      GITHUB_PERSONAL_ACCESS_TOKEN: { from: env, key: GATEZERO_GITHUB_TOKEN }
  plain:
    command: node
rules: []
`),
  ).policy;

  it("resolves a server's credentials block from the policy", async () => {
    const secrets = await resolveServerCredentials(policy, "github", { env: { GATEZERO_GITHUB_TOKEN: SECRET } });
    expect({ ...secrets }).toEqual({ GITHUB_PERSONAL_ACCESS_TOKEN: SECRET });
    expect({ ...(await resolveServerCredentials(policy, "plain", { env: {} })) }).toEqual({});
  });

  it("fails closed for unknown servers (including prototype names)", async () => {
    for (const id of ["gitlab", "__proto__", "toString"]) {
      await expectIssue(resolveServerCredentials(policy, id, { env: {} }), "UNKNOWN_SERVER");
    }
  });

  it("fails closed when the policy's env var is missing", async () => {
    await expectIssue(resolveServerCredentials(policy, "github", { env: { OTHER: UNRELATED } }), "ENV_MISSING");
  });
});
