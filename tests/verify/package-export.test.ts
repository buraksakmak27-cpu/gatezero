import { execFileSync, execSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const ROOT = resolve(import.meta.dirname, "../..");
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
  name: string;
  exports: Record<string, { types: string; import: string } | string>;
  scripts: Record<string, string>;
};

// A throwaway install of this package under node_modules/.cache, so dependency
// resolution (zod, ...) walks up to the repo's node_modules like a real install.
const SANDBOX = join(ROOT, "node_modules", ".cache", "gatezero-export-test");
const INSTALLED = join(SANDBOX, "node_modules", pkg.name);

afterAll(() => rmSync(SANDBOX, { recursive: true, force: true }));

describe("package.json subpath export `gatezero-core/verify`", () => {
  it("maps ./verify (and .) to built ESM + types", () => {
    expect(pkg.exports["./verify"]).toEqual({ types: "./dist/verify/index.d.ts", import: "./dist/verify/index.js" });
    expect(pkg.exports["."]).toEqual({ types: "./dist/index.d.ts", import: "./dist/index.js" });
    expect(pkg.scripts["demo:network"]).toBe("tsx examples/trust-network-demo.ts");
  });

  it("resolves and loads in a real Node process: import { createGateZeroVerifier } from 'gatezero-core/verify'", () => {
    rmSync(SANDBOX, { recursive: true, force: true });
    mkdirSync(INSTALLED, { recursive: true });
    copyFileSync(join(ROOT, "package.json"), join(INSTALLED, "package.json"));
    execSync(`npx tsc -p tsconfig.build.json --outDir "${join(INSTALLED, "dist")}"`, { cwd: ROOT, stdio: "pipe" });
    const script = join(SANDBOX, "check.mjs");
    writeFileSync(
      script,
      [
        'import * as verify from "gatezero-core/verify";',
        'import * as core from "gatezero-core";',
        "const names = ['createGateZeroVerifier', 'TrustRegistry', 'createAgentProofHeader', 'parseAgentProofHeader', 'verifyNodeHttpRequest', 'createRegistryDocument'];",
        "process.stdout.write(JSON.stringify({ verify: names.filter((n) => typeof verify[n] === 'function'), core: typeof core.createGateZeroVerifier }));",
      ].join("\n"),
    );
    const output = execFileSync(process.execPath, [script], { cwd: SANDBOX, encoding: "utf8" });
    expect(JSON.parse(output)).toEqual({
      verify: ["createGateZeroVerifier", "TrustRegistry", "createAgentProofHeader", "parseAgentProofHeader", "verifyNodeHttpRequest", "createRegistryDocument"],
      core: "function",
    });
  }, 120_000);
});
