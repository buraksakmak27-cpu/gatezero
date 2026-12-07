import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  MAX_POLICY_BYTES,
  PolicyLoadError,
  loadPolicyFromFile,
  parsePolicy,
  parsePolicyBytes,
  sha256Hex,
  unwrapPolicy,
  type PolicyLoadResult,
} from "../../src/policy/index.js";
import { DETECTOR_NAMES } from "../../src/audit/detectors.js";
import { EXAMPLE_POLICY_PATH, MINIMAL_POLICY } from "./helpers.js";

function expectError(result: PolicyLoadResult, code: PolicyLoadError["code"]): PolicyLoadError {
  expect(result.ok).toBe(false);
  if (result.ok) throw new Error("expected failure");
  expect(result.error).toBeInstanceOf(PolicyLoadError);
  expect(result.error.code).toBe(code);
  return result.error;
}

/** Replace exactly one occurrence of `search` in the minimal policy. */
function mutate(search: string, replacement: string): string {
  expect(MINIMAL_POLICY.split(search)).toHaveLength(2);
  return MINIMAL_POLICY.replace(search, () => replacement);
}

const RULE = `  - id: r1
    effect: allow
    server: github
    tools: [get_*]
    reason: ok
`;

const withRules = (rules: string): string => mutate("rules: []\n", `rules:\n${rules}`);

describe("example-github.yaml", () => {
  it("loads and validates the shipped example policy", async () => {
    const result = await loadPolicyFromFile(EXAMPLE_POLICY_PATH);
    if (!result.ok) throw result.error;
    const { policy, policyHash } = result.value;

    expect(policy.default).toBe("deny");
    expect(policy.rules.map((r) => [r.id, r.effect])).toEqual([
      ["deny-destructive", "deny"],
      ["approve-writes", "require_approval"],
      ["allow-reads", "allow"],
    ]);
    const github = policy.servers["github"];
    expect(github?.transport).toBe("stdio");
    expect(github?.transport === "stdio" ? github.credentials["GITHUB_PERSONAL_ACCESS_TOKEN"] : undefined).toEqual({
      from: "env",
      key: "GATEZERO_GITHUB_TOKEN",
    });
    expect(policyHash).toBe(sha256Hex(readFileSync(EXAMPLE_POLICY_PATH)));
  });

  it("normalizes conditions into { arg, op, value }", async () => {
    const { policy } = unwrapPolicy(await loadPolicyFromFile(EXAMPLE_POLICY_PATH));
    const allow = policy.rules.find((r) => r.id === "allow-reads");
    expect(allow?.conditions).toEqual([{ arg: "owner", op: "in", value: ["my-org"] }]);
    expect(allow?.tools).toEqual(["get_*", "list_*"]);
  });

  it("enables every built-in redaction detector", async () => {
    const { policy } = unwrapPolicy(await loadPolicyFromFile(EXAMPLE_POLICY_PATH));
    expect(policy.audit?.redact?.detectors).toEqual([...DETECTOR_NAMES]);
  });
});

describe("parsePolicy", () => {
  it("accepts a minimal policy and applies defaults", () => {
    const { policy } = unwrapPolicy(parsePolicy(MINIMAL_POLICY));
    expect(policy.servers["github"]).toEqual({ transport: "stdio", command: "npx", args: [], credentials: {}, require_delegation: false });
    expect(policy.rules).toEqual([]);
  });

  it("returns a deeply frozen policy", () => {
    const loaded = unwrapPolicy(parsePolicy(withRules(RULE)));
    expect(Object.isFrozen(loaded)).toBe(true);
    expect(Object.isFrozen(loaded.policy.rules)).toBe(true);
    expect(Object.isFrozen(loaded.policy.rules[0])).toBe(true);
    expect(Object.isFrozen(loaded.policy.rules[0]?.tools)).toBe(true);
  });

  it("hashes the raw content: any byte change changes the hash", () => {
    const a = unwrapPolicy(parsePolicy(MINIMAL_POLICY));
    const b = unwrapPolicy(parsePolicy(`${MINIMAL_POLICY}# comment\n`));
    expect(a.policyHash).toMatch(/^[0-9a-f]{64}$/);
    expect(a.policyHash).toBe(sha256Hex(new TextEncoder().encode(MINIMAL_POLICY)));
    expect(a.policyHash).not.toBe(b.policyHash);
  });

  it("approval single_use defaults to true", () => {
    const { policy } = unwrapPolicy(
      parsePolicy(
        withRules(`  - id: w
    effect: require_approval
    server: github
    tools: [create_issue]
    reason: write
    approval:
      ttl_seconds: 60
`),
      ),
    );
    const rule = policy.rules[0];
    expect(rule?.effect === "require_approval" && rule.approval).toEqual({ ttl_seconds: 60, single_use: true });
  });
});

describe("strict schema rejection", () => {
  it.each<[string, string]>([
    ["unknown top-level field", `${MINIMAL_POLICY}extra: true\n`],
    ["typo in top-level field (defualt)", mutate("default: deny", "defualt: deny")],
    ["unknown server field", mutate("command: npx", "command: npx\n    commnad: x")],
    ["unknown rule field", withRules(RULE + "    efect: deny\n")],
    ["unknown condition field", withRules(RULE + "    conditions:\n      - arg: owner\n        equals: x\n        extra: 1\n")],
    ["missing default", mutate("default: deny\n", "")],
    ["default: allow", mutate("default: deny", "default: allow")],
    ["default: require_approval", mutate("default: deny", "default: require_approval")],
    ["wrong version", mutate("version: 1", "version: 2")],
    ["duplicate rule ids", withRules(RULE + RULE)],
    ["rule referencing unknown server", withRules(RULE.replace("server: github", "server: gitlab"))],
    ["unknown effect", withRules(RULE.replace("effect: allow", "effect: permit"))],
    ["empty tools list", withRules(RULE.replace("tools: [get_*]", "tools: []"))],
    ["tool pattern with spaces", withRules(RULE.replace("tools: [get_*]", 'tools: ["get issue"]'))],
    ["missing reason", withRules(RULE.replace("    reason: ok\n", ""))],
    ["require_approval without approval block", withRules(RULE.replace("effect: allow", "effect: require_approval"))],
    ["approval block on an allow rule", withRules(RULE + "    approval:\n      ttl_seconds: 60\n")],
    [
      "approval ttl too long",
      withRules(RULE.replace("effect: allow", "effect: require_approval") + "    approval:\n      ttl_seconds: 86400\n"),
    ],
    [
      "approval single_use: false",
      withRules(
        RULE.replace("effect: allow", "effect: require_approval") + "    approval:\n      ttl_seconds: 60\n      single_use: false\n",
      ),
    ],
    ["condition with two operators", withRules(RULE + "    conditions:\n      - arg: a\n        equals: x\n        in: [x]\n")],
    ["condition with no operator", withRules(RULE + "    conditions:\n      - arg: a\n")],
    ["condition with regex operator", withRules(RULE + "    conditions:\n      - arg: a\n        regex: '^(a+)+$'\n")],
    ["condition numeric bound given a string", withRules(RULE + "    conditions:\n      - arg: a\n        gt: '5'\n")],
    ["condition with empty in-list", withRules(RULE + "    conditions:\n      - arg: a\n        in: []\n")],
    ["condition path with __proto__", withRules(RULE + "    conditions:\n      - arg: __proto__.x\n        equals: 1\n")],
    ["condition path with constructor", withRules(RULE + "    conditions:\n      - arg: a.constructor\n        equals: 1\n")],
    ["condition path with prototype", withRules(RULE + "    conditions:\n      - arg: prototype\n        equals: 1\n")],
    ["condition path with empty segment", withRules(RULE + "    conditions:\n      - arg: a..b\n        equals: 1\n")],
    ["server id __proto__", mutate("  other:\n", "  __proto__:\n")],
    ["credential name constructor", mutate("command: npx", "command: npx\n    credentials:\n      constructor: { from: env, key: X }")],
    ["credential with inline secret", mutate("command: npx", "command: npx\n    credentials:\n      TOKEN: { from: env, key: X, value: ghp_secret }")],
    ["audit hash_chain disabled", `${MINIMAL_POLICY}audit:\n  sink: file\n  path: a.jsonl\n  hash_chain: false\n`],
    ["audit user-supplied regex patterns", `${MINIMAL_POLICY}audit:\n  sink: file\n  path: a.jsonl\n  hash_chain: true\n  redact:\n    patterns: ["gh[pousr]_.*"]\n`],
    ["audit unknown detector", `${MINIMAL_POLICY}audit:\n  sink: file\n  path: a.jsonl\n  hash_chain: true\n  redact:\n    detectors: [credit_card]\n`],
    ["audit duplicate detector", `${MINIMAL_POLICY}audit:\n  sink: file\n  path: a.jsonl\n  hash_chain: true\n  redact:\n    detectors: [jwt, jwt]\n`],
    ["top-level __proto__ key", `${MINIMAL_POLICY}__proto__:\n  polluted: true\n`],
    ["empty document", ""],
    ["scalar document", "just a string\n"],
    ["array document", "- 1\n- 2\n"],
  ])("rejects %s", (_label, source) => {
    expectError(parsePolicy(source), "SCHEMA_ERROR");
  });

  it("does not pollute Object.prototype when given a __proto__ key", () => {
    parsePolicy(`${MINIMAL_POLICY}__proto__:\n  polluted: true\n`);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  it("reports the failing path for typos", () => {
    const error = expectError(parsePolicy(withRules(RULE + "    efect: deny\n")), "SCHEMA_ERROR");
    expect(error.issues.some((i) => i.path.startsWith("rules.0"))).toBe(true);
    expect(error.message).toContain("rules.0");
  });

  it("reports duplicate rule ids at the duplicate's location", () => {
    const error = expectError(parsePolicy(withRules(RULE + RULE)), "SCHEMA_ERROR");
    expect(error.issues).toContainEqual({ path: "rules.1.id", message: 'Duplicate rule id "r1"' });
  });
});

describe("YAML and input errors", () => {
  it.each<[string, string]>([
    ["unterminated flow sequence", "rules: [a, b\n"],
    ["bad indentation", "version: 1\n  name: x\n name: y\n"],
    ["duplicate keys", `${MINIMAL_POLICY}default: deny\n`],
    ["multiple documents", `${MINIMAL_POLICY}---\n${MINIMAL_POLICY}`],
    ["unknown tag", `${MINIMAL_POLICY}description: !!js/function "function(){}"\n`],
  ])("rejects invalid YAML: %s", (_label, source) => {
    expectError(parsePolicy(source), "YAML_ERROR");
  });

  it("rejects alias bombs (billion laughs)", () => {
    const lines = ["a: &a [x, x, x, x, x, x, x, x, x, x]"];
    for (let i = 1; i < 10; i++) {
      const prev = String.fromCharCode(96 + i);
      const cur = String.fromCharCode(97 + i);
      lines.push(`${cur}: &${cur} [${Array(10).fill(`*${prev}`).join(", ")}]`);
    }
    const result = parsePolicy(lines.join("\n") + "\n");
    expect(result.ok).toBe(false);
  });

  it("rejects invalid UTF-8", () => {
    expectError(parsePolicyBytes(new Uint8Array([0x76, 0x3a, 0xff, 0xfe])), "ENCODING_ERROR");
  });

  it("rejects oversized policies before parsing", () => {
    expectError(parsePolicyBytes(new Uint8Array(MAX_POLICY_BYTES + 1)), "TOO_LARGE");
  });

  it("returns READ_ERROR for a missing file", async () => {
    expectError(await loadPolicyFromFile(EXAMPLE_POLICY_PATH + ".missing"), "READ_ERROR");
  });

  it("unwrapPolicy throws the typed PolicyLoadError", () => {
    expect(() => unwrapPolicy(parsePolicy("default: allow\n"))).toThrow(PolicyLoadError);
  });
});
