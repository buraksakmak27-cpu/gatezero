import { readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { evaluatePolicy, loadPolicyFromFile, unwrapPolicy, type LoadedPolicy, type PolicyDecision } from "../../src/policy/index.js";
import { CTX } from "./helpers.js";

const POLICIES_DIR = fileURLToPath(new URL("../../policies/", import.meta.url));
const files = readdirSync(POLICIES_DIR).filter((f) => f.endsWith(".yaml") || f.endsWith(".yml"));

describe("every shipped policy template", () => {
  it("there are at least the three documented templates", () => {
    expect(files).toEqual(expect.arrayContaining(["example-github.yaml", "example-filesystem.yaml", "example-postgres.yaml"]));
  });

  it.each(files)("%s loads cleanly with loadPolicyFromFile()", async (file) => {
    const result = await loadPolicyFromFile(join(POLICIES_DIR, file));
    if (!result.ok) throw new Error(`${file}: ${result.error.message}`);
    expect(result.value.policy.default).toBe("deny");
    expect(result.value.policy.audit?.hash_chain).toBe(true);
    expect(result.value.policy.rules.length).toBeGreaterThan(0);
  });
});

const load = async (file: string): Promise<LoadedPolicy> => unwrapPolicy(await loadPolicyFromFile(join(POLICIES_DIR, file)));
const decide = (p: LoadedPolicy, server: string, tool: string, args: Record<string, unknown>): Pick<PolicyDecision, "effect" | "matchedRuleId"> => {
  const { effect, matchedRuleId } = evaluatePolicy(p, { server, tool, arguments: args }, CTX);
  return { effect, matchedRuleId };
};

describe("example-filesystem.yaml behaves as documented", async () => {
  const p = await load("example-filesystem.yaml");
  const fs = (tool: string, args: Record<string, unknown>) => decide(p, "fs", tool, args);

  it.each<[string, Record<string, unknown>, PolicyDecision["effect"], string | null]>([
    ["read_text_file", { path: "/home/me/workspace/src/a.ts" }, "allow", "allow-reads-in-workspace"],
    ["list_directory", { path: "/home/me/workspace" }, "allow", "allow-list-workspace-root"],
    ["list_allowed_directories", {}, "allow", "allow-list-allowed-directories"],
    ["read_text_file", { path: "/home/me/.ssh/id_rsa" }, "deny", null],
    ["read_text_file", { path: "/home/me/workspace-other/secret.txt" }, "deny", null],
    ["read_text_file", { path: "/home/me/workspace/../.ssh/id_rsa" }, "deny", "deny-path-traversal"],
    ["write_file", { path: "/home/me/workspace/../../etc/passwd", content: "x" }, "deny", "deny-path-traversal"],
    ["write_file", { path: "/home/me/workspace/notes.md", content: "x" }, "require_approval", "approve-writes"],
    ["write_file", { path: "/tmp/evil.sh", content: "x" }, "deny", null],
    ["edit_file", { path: "/home/me/workspace/a.ts", edits: [] }, "require_approval", "approve-writes"],
    ["read_multiple_files", { paths: ["/home/me/workspace/a", "/etc/shadow"] }, "require_approval", "approve-batch-reads"],
    ["move_file", { source: "/home/me/workspace/a", destination: "/home/me/workspace/b" }, "deny", "deny-move-delete"],
    ["delete_file", { path: "/home/me/workspace/a" }, "deny", "deny-move-delete"],
    ["read_text_file", { path: ["/home/me/workspace/a"] }, "deny", null],
  ])("%s %j -> %s", (tool, args, effect, rule) => {
    expect(fs(tool, args)).toEqual({ effect, matchedRuleId: rule });
  });
});

describe("example-postgres.yaml behaves as documented", async () => {
  const p = await load("example-postgres.yaml");
  const pg = (tool: string, sql: string) => decide(p, "postgres", tool, { sql });

  it.each<[string, string, PolicyDecision["effect"], string | null]>([
    ["query", "SELECT id, name FROM users WHERE id = 1", "allow", "allow-select-upper"],
    ["query", "select count(*) from orders", "allow", "allow-select-lower"],
    ["query", "SELECT 1; DROP TABLE users", "deny", "deny-multi-statement"],
    ["query", "SELECT * FROM users;", "deny", "deny-multi-statement"],
    ["query", "DROP TABLE users", "deny", "deny-drop-upper"],
    ["execute", "drop table users", "deny", "deny-drop-lower"],
    ["execute", "TRUNCATE orders", "deny", "deny-truncate-upper"],
    ["execute", "truncate orders", "deny", "deny-truncate-lower"],
    ["execute", "UPDATE users SET name = 'x' WHERE id = 1", "require_approval", "approve-mutations"],
    ["execute", "ALTER TABLE users ADD COLUMN age int", "require_approval", "approve-mutations"],
    // Documented limitation: odd casing escapes the hard deny but still needs a human.
    ["execute", "dRoP TABLE users", "require_approval", "approve-mutations"],
    // ...and can never run through `query`.
    ["query", "dRoP TABLE users", "deny", null],
    ["query", "DELETE FROM users", "deny", null],
    ["query", "  SELECT 1", "deny", null],
    ["query", "WITH x AS (DELETE FROM users RETURNING *) SELECT * FROM x", "deny", null],
  ])("%s %j -> %s", (tool, sql, effect, rule) => {
    expect(pg(tool, sql)).toEqual({ effect, matchedRuleId: rule });
  });

  it("non-string sql never matches an allow rule", () => {
    expect(decide(p, "postgres", "query", { sql: ["SELECT 1"] })).toEqual({ effect: "deny", matchedRuleId: null });
  });
});

describe("example-stripe.yaml behaves as documented", async () => {
  const p = await load("example-stripe.yaml");
  const stripe = (tool: string, args: Record<string, unknown> = {}) => decide(p, "stripe", tool, args);

  it("has the documented budget envelope", () => {
    expect(p.policy.budget).toMatchObject({
      currency: "USD",
      max_per_call_minor: 5000,
      approval_threshold_minor: 1000,
      window_limit_minor: 20_000,
      window_seconds: 86_400,
      cost_extractors: [{ tools: ["create_refund"], arg: "amount", unit: "minor" }],
    });
  });

  it.each<[string, PolicyDecision["effect"], string | null]>([
    ["create_refund", "allow", "allow-refunds-within-budget"],
    ["list_customers", "allow", "allow-reads"],
    ["retrieve_balance", "allow", "allow-reads"],
    ["create_customer", "require_approval", "approve-other-writes"],
    ["cancel_subscription", "require_approval", "approve-other-writes"],
    ["delete_customer", "deny", "deny-deletions"],
    ["delete_account", "deny", "deny-deletions"],
    ["unknown_tool", "deny", null],
  ])("%s -> %s", (tool, effect, rule) => {
    expect(stripe(tool)).toEqual({ effect, matchedRuleId: rule });
  });
});
