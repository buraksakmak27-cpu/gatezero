import { describe, expect, it } from "vitest";
import { evaluatePolicy, loadPolicyFromFile, unwrapPolicy, type ToolCallRequest } from "../../src/policy/index.js";
import { CTX, EXAMPLE_POLICY_PATH, policyWithRules } from "./helpers.js";

function percentile(sorted: readonly number[], p: number): number {
  const index = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[index] ?? Number.POSITIVE_INFINITY;
}

function measure(run: () => void, iterations: number): { p95: number } {
  for (let i = 0; i < 200; i++) run(); // warm-up (JIT)
  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    run();
    samples.push(performance.now() - start);
  }
  samples.sort((a, b) => a - b);
  return { p95: percentile(samples, 95) };
}

describe("performance", () => {
  it("example policy: 1,000 evaluations, p95 < 5ms", async () => {
    const policy = unwrapPolicy(await loadPolicyFromFile(EXAMPLE_POLICY_PATH));
    const requests: ToolCallRequest[] = [
      { server: "github", tool: "get_issue", arguments: { owner: "my-org", repo: "r", issue_number: 1 } },
      { server: "github", tool: "create_pull_request", arguments: { owner: "my-org", head: "f", base: "main" } },
      { server: "github", tool: "delete_repository", arguments: { owner: "my-org" } },
      { server: "github", tool: "unknown_tool", arguments: {} },
    ];
    let i = 0;
    const { p95 } = measure(() => {
      evaluatePolicy(policy, requests[i++ % requests.length] as ToolCallRequest, CTX);
    }, 1000);
    // p95 only (no single-sample max) so CI under load is not flaky.
    expect(p95).toBeLessThan(5);
  });

  it("large policy (500 rules, conditions on each): p95 < 5ms", () => {
    const rules = Array.from(
      { length: 500 },
      (_, n) => `  - id: rule-${n}
    effect: ${n % 3 === 0 ? "deny" : "allow"}
    server: github
    tools: ["tool_${n}_*", "other_${n}"]
    reason: r${n}
    conditions:
      - { arg: meta.owner, in: [org-${n}, org-x] }
      - { arg: meta.count, lte: ${n} }
      - { arg: path, glob: "src/*/file_${n}.ts" }
`,
    ).join("");
    const policy = policyWithRules(rules);
    const request: ToolCallRequest = {
      server: "github",
      tool: "tool_499_run",
      arguments: { meta: { owner: "org-x", count: 1 }, path: "src/a/file_499.ts" },
    };
    expect(evaluatePolicy(policy, request, CTX)).toMatchObject({ effect: "allow", matchedRuleId: "rule-499" });
    const { p95 } = measure(() => evaluatePolicy(policy, request, CTX), 1000);
    // p95 only (no single-sample max) so CI under load is not flaky.
    expect(p95).toBeLessThan(5);
  });
});
