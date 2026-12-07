import { describe, expect, it } from "vitest";
import {
  REASON_DEFAULT_DENY,
  REASON_EVALUATION_ERROR,
  REASON_INVALID_CONTEXT,
  REASON_INVALID_REQUEST,
  evaluatePolicy,
  loadPolicyFromFile,
  unwrapPolicy,
  type EvaluationContext,
  type LoadedPolicy,
  type PolicyDecision,
  type ToolCallRequest,
} from "../../src/policy/index.js";
import { CTX, EXAMPLE_POLICY_PATH, policyWithRules } from "./helpers.js";

const call = (tool: string, args: Record<string, unknown> = {}, server = "github"): ToolCallRequest => ({
  server,
  tool,
  arguments: args,
});

const effectOf = (policy: LoadedPolicy, request: ToolCallRequest): PolicyDecision["effect"] =>
  evaluatePolicy(policy, request, CTX).effect;

/** Bypass static types to simulate corrupted / hostile runtime input. */
const corrupt = <T>(value: unknown): T => value as T;

describe("example-github.yaml decisions", async () => {
  const policy = unwrapPolicy(await loadPolicyFromFile(EXAMPLE_POLICY_PATH));

  it("allows read tools for the allowed owner", () => {
    const decision = evaluatePolicy(policy, call("get_issue", { owner: "my-org", repo: "x", issue_number: 1 }), CTX);
    expect(decision).toMatchObject({ effect: "allow", matchedRuleId: "allow-reads", policyHash: policy.policyHash });
  });

  it("denies read tools for other owners (condition fails -> default deny)", () => {
    const decision = evaluatePolicy(policy, call("list_issues", { owner: "evil-org" }), CTX);
    expect(decision).toMatchObject({ effect: "deny", matchedRuleId: null, reason: REASON_DEFAULT_DENY });
  });

  it("requires approval for writes, with the rule's approval config", () => {
    const decision = evaluatePolicy(policy, call("create_pull_request", { owner: "my-org" }), CTX);
    expect(decision.effect).toBe("require_approval");
    if (decision.effect !== "require_approval") throw new Error("unreachable");
    expect(decision.matchedRuleId).toBe("approve-writes");
    expect(decision.approvalConfig).toEqual({ ttl_seconds: 300, single_use: true });
  });

  it("explicitly denies destructive tools", () => {
    expect(evaluatePolicy(policy, call("delete_repository", { owner: "my-org" }), CTX)).toMatchObject({
      effect: "deny",
      matchedRuleId: "deny-destructive",
      reason: "Destructive GitHub operations are prohibited.",
    });
    expect(effectOf(policy, call("branch_delete"))).toBe("deny");
  });

  it("denies unknown tools and unknown servers by default", () => {
    expect(evaluatePolicy(policy, call("run_shell"), CTX).reason).toBe(REASON_DEFAULT_DENY);
    expect(effectOf(policy, call("get_issue", { owner: "my-org" }, "gitlab"))).toBe("deny");
  });

  it("tool matching is exact-case", () => {
    expect(effectOf(policy, call("GET_ISSUE", { owner: "my-org" }))).toBe("deny");
  });
});

describe("precedence", () => {
  const ALL_THREE = `  - id: allow-all
    effect: allow
    server: github
    tools: ["*"]
    reason: allow
  - id: approve-writes
    effect: require_approval
    server: github
    tools: ["create_*", "delete_*"]
    reason: approve
    approval: { ttl_seconds: 60 }
  - id: deny-delete
    effect: deny
    server: github
    tools: ["delete_*"]
    reason: deny
`;
  const policy = policyWithRules(ALL_THREE);

  it("deny overrides require_approval and allow, regardless of rule order", () => {
    expect(evaluatePolicy(policy, call("delete_repo"), CTX)).toMatchObject({ effect: "deny", matchedRuleId: "deny-delete" });
  });

  it("require_approval overrides allow, regardless of rule order", () => {
    expect(evaluatePolicy(policy, call("create_issue"), CTX)).toMatchObject({
      effect: "require_approval",
      matchedRuleId: "approve-writes",
    });
  });

  it("allow applies when nothing stronger matches", () => {
    expect(evaluatePolicy(policy, call("get_issue"), CTX)).toMatchObject({ effect: "allow", matchedRuleId: "allow-all" });
  });

  it("among rules of the same effect, the first in file order is reported", () => {
    const p = policyWithRules(`  - id: first
    effect: allow
    server: github
    tools: ["get_*"]
    reason: first
  - id: second
    effect: allow
    server: github
    tools: ["*"]
    reason: second
`);
    expect(evaluatePolicy(p, call("get_x"), CTX).matchedRuleId).toBe("first");
  });

  it("a deny rule with a non-matching condition does not apply", () => {
    const p = policyWithRules(`  - id: allow-merge
    effect: allow
    server: github
    tools: [merge_pull_request]
    reason: ok
  - id: deny-main
    effect: deny
    server: github
    tools: [merge_pull_request]
    reason: no merging to main
    conditions:
      - { arg: base, equals: main }
`);
    expect(effectOf(p, call("merge_pull_request", { base: "main" }))).toBe("deny");
    expect(effectOf(p, call("merge_pull_request", { base: "dev" }))).toBe("allow");
  });

  it("rules are scoped to their server", () => {
    const p = policyWithRules(`  - id: other-only
    effect: allow
    server: other
    tools: ["*"]
    reason: ok
`);
    expect(effectOf(p, call("anything", {}, "other"))).toBe("allow");
    expect(effectOf(p, call("anything", {}, "github"))).toBe("deny");
  });

  it("an empty rule set denies everything", () => {
    expect(evaluatePolicy(policyWithRules("  []\n"), call("get_x"), CTX).reason).toBe(REASON_DEFAULT_DENY);
  });
});

describe("decision shape & determinism", () => {
  const policy = policyWithRules(`  - id: a
    effect: allow
    server: github
    tools: ["*"]
    reason: ok
`);

  it("includes policyHash and evaluationMs, and is frozen", () => {
    const decision = evaluatePolicy(policy, call("x"), CTX);
    expect(decision.policyHash).toBe(policy.policyHash);
    expect(decision.evaluationMs).toBeGreaterThanOrEqual(0);
    expect(Object.isFrozen(decision)).toBe(true);
  });

  it("returns identical decisions for identical inputs (ignoring timing)", () => {
    const strip = ({ evaluationMs: _ignored, ...rest }: PolicyDecision): Omit<PolicyDecision, "evaluationMs"> => rest;
    const first = strip(evaluatePolicy(policy, call("x", { a: 1 }), CTX));
    for (let i = 0; i < 50; i++) {
      expect(strip(evaluatePolicy(policy, call("x", { a: 1 }), CTX))).toEqual(first);
    }
  });

  it("does not mutate the request", () => {
    const request = call("x", { nested: { a: 1 } });
    const snapshot = structuredClone(request);
    evaluatePolicy(policy, request, CTX);
    expect(request).toEqual(snapshot);
  });
});

describe("fail-closed on corrupted input", () => {
  const policy = policyWithRules(`  - id: allow-all
    effect: allow
    server: github
    tools: ["*"]
    reason: ok
`);

  it.each<[string, unknown]>([
    ["null request", null],
    ["string request", "get_issue"],
    ["missing tool", { server: "github", arguments: {} }],
    ["non-string tool", { server: "github", tool: 42, arguments: {} }],
    ["empty tool", { server: "github", tool: "", arguments: {} }],
    ["oversized tool name", { server: "github", tool: "a".repeat(10_000), arguments: {} }],
    ["missing arguments", { server: "github", tool: "x" }],
    ["array arguments", { server: "github", tool: "x", arguments: [] }],
    ["null arguments", { server: "github", tool: "x", arguments: null }],
    ["class-instance arguments", { server: "github", tool: "x", arguments: new Map() }],
  ])("denies %s even under an allow-all policy", (_label, request) => {
    expect(evaluatePolicy(policy, corrupt<ToolCallRequest>(request), CTX)).toMatchObject({
      effect: "deny",
      matchedRuleId: null,
      reason: REASON_INVALID_REQUEST,
    });
  });

  it.each<[string, unknown]>([
    ["null context", null],
    ["missing timestamp", { agentId: "a" }],
    ["unparseable timestamp", { timestamp: "not-a-date" }],
    ["non-string agentId", { timestamp: CTX.timestamp, agentId: 7 }],
  ])("denies with %s", (_label, context) => {
    expect(evaluatePolicy(policy, call("x"), corrupt<EvaluationContext>(context)).reason).toBe(REASON_INVALID_CONTEXT);
  });

  it("denies when argument objects throw during inspection", () => {
    const hostile = new Proxy(
      {},
      {
        getPrototypeOf: () => {
          throw new Error("boom");
        },
      },
    );
    const request = corrupt<ToolCallRequest>({ server: "github", tool: "x", arguments: hostile });
    expect(evaluatePolicy(policy, request, CTX)).toMatchObject({
      effect: "deny",
      matchedRuleId: null,
      reason: REASON_EVALUATION_ERROR,
      policyHash: policy.policyHash,
    });
  });

  it("denies when the policy object itself is corrupted", () => {
    for (const broken of [null, {}, { policyHash: "h", policy: null }, { policyHash: "h", policy: { rules: [{}] } }]) {
      const decision = evaluatePolicy(corrupt<LoadedPolicy>(broken), call("x"), CTX);
      expect(decision.effect).toBe("deny");
      expect(decision.reason).toBe(REASON_EVALUATION_ERROR);
    }
  });

  it("denies when a glob condition is fed an oversized argument (even if a deny rule would be skipped)", () => {
    const p = policyWithRules(`  - id: allow-all
    effect: allow
    server: github
    tools: ["*"]
    reason: ok
  - id: deny-env-files
    effect: deny
    server: github
    tools: ["*"]
    reason: no env files
    conditions:
      - { arg: path, glob: "*.env" }
`);
    expect(effectOf(p, call("read", { path: "a.txt" }))).toBe("allow");
    expect(effectOf(p, call("read", { path: "x.env" }))).toBe("deny");
    expect(evaluatePolicy(p, call("read", { path: "a".repeat(100_000) + ".env" }), CTX).reason).toBe(
      REASON_EVALUATION_ERROR,
    );
  });

  it("reports an 'unknown' policyHash rather than throwing when it cannot be read", () => {
    expect(evaluatePolicy(corrupt<LoadedPolicy>(null), call("x"), CTX).policyHash).toBe("unknown");
  });
});
