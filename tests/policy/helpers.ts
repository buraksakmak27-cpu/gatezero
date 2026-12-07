import { fileURLToPath } from "node:url";
import { parsePolicy, unwrapPolicy, type LoadedPolicy } from "../../src/policy/index.js";
import type { EvaluationContext } from "../../src/policy/index.js";

export const EXAMPLE_POLICY_PATH = fileURLToPath(new URL("../../policies/example-github.yaml", import.meta.url));

export const CTX: EvaluationContext = { timestamp: "2026-12-07T12:00:00.000Z", agentId: "agent-1" };

const HEADER = `version: 1
name: test-policy
default: deny
servers:
  github:
    command: npx
  other:
    command: node
`;

/** Build a policy from a `rules:` YAML block (indented with two spaces). */
export function policyWithRules(rulesYaml: string): LoadedPolicy {
  return unwrapPolicy(parsePolicy(`${HEADER}rules:\n${rulesYaml}`));
}

/** Build a policy with a single allow rule for tool `t` carrying the given conditions YAML. */
export function policyWithConditions(conditionsYaml: string): LoadedPolicy {
  return policyWithRules(`  - id: r
    effect: allow
    server: github
    tools: [t]
    reason: test
    conditions:
${conditionsYaml}`);
}

export const MINIMAL_POLICY = `${HEADER}rules: []\n`;
