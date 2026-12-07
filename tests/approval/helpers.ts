import { ApprovalStore, type CreateApprovalInput } from "../../src/approval/index.js";
import { DETECTOR_NAMES, redactValue } from "../../src/audit/index.js";

export class FakeClock {
  constructor(public current = Date.UTC(2026, 11, 7, 12, 0, 0)) {}
  now = (): number => this.current;
  advance(ms: number): void {
    this.current += ms;
  }
}

export const RAW_SECRET = `ghp_${"Zz9Yy8Xx7W".repeat(4)}`;

export const ARGS = {
  owner: "my-org",
  repo: "app",
  title: "Fix bug",
  head: "feature/x",
  base: "main",
  body: { text: "Details", labels: ["bug", "p1"] },
  token: RAW_SECRET,
};

export const redact = (value: unknown): unknown =>
  redactValue(value, { keys: ["token", "authorization", "password", "secret", "api_key"], detectors: [...DETECTOR_NAMES] });

export function requestInput(overrides: Partial<CreateApprovalInput> = {}): CreateApprovalInput {
  return {
    server: "github",
    tool: "create_pull_request",
    arguments: ARGS,
    redactedArguments: redact(ARGS),
    ttlSeconds: 300,
    reason: "Write operations require a human approval.",
    ruleId: "approve-writes",
    agentId: "agent-1",
    ...overrides,
  };
}

export function newStore(): { store: ApprovalStore; clock: FakeClock } {
  const clock = new FakeClock();
  return { store: new ApprovalStore({ now: clock.now }), clock };
}
