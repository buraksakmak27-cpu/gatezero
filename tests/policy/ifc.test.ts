/**
 * Information Flow Control in the policy layer: schema validation and the
 * pure evaluator's structural taint checks.
 */
import { describe, expect, it } from "vitest";
import {
  DEFAULT_DECLASSIFICATION_TTL_SECONDS,
  TAINT_VIOLATION,
  decide,
  evaluatePolicy,
  parsePolicy,
  unwrapPolicy,
  type EvaluationContext,
  type LoadedPolicy,
} from "../../src/policy/index.js";

const HEADER = `version: 1
name: ifc
default: deny
servers:
  mail: { command: node }
`;

const policy = (body: string): LoadedPolicy => unwrapPolicy(parsePolicy(`${HEADER}${body}`));
const issues = (body: string): string[] => {
  const result = parsePolicy(`${HEADER}${body}`);
  return result.ok ? [] : result.error.issues.map((i) => i.message);
};

const CLEAN: EvaluationContext = { timestamp: "2026-12-07T12:00:00.000Z", integrity: "trusted" };
const TAINTED: EvaluationContext = { timestamp: "2026-12-07T12:00:00.000Z", integrity: "untrusted" };
const call = (tool: string, args: Record<string, unknown> = {}) => ({ server: "mail", tool, arguments: args });

const BASIC = policy(`rules:
  - id: read-inbox
    effect: allow
    server: mail
    tools: [read_email]
    untrusted_source: true
    taint_labels: [external-email]
    reason: Reading mail is fine
  - id: send-mail
    effect: allow
    server: mail
    tools: [send_email]
    requires_trusted_context: true
    reason: Sending mail is fine in a clean session
  - id: create-issue
    effect: require_approval
    server: mail
    tools: [create_issue]
    requires_trusted_context: true
    on_tainted: require_approval
    approval: { ttl_seconds: 120 }
    reason: Issues need a human
  - id: archive
    effect: allow
    server: mail
    tools: [archive]
    requires_trusted_context: true
    on_tainted: require_approval
    reason: Archiving
  - id: list-folders
    effect: allow
    server: mail
    tools: [list_folders]
    reason: Unclassified tool
`);

describe("policy schema: IFC annotations", () => {
  it("accepts the IFC fields on allow / require_approval rules and the top-level options", () => {
    expect(issues(`isolate_untrusted_flow: true
on_tainted: require_approval
rules:
  - { id: a, effect: allow, server: mail, tools: [x], untrusted_source: true, taint_labels: [web], read_only: true, reason: r }
  - { id: b, effect: allow, server: mail, tools: [y], requires_trusted_context: true, on_tainted: deny, reason: r }
`)).toEqual([]);
  });

  it("rejects IFC fields on deny rules (strict schema)", () => {
    expect(issues(`rules:
  - { id: d, effect: deny, server: mail, tools: [x], untrusted_source: true, reason: r }
`).length).toBeGreaterThan(0);
  });

  it("rejects contradictory or ineffective annotations", () => {
    expect(issues(`rules:
  - { id: a, effect: allow, server: mail, tools: [x], taint_labels: [web], reason: r }
`).join()).toMatch(/taint_labels requires untrusted_source/);
    expect(issues(`rules:
  - { id: a, effect: allow, server: mail, tools: [x], read_only: true, requires_trusted_context: true, reason: r }
`).join()).toMatch(/contradict/);
    expect(issues(`rules:
  - { id: a, effect: allow, server: mail, tools: [x], on_tainted: require_approval, reason: r }
`).join()).toMatch(/on_tainted has no effect/);
  });

  it("rejects invalid labels and on_tainted values", () => {
    expect(issues(`rules:
  - { id: a, effect: allow, server: mail, tools: [x], untrusted_source: true, taint_labels: ["has space"], reason: r }
`).length).toBeGreaterThan(0);
    expect(issues(`on_tainted: allow
rules: []
`).length).toBeGreaterThan(0);
  });
});

describe("evaluator: structural taint isolation", () => {
  it("clean trusted context: an egress tool is allowed and classified", () => {
    const d = decide(BASIC, call("send_email"), CLEAN);
    expect(d).toMatchObject({ effect: "allow", matchedRuleId: "send-mail" });
    expect(d.flow).toMatchObject({ requiresTrustedContext: true, untrustedSource: false, onTainted: "deny" });
    expect(d.flow?.taint).toBeUndefined();
  });

  it("omitted integrity means trusted (backward compatible)", () => {
    expect(decide(BASIC, call("send_email"), { timestamp: CLEAN.timestamp }).effect).toBe("allow");
  });

  it("untrusted sources are classified with their labels", () => {
    expect(decide(BASIC, call("read_email"), CLEAN).flow).toMatchObject({ untrustedSource: true, taintLabels: ["external-email"] });
  });

  it("tainted context: the SAME allowed egress tool is denied with TAINT_VIOLATION", () => {
    const d = decide(BASIC, call("send_email"), TAINTED);
    expect(d.effect).toBe("deny");
    expect(d.matchedRuleId).toBe("send-mail");
    expect(d.reason.startsWith(TAINT_VIOLATION)).toBe(true);
    expect(d.flow?.taint).toBe("violation");
  });

  it("tainted context: tools without requires_trusted_context are unaffected", () => {
    expect(decide(BASIC, call("read_email"), TAINTED).effect).toBe("allow");
    expect(decide(BASIC, call("list_folders"), TAINTED).effect).toBe("allow");
  });

  it("on_tainted: require_approval turns an allow into a one-shot declassification (default TTL)", () => {
    const d = decide(BASIC, call("archive"), TAINTED);
    expect(d).toMatchObject({ effect: "require_approval", matchedRuleId: "archive", approvalConfig: { ttl_seconds: DEFAULT_DECLASSIFICATION_TTL_SECONDS, single_use: true } });
    expect(d.flow?.taint).toBe("declassification");
    expect(d.reason).toMatch(/TAINT_VIOLATION.*declassification/);
  });

  it("declassification of a require_approval rule keeps the rule's own TTL", () => {
    const d = decide(BASIC, call("create_issue"), TAINTED);
    expect(d).toMatchObject({ effect: "require_approval", approvalConfig: { ttl_seconds: 120 } });
    expect(d.flow?.taint).toBe("declassification");
    // Clean session: an ordinary approval, not a declassification.
    expect(decide(BASIC, call("create_issue"), CLEAN).flow?.taint).toBeUndefined();
  });

  it("a matching deny rule still wins over everything", () => {
    const p = policy(`rules:
  - { id: no, effect: deny, server: mail, tools: [send_email], reason: never }
  - { id: yes, effect: allow, server: mail, tools: [send_email], requires_trusted_context: true, on_tainted: require_approval, reason: r }
`);
    expect(decide(p, call("send_email"), TAINTED)).toMatchObject({ effect: "deny", matchedRuleId: "no" });
  });

  it("flags combine conservatively over ALL matching rules: rule order cannot switch the check off", () => {
    const p = policy(`rules:
  - { id: catch-all, effect: allow, server: mail, tools: ["*"], reason: broad }
  - { id: egress, effect: allow, server: mail, tools: [send_email], requires_trusted_context: true, reason: narrow }
`);
    // `catch-all` wins the allow, but `egress` still demands a trusted context.
    expect(decide(p, call("send_email"), TAINTED)).toMatchObject({ effect: "deny", matchedRuleId: "catch-all" });
  });

  it("on_tainted: require_approval applies only if EVERY matching rule agrees (else deny)", () => {
    const p = policy(`rules:
  - { id: a, effect: allow, server: mail, tools: [send_email], requires_trusted_context: true, on_tainted: require_approval, reason: r }
  - { id: b, effect: allow, server: mail, tools: ["send_*"], requires_trusted_context: true, reason: strict }
`);
    expect(decide(p, call("send_email"), TAINTED).effect).toBe("deny");
  });

  it("policy-level on_tainted sets the default", () => {
    const p = policy(`on_tainted: require_approval
rules:
  - { id: a, effect: allow, server: mail, tools: [send_email], requires_trusted_context: true, reason: r }
`);
    expect(decide(p, call("send_email"), TAINTED).effect).toBe("require_approval");
  });

  it("isolate_untrusted_flow: every non-read_only tool needs a trusted context (fail-closed)", () => {
    const p = policy(`isolate_untrusted_flow: true
rules:
  - { id: read, effect: allow, server: mail, tools: [read_email], untrusted_source: true, read_only: true, reason: r }
  - { id: search, effect: allow, server: mail, tools: [search], read_only: true, reason: r }
  - { id: fetch, effect: allow, server: mail, tools: [fetch_url], untrusted_source: true, reason: "may egress via the URL" }
  - { id: other, effect: allow, server: mail, tools: [delete_draft], reason: unclassified }
`);
    expect(decide(p, call("delete_draft"), CLEAN).effect).toBe("allow");
    expect(decide(p, call("read_email"), TAINTED).effect).toBe("allow");
    expect(decide(p, call("search"), TAINTED).effect).toBe("allow");
    expect(decide(p, call("delete_draft"), TAINTED).effect).toBe("deny");
    // An untrusted source that is not read_only can also exfiltrate (e.g. via its URL).
    expect(decide(p, call("fetch_url"), TAINTED).effect).toBe("deny");
  });

  it("isolation: read_only must hold for every matching rule", () => {
    const p = policy(`isolate_untrusted_flow: true
rules:
  - { id: ro, effect: allow, server: mail, tools: [search], read_only: true, reason: r }
  - { id: all, effect: allow, server: mail, tools: ["*"], reason: r }
`);
    expect(decide(p, call("search"), TAINTED).effect).toBe("deny");
  });

  it("an invalid integrity value is denied (fail-closed)", () => {
    const bad = { timestamp: CLEAN.timestamp, integrity: "mostly-trusted" } as unknown as EvaluationContext;
    expect(evaluatePolicy(BASIC, call("send_email"), bad)).toMatchObject({ effect: "deny", matchedRuleId: null });
  });

  it("is deterministic: same inputs, same verdict", () => {
    const a = decide(BASIC, call("send_email"), TAINTED);
    for (let i = 0; i < 50; i++) expect(decide(BASIC, call("send_email"), TAINTED)).toEqual(a);
  });
});
