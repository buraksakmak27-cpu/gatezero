import { describe, expect, it } from "vitest";
import {
  DETECTOR_NAMES,
  REDACTED,
  REDACTED_CIRCULAR,
  REDACTED_MAX_DEPTH,
  REDACTED_TOO_LONG,
  REDACTED_UNSUPPORTED,
  redactText,
  redactValue,
  type RedactionConfig,
} from "../../src/audit/index.js";
import { canonicalJson } from "../../src/utils/canonical.js";
import { FAKE } from "./fixtures.js";

const ALL: RedactionConfig = {
  keys: ["token", "authorization", "password", "secret", "api_key"],
  detectors: [...DETECTOR_NAMES],
};
const KEYS_ONLY: RedactionConfig = { keys: ALL.keys, detectors: [] };
const NONE: RedactionConfig = { keys: [], detectors: [] };

describe("key-based redaction", () => {
  it("redacts the whole value of sensitive keys, at any depth, in arrays too", () => {
    const input = {
      owner: "my-org",
      token: "abc",
      nested: { deeper: { password: { any: "structure" } } },
      list: [{ secret: 1 }, { ok: true }],
    };
    expect(redactValue(input, KEYS_ONLY)).toEqual({
      owner: "my-org",
      token: REDACTED,
      nested: { deeper: { password: REDACTED } },
      list: [{ secret: REDACTED }, { ok: true }],
    });
  });

  it("matches case-insensitively, by substring, ignoring separators", () => {
    const input = {
      TOKEN: 1,
      accessToken: 2,
      "X-Api-Key": 3,
      apiKey: 4,
      openai_api_key: 5,
      Authorization: 6,
      client_secret: 7,
      owner: 8,
      tokenizer: 9, // substring match over-redacts by design (safe side)
    };
    expect(redactValue(input, KEYS_ONLY)).toEqual({
      TOKEN: REDACTED,
      accessToken: REDACTED,
      "X-Api-Key": REDACTED,
      apiKey: REDACTED,
      openai_api_key: REDACTED,
      Authorization: REDACTED,
      client_secret: REDACTED,
      owner: 8,
      tokenizer: REDACTED,
    });
  });

  it("ignores configured keys that normalize to empty", () => {
    expect(redactValue({ a: 1 }, { keys: ["--", "_"], detectors: [] })).toEqual({ a: 1 });
  });
});

describe("built-in detectors", () => {
  it.each<[string, string, string]>([
    ["github_token", "classic", FAKE.githubClassic],
    ["github_token", "fine-grained", FAKE.githubFineGrained],
    ["openai_key", "project key", FAKE.openai],
    ["anthropic_key", "api key", FAKE.anthropic],
    ["aws_access_key", "access key id", FAKE.aws],
    ["jwt", "token", FAKE.jwt],
    ["email", "address", FAKE.email],
    ["private_key", "PEM block", FAKE.privateKey],
  ])("detects %s (%s) inside surrounding text", (detector, _label, secret) => {
    const text = `before ${secret} after`;
    expect(redactText(text, ALL)).toBe(`before [REDACTED:${detector}] after`);
  });

  it("only applies enabled detectors", () => {
    const text = `${FAKE.email} ${FAKE.aws}`;
    expect(redactText(text, { keys: [], detectors: ["email"] })).toBe(`[REDACTED:email] ${FAKE.aws}`);
    expect(redactText(text, NONE)).toBe(text);
  });

  it("labels Anthropic keys as anthropic_key even though they also look like sk-*", () => {
    expect(redactText(FAKE.anthropic, ALL)).toBe("[REDACTED:anthropic_key]");
  });

  it("redacts a truncated private key (BEGIN without END) through end of string", () => {
    expect(redactText(`key:\n-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBg`, ALL)).toBe("key:\n[REDACTED:private_key]");
  });

  it("redacts multiple secrets in one string and inside nested structures", () => {
    const input = { body: `token=${FAKE.githubClassic}; cc ${FAKE.email}`, files: [{ content: FAKE.privateKey }] };
    expect(redactValue(input, ALL)).toEqual({
      body: "token=[REDACTED:github_token]; cc [REDACTED:email]",
      files: [{ content: "[REDACTED:private_key]" }],
    });
  });

  it("redacts secrets found in object keys", () => {
    expect(redactValue({ [FAKE.email]: "admin" }, ALL)).toEqual({ "[REDACTED:email]": "admin" });
  });

  it.each([
    "sk-short",
    "ghp_tooShort",
    "AKIA123",
    "not-an-email@",
    "user@localhost",
    "eyJ.not.a.jwt",
    "plain text with no secrets",
  ])("leaves non-secrets alone: %s", (text) => {
    expect(redactText(text, ALL)).toBe(text);
  });

  it("stays fast on adversarial input (no catastrophic backtracking)", () => {
    const hostile = [
      "a".repeat(60_000),
      "a@".repeat(30_000),
      "x@" + "a.".repeat(29_000),
      "eyJ" + "A".repeat(20_000) + "." + "B".repeat(20_000),
      "-----BEGIN PRIVATE KEY-----".repeat(2_000),
      "sk-".repeat(20_000),
      ("ghp_" + "a".repeat(30) + " ").repeat(1_500),
    ];
    for (const text of hostile) {
      const start = performance.now();
      redactText(text, ALL);
      expect(performance.now() - start).toBeLessThan(250);
    }
  });
});

describe("safety properties", () => {
  it("never mutates the input", () => {
    const input = { token: "t", nested: { text: FAKE.email, list: [FAKE.aws, { password: "p" }] } };
    const snapshot = structuredClone(input);
    const output = redactValue(input, ALL);
    expect(input).toEqual(snapshot);
    expect(output).not.toBe(input);
  });

  it("handles circular references without throwing, and output is canonicalizable", () => {
    const input: Record<string, unknown> = { a: 1, list: [] };
    input["self"] = input;
    (input["list"] as unknown[]).push(input);
    const output = redactValue(input, ALL);
    expect(output).toEqual({ a: 1, list: [REDACTED_CIRCULAR], self: REDACTED_CIRCULAR });
    expect(() => canonicalJson(output)).not.toThrow();
  });

  it("keeps shared (non-circular) references", () => {
    const shared = { v: 1 };
    expect(redactValue({ a: shared, b: shared }, ALL)).toEqual({ a: { v: 1 }, b: { v: 1 } });
  });

  it("replaces content beyond maxDepth instead of copying it unscanned", () => {
    let deep: unknown = FAKE.email;
    for (let i = 0; i < 10; i++) deep = { d: deep };
    const output = redactValue(deep, { ...ALL, maxDepth: 3 });
    expect(output).toEqual({ d: { d: { d: REDACTED_MAX_DEPTH } } });
  });

  it("replaces oversized strings instead of scanning them", () => {
    expect(redactValue({ blob: "a".repeat(101) }, { ...ALL, maxStringLength: 100 })).toEqual({ blob: REDACTED_TOO_LONG });
  });

  it("replaces non-JSON values with a marker", () => {
    const output = redactValue(
      { n: Number.NaN, i: Number.POSITIVE_INFINITY, b: 1n, f: () => 1, s: Symbol("x"), d: new Date(0), m: new Map(), u: undefined },
      ALL,
    );
    expect(output).toEqual({
      n: REDACTED_UNSUPPORTED,
      i: REDACTED_UNSUPPORTED,
      b: REDACTED_UNSUPPORTED,
      f: REDACTED_UNSUPPORTED,
      s: REDACTED_UNSUPPORTED,
      d: REDACTED_UNSUPPORTED,
      m: REDACTED_UNSUPPORTED,
      u: undefined,
    });
    expect(() => canonicalJson(output)).not.toThrow();
  });

  it("keeps a literal __proto__ key as data without touching the prototype", () => {
    const output = redactValue(JSON.parse('{"__proto__":{"polluted":true}}'), ALL) as Record<string, unknown>;
    expect(Object.hasOwn(output, "__proto__")).toBe(true);
    expect(Object.getPrototypeOf(output)).toBe(Object.prototype);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  it("passes primitives through", () => {
    expect(redactValue(42, ALL)).toBe(42);
    expect(redactValue(null, ALL)).toBeNull();
    expect(redactValue(true, ALL)).toBe(true);
  });
});
