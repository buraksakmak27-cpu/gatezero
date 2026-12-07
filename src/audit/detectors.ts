/**
 * Built-in secret / PII detectors.
 *
 * Policies can only enable detectors by name; they cannot supply regular
 * expressions. Every pattern below is written to be safe on hostile input:
 * - every quantifier is bounded,
 * - no nested quantifiers and no ambiguous alternations,
 * - adjacent character classes are disjoint or separated by a literal, so a
 *   failed match cannot backtrack exponentially,
 * - a fixed-width lookbehind anchors each match at the start of a token, so
 *   the engine does not re-scan the same run from every offset.
 * Callers additionally cap the length of scanned strings (see redactor.ts).
 */

export const DETECTOR_NAMES = [
  "github_token",
  "openai_key",
  "anthropic_key",
  "aws_access_key",
  "jwt",
  "private_key",
  "email",
] as const;

export type DetectorName = (typeof DETECTOR_NAMES)[number];

const TOKEN_START = "(?<![A-Za-z0-9_-])";

const PATTERNS: Readonly<Record<DetectorName, RegExp>> = {
  // PEM private keys (RSA, EC, OPENSSH, ENCRYPTED, PKCS#8 ...). A BEGIN line
  // with no matching END (truncated key) is redacted through end of string.
  private_key:
    /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|[\s\S]*$)/g,
  // sk-ant-api03-..., sk-ant-admin01-...
  anthropic_key: new RegExp(`${TOKEN_START}sk-ant-[A-Za-z0-9_-]{20,512}`, "g"),
  // sk-..., sk-proj-..., sk-svcacct-..., sk-admin-...
  openai_key: new RegExp(`${TOKEN_START}sk-[A-Za-z0-9_-]{20,512}`, "g"),
  // Classic (ghp_, gho_, ghu_, ghs_, ghr_) and fine-grained (github_pat_) tokens.
  github_token: new RegExp(`${TOKEN_START}(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})`, "g"),
  // Long-term (AKIA) and temporary (ASIA) access key IDs, plus other AWS key-id prefixes.
  aws_access_key: /(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])/g,
  // header.payload.signature, header always starts with base64url("{\"") = "eyJ".
  jwt: new RegExp(`${TOKEN_START}eyJ[A-Za-z0-9_-]{5,8192}\\.[A-Za-z0-9_-]{2,8192}\\.[A-Za-z0-9_-]{0,8192}`, "g"),
  email: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,63}(?![A-Za-z0-9-])/g,
};

/**
 * Application order matters: more specific detectors run first so that, e.g.,
 * an Anthropic key is labelled `anthropic_key` rather than `openai_key`, and
 * a PEM block is removed before its base64 body is inspected by others.
 */
const APPLICATION_ORDER: readonly DetectorName[] = [
  "private_key",
  "anthropic_key",
  "openai_key",
  "github_token",
  "aws_access_key",
  "jwt",
  "email",
];

export const redactionMarker = (name: DetectorName): string => `[REDACTED:${name}]`;

/** Replace every match of the enabled detectors in `text`. Pure. */
export function applyDetectors(text: string, enabled: ReadonlySet<DetectorName>): string {
  let result = text;
  for (const name of APPLICATION_ORDER) {
    if (!enabled.has(name)) continue;
    const pattern = PATTERNS[name];
    pattern.lastIndex = 0;
    result = result.replace(pattern, redactionMarker(name));
  }
  return result;
}
