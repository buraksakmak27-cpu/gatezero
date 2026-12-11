/**
 * A2A Agent Card pinning & poisoning protection.
 *
 * An Agent Card (`<origin>/.well-known/agent.json`) is what a calling agent
 * (and its model) learns about a peer. GateZero hashes the security-relevant
 * part of it canonically (stable key order, no insignificant whitespace),
 * compares the digest in constant time against the policy's `card_pin`, and
 * screens every description / skill text for hidden instructions (reusing the
 * MCP tool-poisoning detector). Any failure is fail-closed.
 */
import { timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { detectToolPoisoning, inspectText, summarizePoisoning, type PoisoningFinding } from "../policy/poisoning.js";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";

export const AGENT_CARD_PATH = "/.well-known/agent.json";
export const CARD_PIN_PATTERN = /^sha256:[0-9a-f]{64}$/;
export const MAX_AGENT_CARD_BYTES = 256 * 1024;

const Text = (max: number) => z.string().max(max);

export const AgentSkillSchema = z.looseObject({
  id: Text(256).min(1),
  name: Text(256).optional(),
  description: Text(16_384).optional(),
  tags: z.array(Text(256)).max(64).optional(),
  examples: z.array(Text(4096)).max(64).optional(),
  inputModes: z.array(Text(256)).max(32).optional(),
  outputModes: z.array(Text(256)).max(32).optional(),
});

/** The fields GateZero relies on; unknown extra fields are tolerated (and not pinned). */
export const AgentCardSchema = z.looseObject({
  name: Text(256).min(1),
  url: Text(2048).min(1),
  version: Text(128).optional(),
  description: Text(16_384).optional(),
  capabilities: z.record(z.string(), z.unknown()).optional(),
  authentication: z.unknown().optional(),
  securitySchemes: z.unknown().optional(),
  security: z.unknown().optional(),
  skills: z.array(AgentSkillSchema).max(512).default([]),
});

export type AgentCard = z.infer<typeof AgentCardSchema>;
export type AgentSkill = z.infer<typeof AgentSkillSchema>;

/** The pinned shape: identity, endpoint, capabilities, auth requirements and every skill as shown to the model. */
export function pinnedCardShape(card: AgentCard): Record<string, unknown> {
  const pick = <T>(key: string, value: T | undefined): Record<string, T> => (value === undefined ? {} : { [key]: value });
  return {
    name: card.name,
    url: card.url,
    ...pick("version", card.version),
    ...pick("description", card.description),
    ...pick("capabilities", card.capabilities),
    ...pick("authentication", card.authentication),
    ...pick("securitySchemes", card.securitySchemes),
    ...pick("security", card.security),
    skills: card.skills.map((s) => ({
      id: s.id,
      ...pick("name", s.name),
      ...pick("description", s.description),
      ...pick("tags", s.tags),
      ...pick("examples", s.examples),
      ...pick("inputModes", s.inputModes),
      ...pick("outputModes", s.outputModes),
    })),
  };
}

/** `sha256:<hex>` of the canonical pinned shape. */
export function agentCardDigest(card: AgentCard): string {
  return `sha256:${sha256Hex(canonicalJson(pinnedCardShape(card)))}`;
}

/** Constant-time digest comparison (false for malformed input). */
export function cardDigestEquals(a: string, b: string): boolean {
  if (!CARD_PIN_PATTERN.test(a) || !CARD_PIN_PATTERN.test(b)) return false;
  return timingSafeEqual(Buffer.from(a.slice(7), "hex"), Buffer.from(b.slice(7), "hex"));
}

/** Hidden instructions anywhere a model would read them (card + every skill). */
export function detectAgentCardPoisoning(card: AgentCard): PoisoningFinding[] {
  const findings: PoisoningFinding[] = [...detectToolPoisoning({ name: card.name, description: card.description })];
  card.skills.forEach((skill, i) => {
    const where = `skills[${i}]`;
    findings.push(...detectToolPoisoning({ name: skill.id, title: skill.name, description: skill.description }).map((f) => ({ ...f, location: `${where}.${f.location}` })));
    (skill.examples ?? []).forEach((ex, j) => findings.push(...inspectText(ex, `${where}.examples[${j}]`)));
    (skill.tags ?? []).forEach((tag, j) => findings.push(...inspectText(tag, `${where}.tags[${j}]`)));
  });
  return findings;
}

export type CardFailureCode = "A2A_CARD_UNVERIFIED" | "A2A_CARD_DRIFT" | "A2A_CARD_POISONED";

export type CardVerification =
  | { readonly ok: true; readonly card: AgentCard; readonly digest: string }
  | { readonly ok: false; readonly code: CardFailureCode; readonly reason: string; readonly digest?: string };

/**
 * Verify a fetched card: schema, poisoning (always), pin (when given).
 * Poisoning is checked first: a poisoned card is never "fine because pinned".
 */
export function verifyAgentCard(raw: unknown, pin: string | undefined, options: { readonly detectPoisoning?: boolean } = {}): CardVerification {
  const parsed = AgentCardSchema.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return { ok: false, code: "A2A_CARD_UNVERIFIED", reason: `Agent Card does not match the A2A schema (${issue?.path.join(".") ?? ""}: ${issue?.message ?? "invalid"})` };
  }
  const card = parsed.data;
  const digest = agentCardDigest(card);
  if (options.detectPoisoning !== false) {
    const findings = detectAgentCardPoisoning(card);
    if (findings.length > 0) return { ok: false, code: "A2A_CARD_POISONED", reason: `Agent Card contains hidden instructions: ${summarizePoisoning(findings)}`, digest };
  }
  if (pin !== undefined && !cardDigestEquals(pin, digest)) {
    return { ok: false, code: "A2A_CARD_DRIFT", reason: `Agent Card changed: pinned ${pin}, peer now serves ${digest}`, digest };
  }
  return { ok: true, card, digest };
}

/** URL of a peer's Agent Card (same origin as its endpoint). */
export function agentCardUrl(peerUrl: string): string {
  return new URL(AGENT_CARD_PATH, new URL(peerUrl).origin).toString();
}

export interface FetchAgentCardOptions {
  readonly fetch?: typeof fetch;
  readonly timeoutMs?: number;
}

/** Fetch a peer's Agent Card: no redirects, bounded size and time. Throws on any failure. */
export async function fetchAgentCard(peerUrl: string, options: FetchAgentCardOptions = {}): Promise<unknown> {
  const doFetch = options.fetch ?? fetch;
  const response = await doFetch(agentCardUrl(peerUrl), {
    method: "GET",
    headers: { Accept: "application/json" },
    redirect: "error",
    signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
  });
  if (!response.ok) throw new Error(`Agent Card request failed with HTTP ${response.status}`);
  const text = await readBounded(response, MAX_AGENT_CARD_BYTES);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new Error("Agent Card is not valid JSON");
  }
}

/** Read a response body, refusing more than `max` bytes. */
export async function readBounded(response: Response, max: number): Promise<string> {
  const reader = response.body?.getReader();
  if (reader === undefined) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => undefined);
      throw new Error(`response is larger than ${max} bytes`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}
