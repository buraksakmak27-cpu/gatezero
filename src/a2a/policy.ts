/**
 * Deterministic A2A authorization: `(a2a config, request, context) -> decision`.
 *
 * Pure: no I/O, no clock. Agent Card verification (which needs the network)
 * happens in the gateway before dispatch; this function decides whether a
 * task may be sent at all.
 *
 * Precedence (first match wins, everything else is a deny):
 *   unknown method / no a2a section / unknown peer  -> deny
 *   tainted session without allow_tainted_outbound  -> deny (TAINT_VIOLATION)
 *   dispatch without an allowed skill                -> deny (A2A_SKILL_DENIED)
 *   require_approval                                 -> require_approval
 *   otherwise                                        -> allow
 */
import { globMatch } from "../policy/glob.js";
import type { A2AConfig, A2APeer } from "../policy/schema.js";
import type { SessionIntegrity } from "../ifc/session.js";

/** JSON-RPC methods GateZero proxies. Anything else is denied. */
export const A2A_METHODS = ["message/send", "tasks/send", "tasks/get", "tasks/cancel"] as const;
export type A2AMethod = (typeof A2A_METHODS)[number];

/** Methods that hand a new task / message (and its content) to the peer. */
export const A2A_DISPATCH_METHODS: ReadonlySet<string> = new Set(["message/send", "tasks/send"]);

export type A2ADenyCode = "A2A_METHOD_DENIED" | "A2A_PEER_DENIED" | "A2A_SKILL_DENIED" | "TAINT_VIOLATION";

export interface A2ARequestFacts {
  readonly peerId: string;
  readonly method: string;
  /** Skill id requested (metadata.skillId), if any. */
  readonly skill: string | undefined;
}

export interface A2AContext {
  readonly integrity: SessionIntegrity;
}

export type A2ADecision =
  | { readonly effect: "allow" | "require_approval"; readonly peer: A2APeer; readonly ruleId: string; readonly reason: string }
  | { readonly effect: "deny"; readonly code: A2ADenyCode; readonly ruleId: string | null; readonly reason: string };

export const isA2AMethod = (method: string): method is A2AMethod => (A2A_METHODS as readonly string[]).includes(method);

export function authorizeA2A(config: A2AConfig | undefined, request: A2ARequestFacts, context: A2AContext): A2ADecision {
  const deny = (code: A2ADenyCode, reason: string, ruleId: string | null = null): A2ADecision => ({ effect: "deny", code, ruleId, reason: `${code}: ${reason}` });
  if (!isA2AMethod(request.method)) return deny("A2A_METHOD_DENIED", `method "${request.method.slice(0, 64)}" is not an A2A method GateZero proxies`);
  if (config === undefined) return deny("A2A_PEER_DENIED", "the policy has no a2a section (default deny)");
  const peer = Object.hasOwn(config.peers, request.peerId) ? config.peers[request.peerId] : undefined;
  if (peer === undefined) return deny("A2A_PEER_DENIED", `peer "${request.peerId.slice(0, 64)}" is not in a2a.peers`);
  const ruleId = `a2a:${request.peerId}`;

  if (context.integrity === "untrusted" && !peer.allow_tainted_outbound) {
    return deny("TAINT_VIOLATION", `this session has ingested untrusted data; peer "${request.peerId}" does not allow tainted outbound tasks`, ruleId);
  }
  if (A2A_DISPATCH_METHODS.has(request.method)) {
    const allowed = peer.allowed_skills;
    if (allowed === undefined) {
      if (config.default !== "allow") return deny("A2A_SKILL_DENIED", `peer "${request.peerId}" has no allowed_skills and a2a.default is deny`, ruleId);
    } else if (request.skill === undefined) {
      if (!allowed.includes("*")) return deny("A2A_SKILL_DENIED", "the task names no skill (metadata.skillId); only an explicit \"*\" allows that", ruleId);
    } else if (!allowed.some((pattern) => globMatch(pattern, request.skill ?? ""))) {
      return deny("A2A_SKILL_DENIED", `skill "${request.skill.slice(0, 128)}" is not in allowed_skills of peer "${request.peerId}"`, ruleId);
    }
  }
  if (peer.require_approval) return { effect: "require_approval", peer, ruleId, reason: `Tasks to peer "${request.peerId}" need a human approval` };
  return { effect: "allow", peer, ruleId, reason: `Peer "${request.peerId}" ${request.skill !== undefined ? `skill "${request.skill}"` : request.method} allowed` };
}

/** The skill a task targets: `params.metadata.skillId`, or the message's `metadata.skillId`. */
export function extractSkill(params: Readonly<Record<string, unknown>>): string | undefined {
  const fromMeta = (value: unknown): string | undefined => {
    if (typeof value !== "object" || value === null) return undefined;
    const id = (value as Record<string, unknown>)["skillId"];
    return typeof id === "string" && id.length > 0 && id.length <= 256 ? id : undefined;
  };
  const message = params["message"];
  return fromMeta(params["metadata"]) ?? (typeof message === "object" && message !== null ? fromMeta((message as Record<string, unknown>)["metadata"]) : undefined);
}

/** Declared cost of a task in integer cents (`metadata.cost_cents`): undefined if absent, null if invalid. */
export function extractCostCents(params: Readonly<Record<string, unknown>>): number | null | undefined {
  const meta = params["metadata"];
  if (typeof meta !== "object" || meta === null || !Object.hasOwn(meta, "cost_cents")) return undefined;
  const v = (meta as Record<string, unknown>)["cost_cents"];
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null;
}
