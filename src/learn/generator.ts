/**
 * Zero-friction draft policy generator.
 *
 * Input: tool NAMES (plus optional `tools/list` annotations). There is no
 * input for argument values, so none can ever end up in the YAML.
 *
 * Classification is conservative and name-based:
 *   destructive (delete/remove/drop/destroy/truncate/purge anywhere in the
 *     name, or annotations.destructiveHint === true)  -> deny
 *   read-only (starts with get/list/read/describe/fetch/search, has no
 *     mutating word, and is not annotated readOnlyHint: false) -> allow
 *   everything else (writes, unknown verbs)          -> require_approval
 * Annotations come from the (untrusted) downstream server, so they can only
 * make a tool MORE restricted, never less.
 *
 * Tool names that cannot be expressed literally in a policy (glob
 * characters, unsupported characters, too long) are skipped and therefore
 * fall under `default: deny`.
 *
 * The rendered YAML is validated with `parsePolicy()` before it is returned.
 */
import { Document } from "yaml";
import { DETECTOR_NAMES } from "../audit/detectors.js";
import { globMatch, MAX_GLOB_PATTERN_LENGTH } from "../policy/glob.js";
import { parsePolicy, type LoadedPolicy } from "../policy/loader.js";

export const DESTRUCTIVE_PATTERNS = ["delete_*", "*_delete", "remove_*", "drop_*", "destroy_*", "truncate_*", "purge_*"] as const;

const DESTRUCTIVE_WORDS = new Set(["delete", "remove", "drop", "destroy", "truncate", "purge", "erase", "wipe", "rm", "unlink", "kill"]);
const READ_VERBS = new Set(["get", "list", "read", "describe", "fetch", "search"]);
const MUTATING_WORDS = new Set([
  "create", "update", "set", "put", "post", "write", "edit", "add", "insert", "upsert", "merge", "push", "move", "rename",
  "send", "exec", "execute", "run", "apply", "patch", "modify", "replace", "upload", "commit", "approve", "grant", "invite",
  "transfer", "pay", "deploy", "publish", "restore", "reset", "revoke", "close", "open", "lock", "unlock", "assign", "fork",
  "or", // e.g. get_or_create
]);

/** Tool names usable as LITERAL policy entries (no glob characters). */
const LITERAL_TOOL_NAME = /^[A-Za-z0-9_.\-/:]+$/;

export interface ToolAnnotations {
  readonly readOnlyHint?: boolean;
  readonly destructiveHint?: boolean;
}

export interface ObservedTool {
  readonly name: string;
  readonly annotations?: ToolAnnotations;
}

export type ToolClass = "destructive" | "read" | "write";

export interface DraftPolicyInput {
  readonly serverId: string;
  readonly command: string;
  readonly args?: readonly string[];
  readonly observedTools: readonly (string | ObservedTool)[];
  /** Env var names the downstream server needs; recorded as `{ from: env }` credentials (names only). */
  readonly credentialEnv?: readonly string[];
  readonly policyName?: string;
  /** Shown in the header comment (default: now). */
  readonly generatedAt?: Date;
}

export interface DraftPolicyResult {
  readonly yaml: string;
  readonly loaded: LoadedPolicy;
  readonly classification: {
    readonly destructive: readonly string[];
    readonly read: readonly string[];
    readonly write: readonly string[];
    readonly skipped: readonly { readonly name: string; readonly reason: string }[];
  };
}

/** Split snake_case / kebab-case / dotted / camelCase names into lowercase words. */
export function toolWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length > 0);
}

export function classifyTool(name: string, annotations: ToolAnnotations = {}): ToolClass {
  const words = toolWords(name);
  if (annotations.destructiveHint === true || words.some((w) => DESTRUCTIVE_WORDS.has(w))) return "destructive";
  if (DESTRUCTIVE_PATTERNS.some((p) => globMatch(p, name))) return "destructive";
  const [verb, ...rest] = words;
  const readName = verb !== undefined && READ_VERBS.has(verb) && !rest.some((w) => MUTATING_WORDS.has(w));
  if (readName && annotations.readOnlyHint !== false) return "read";
  return "write";
}

function skipReason(name: string): string | null {
  if (name.length === 0) return "empty name";
  if (name.length > MAX_GLOB_PATTERN_LENGTH) return `longer than ${MAX_GLOB_PATTERN_LENGTH} characters`;
  if (name.includes("*") || name.includes("?")) return "contains glob characters (would widen the rule)";
  if (!LITERAL_TOOL_NAME.test(name)) return "contains characters a policy cannot express";
  return null;
}

/** Merge observations by name; annotations only ever tighten. */
function mergeObservations(observed: readonly (string | ObservedTool)[]): Map<string, ToolAnnotations> {
  const tools = new Map<string, ToolAnnotations>();
  for (const item of observed) {
    const tool: ObservedTool = typeof item === "string" ? { name: item } : item;
    const prev = tools.get(tool.name) ?? {};
    const a = tool.annotations ?? {};
    tools.set(tool.name, {
      ...(prev.destructiveHint === true || a.destructiveHint === true ? { destructiveHint: true } : {}),
      ...(prev.readOnlyHint === false || a.readOnlyHint === false ? { readOnlyHint: false } : {}),
    });
  }
  return tools;
}

export function generateDraftPolicy(input: DraftPolicyInput): DraftPolicyResult {
  const destructive: string[] = [];
  const read: string[] = [];
  const write: string[] = [];
  const skipped: { name: string; reason: string }[] = [];

  const tools = mergeObservations(input.observedTools);
  for (const name of [...tools.keys()].sort()) {
    const reason = skipReason(name);
    if (reason !== null) {
      skipped.push({ name: name.slice(0, 80), reason });
      continue;
    }
    const cls = classifyTool(name, tools.get(name));
    (cls === "destructive" ? destructive : cls === "read" ? read : write).push(name);
  }

  const server = input.serverId;
  const denyTools = [...DESTRUCTIVE_PATTERNS, ...destructive.filter((n) => !DESTRUCTIVE_PATTERNS.some((p) => globMatch(p, n)))];
  const rules: Record<string, unknown>[] = [
    {
      id: "deny-destructive",
      effect: "deny",
      server,
      tools: denyTools,
      reason: "Destructive operations are prohibited (generated by gatezero learn).",
    },
  ];
  if (write.length > 0) {
    rules.push({
      id: "approve-writes",
      effect: "require_approval",
      server,
      tools: write,
      approval: { ttl_seconds: 300, single_use: true },
      reason: "Writes and unclassified tools require a human approval (generated by gatezero learn).",
    });
  }
  if (read.length > 0) {
    rules.push({
      id: "allow-reads",
      effect: "allow",
      server,
      tools: read,
      reason: "Read-only tools observed during learning (generated by gatezero learn).",
    });
  }

  const credentials = Object.fromEntries([...new Set(input.credentialEnv ?? [])].sort().map((name) => [name, { from: "env", key: name }]));
  const policy = {
    version: 1,
    name: input.policyName ?? `${server}-learned`,
    description: `Draft generated by gatezero learn from ${tools.size} observed tool(s). Review before use.`,
    default: "deny",
    servers: {
      [server]: {
        command: input.command,
        args: [...(input.args ?? [])],
        ...(Object.keys(credentials).length > 0 ? { credentials } : {}),
      },
    },
    rules,
    limits: { max_calls_per_minute: 60, max_consecutive_denies: 5 },
    audit: {
      sink: "file",
      path: "./logs/gatezero-audit.jsonl",
      hash_chain: true,
      redact: { keys: ["token", "authorization", "password", "secret", "api_key", "cookie"], detectors: [...DETECTOR_NAMES] },
    },
  };

  const doc = new Document(policy);
  doc.commentBefore = [
    ` GateZero DRAFT policy, generated by \`gatezero learn\` on ${(input.generatedAt ?? new Date()).toISOString()}.`,
    " REVIEW BEFORE USE. Only tool NAMES were observed; no argument values are stored here.",
    " - allow-reads only lists tools observed with read-only names; add argument conditions where needed.",
    " - Every unlisted tool is denied (default: deny).",
    " - limits.max_consecutive_denies trips the circuit breaker, which stays tripped until",
    "   `gatezero kill-switch reset` (add limits.cooldown_seconds for an automatic reset).",
    ...(skipped.length > 0 ? [` - Skipped (denied by default): ${skipped.map((s) => `${s.name} (${s.reason})`).join("; ")}`] : []),
  ].join("\n");
  const yaml = doc.toString({ lineWidth: 0 });

  const result = parsePolicy(yaml);
  if (!result.ok) throw new Error(`Generated policy failed validation: ${result.error.message}`);
  return { yaml, loaded: result.value, classification: { destructive, read, write, skipped } };
}
