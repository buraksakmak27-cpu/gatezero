/**
 * MCP tool schema pinning: a stable digest of what an agent is told about a tool.
 *
 * The digest covers exactly the fields that steer the model and shape its
 * calls: `name`, `description` and `inputSchema`. It is the SHA-256 of their
 * canonical JSON (sorted keys, no insignificant whitespace), so key order or
 * formatting changes do not move it, while a single changed character in the
 * description does (rug-pull / tool-poisoning detection).
 *
 * Format: `sha256:<64 lowercase hex>`.
 */
import { canonicalJson, sha256Hex } from "../utils/canonical.js";

export const TOOL_PIN_PREFIX = "sha256:";
export const TOOL_PIN_PATTERN = /^sha256:[0-9a-f]{64}$/;

/** The parts of an MCP tool definition that are pinned. Extra fields are ignored. */
export interface ToolDefinition {
  readonly name: string;
  readonly description?: string | undefined;
  readonly inputSchema?: unknown;
}

/** The exact object that is hashed (absent fields are omitted, not null). */
export function pinnedToolShape(tool: ToolDefinition): Record<string, unknown> {
  return {
    name: tool.name,
    ...(tool.description !== undefined ? { description: tool.description } : {}),
    ...(tool.inputSchema !== undefined ? { inputSchema: tool.inputSchema } : {}),
  };
}

/**
 * `sha256:<hex>` digest of a tool definition. Throws `CanonicalizationError`
 * for values that have no canonical form (callers treat that as a mismatch).
 */
export function toolSchemaDigest(tool: ToolDefinition): string {
  return `${TOOL_PIN_PREFIX}${sha256Hex(canonicalJson(pinnedToolShape(tool)))}`;
}

/** Narrow an untrusted `tools/list` entry to a ToolDefinition (null if it has no string name). */
export function asToolDefinition(value: unknown): ToolDefinition | null {
  if (typeof value !== "object" || value === null) return null;
  const v = value as Record<string, unknown>;
  if (typeof v["name"] !== "string") return null;
  return {
    name: v["name"],
    ...(typeof v["description"] === "string" ? { description: v["description"] } : {}),
    ...(v["inputSchema"] !== undefined ? { inputSchema: v["inputSchema"] } : {}),
  };
}

/** Schema pinning as it applies to one server (merged policy-wide + per-server pins). */
export interface EffectivePinning {
  readonly mode: "enforce" | "warn";
  readonly detectPoisoning: boolean;
  /** Tool name -> pinned digest (per-server pins override policy-wide ones). */
  readonly pins: ReadonlyMap<string, string>;
}

interface PinningSource {
  readonly schema_pinning?: { readonly mode: "enforce" | "warn"; readonly pins: Readonly<Record<string, string>>; readonly detect_tool_poisoning: boolean } | undefined;
  readonly servers: Readonly<Record<string, { readonly schema_pins?: Readonly<Record<string, string>> | undefined }>>;
}

/**
 * Effective pinning for `serverId`, or undefined when the policy does not use
 * schema pinning at all (no `schema_pinning` block and no `schema_pins` on the
 * server): then tools/list and tools/call behave exactly as before.
 */
export function effectivePinning(policy: PinningSource, serverId: string): EffectivePinning | undefined {
  const block = policy.schema_pinning;
  const serverPins = Object.hasOwn(policy.servers, serverId) ? policy.servers[serverId]?.schema_pins : undefined;
  if (block === undefined && serverPins === undefined) return undefined;
  const pins = new Map<string, string>();
  for (const [tool, digest] of Object.entries(block?.pins ?? {})) pins.set(tool, digest);
  for (const [tool, digest] of Object.entries(serverPins ?? {})) pins.set(tool, digest);
  return { mode: block?.mode ?? "enforce", detectPoisoning: block?.detect_tool_poisoning ?? true, pins };
}
