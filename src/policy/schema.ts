/**
 * Strict Zod v4 schema for GateZero policy files.
 *
 * Design rules:
 * - Every object is strict: unknown keys are rejected, so a typo in a security
 *   policy can never be silently ignored.
 * - `default` can only be "deny" (fail-closed).
 * - Conditions use a fixed set of linear-time operators; no user regex.
 * - Names that could be used for prototype pollution are rejected wherever a
 *   user-controlled string becomes an object key or a lookup path.
 */
import { z } from "zod";
import { DETECTOR_NAMES } from "../audit/detectors.js";
import { TaintLabelSchema } from "../ifc/session.js";
import { MAX_GLOB_PATTERN_LENGTH } from "./glob.js";
import { TOOL_PIN_PATTERN } from "./toolpin.js";

/** Path segments / record keys that must never be used as object keys. */
export const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

const notForbiddenKey = (value: string): boolean => !FORBIDDEN_KEYS.has(value);
const FORBIDDEN_KEY_MESSAGE = "Reserved name (__proto__, constructor, prototype) is not allowed";

// ---------------------------------------------------------------------------
// Primitive building blocks
// ---------------------------------------------------------------------------

const IdentifierSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_-]*$/, "Must contain only letters, digits, '_' and '-', starting with a letter or digit");

export const ServerIdSchema = IdentifierSchema.refine(notForbiddenKey, FORBIDDEN_KEY_MESSAGE);

export const RuleIdSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/, "Must contain only letters, digits, '_', '.' and '-'");

const EnvVarNameSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z_][A-Za-z0-9_]*$/, "Must be a valid environment variable name")
  .refine(notForbiddenKey, FORBIDDEN_KEY_MESSAGE);

/** Glob pattern for tool names: MCP tool-name characters plus `*` and `?`. */
export const ToolPatternSchema = z
  .string()
  .min(1)
  .max(MAX_GLOB_PATTERN_LENGTH)
  .regex(/^[A-Za-z0-9_.\-/:*?]+$/, "Tool pattern may contain only letters, digits, '_', '.', '-', '/', ':', '*' and '?'");

/**
 * Dot-separated argument path, e.g. `owner` or `pull_request.base`.
 * Each segment is a plain identifier; prototype-pollution names are rejected.
 */
export const ArgPathSchema = z
  .string()
  .min(1)
  .max(256)
  .regex(/^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/, "Argument path must be dot-separated segments of letters, digits, '_' or '-'")
  .refine((path) => path.split(".").every(notForbiddenKey), "Argument path contains a reserved segment (__proto__, constructor, prototype)")
  .refine((path) => path.split(".").length <= 16, "Argument path may have at most 16 segments");

const FiniteNumberSchema = z.number().refine(Number.isFinite, "Must be a finite number");
const ScalarSchema = z.union([z.string().max(1024), FiniteNumberSchema, z.boolean()]);
const ScalarListSchema = z.array(ScalarSchema).min(1).max(256);
const AffixSchema = z.string().min(1).max(1024);
const GlobPatternSchema = z.string().min(1).max(MAX_GLOB_PATTERN_LENGTH);

export type Scalar = z.infer<typeof ScalarSchema>;

// ---------------------------------------------------------------------------
// Conditions
// ---------------------------------------------------------------------------

/** Normalized condition used by the evaluator: exactly one operator per condition. */
export type Condition =
  | { readonly arg: string; readonly op: "equals" | "not_equals"; readonly value: Scalar }
  | { readonly arg: string; readonly op: "in" | "not_in"; readonly value: readonly Scalar[] }
  | { readonly arg: string; readonly op: "starts_with" | "ends_with" | "glob"; readonly value: string }
  | { readonly arg: string; readonly op: "gt" | "gte" | "lt" | "lte"; readonly value: number };

export type ConditionOperator = Condition["op"];

export const CONDITION_OPERATORS: readonly ConditionOperator[] = [
  "equals",
  "not_equals",
  "in",
  "not_in",
  "starts_with",
  "ends_with",
  "glob",
  "gt",
  "gte",
  "lt",
  "lte",
];

/**
 * YAML form: `{ arg: <path>, <operator>: <value> }` with exactly one operator.
 * Parsed into the normalized `Condition` shape.
 */
export const ConditionSchema = z
  .strictObject({
    arg: ArgPathSchema,
    equals: ScalarSchema.optional(),
    not_equals: ScalarSchema.optional(),
    in: ScalarListSchema.optional(),
    not_in: ScalarListSchema.optional(),
    starts_with: AffixSchema.optional(),
    ends_with: AffixSchema.optional(),
    glob: GlobPatternSchema.optional(),
    gt: FiniteNumberSchema.optional(),
    gte: FiniteNumberSchema.optional(),
    lt: FiniteNumberSchema.optional(),
    lte: FiniteNumberSchema.optional(),
  })
  .transform((raw, ctx): Condition => {
    const { arg } = raw;
    const found: Condition[] = [];
    if (raw.equals !== undefined) found.push({ arg, op: "equals", value: raw.equals });
    if (raw.not_equals !== undefined) found.push({ arg, op: "not_equals", value: raw.not_equals });
    if (raw.in !== undefined) found.push({ arg, op: "in", value: raw.in });
    if (raw.not_in !== undefined) found.push({ arg, op: "not_in", value: raw.not_in });
    if (raw.starts_with !== undefined) found.push({ arg, op: "starts_with", value: raw.starts_with });
    if (raw.ends_with !== undefined) found.push({ arg, op: "ends_with", value: raw.ends_with });
    if (raw.glob !== undefined) found.push({ arg, op: "glob", value: raw.glob });
    if (raw.gt !== undefined) found.push({ arg, op: "gt", value: raw.gt });
    if (raw.gte !== undefined) found.push({ arg, op: "gte", value: raw.gte });
    if (raw.lt !== undefined) found.push({ arg, op: "lt", value: raw.lt });
    if (raw.lte !== undefined) found.push({ arg, op: "lte", value: raw.lte });

    const [only, ...rest] = found;
    if (only === undefined || rest.length > 0) {
      ctx.addIssue({
        code: "custom",
        message: `Condition must specify exactly one operator (${CONDITION_OPERATORS.join(", ")}); found ${found.length === 0 ? "none" : found.map((c) => c.op).join(", ")}`,
      });
      return z.NEVER;
    }
    return only;
  });

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

export const ApprovalConfigSchema = z.strictObject({
  /** How long a granted approval stays valid. Kept short by design (max 1h). */
  ttl_seconds: z.number().int().min(1).max(3600),
  /** Approvals are always single-use in v0.1. */
  single_use: z.literal(true).default(true),
});

export type ApprovalConfig = z.infer<typeof ApprovalConfigSchema>;

const ruleBase = {
  id: RuleIdSchema,
  server: ServerIdSchema,
  tools: z.array(ToolPatternSchema).min(1).max(256),
  conditions: z.array(ConditionSchema).max(64).optional(),
  reason: z.string().min(1).max(512),
};

/** What happens when a call that needs a trusted context arrives from a tainted session. */
export const OnTaintedSchema = z.enum(["deny", "require_approval"]);
export type OnTainted = z.infer<typeof OnTaintedSchema>;

/**
 * Information Flow Control annotations (allow / require_approval rules only:
 * a deny rule never lets anything through, so it has no flow to describe).
 * - untrusted_source: the tool brings external, attacker-controllable data
 *   into the agent's context (emails, web pages, issues). Running it taints
 *   the session.
 * - taint_labels: provenance labels recorded with the taint (e.g. external-email).
 * - requires_trusted_context: the tool mutates state or sends data out; it is
 *   structurally blocked once the session is tainted (see on_tainted).
 * - read_only: with `isolate_untrusted_flow`, exempts the tool from the
 *   trusted-context requirement (it neither mutates state nor egresses data).
 * - on_tainted: deny (default, strict non-interference) or require_approval
 *   (one-shot human declassification of exactly this call).
 */
const flowFields = {
  untrusted_source: z.boolean().optional(),
  taint_labels: z.array(TaintLabelSchema).min(1).max(16).optional(),
  requires_trusted_context: z.boolean().optional(),
  read_only: z.boolean().optional(),
  on_tainted: OnTaintedSchema.optional(),
};

// --- Accountability & reversibility -----------------------------------------

/** Who answers for calls authorized by this rule; optional liability cap in integer minor units. */
export const RuleAccountabilitySchema = z
  .strictObject({
    owner: z.string().min(1).max(128),
    liability_cap_cents: z.number().int().min(0).refine(Number.isSafeInteger, "Must be a safe integer").optional(),
    currency: z.string().regex(/^[A-Z]{3}$/, "Must be a 3-letter uppercase currency code (e.g. USD)").optional(),
  })
  .refine((a) => (a.liability_cap_cents === undefined) === (a.currency === undefined), "liability_cap_cents and currency must be given together");

/** `$args.<path>` (the original call's arguments) or `$result.<path>` (its structured result). */
export const CompensationSourceSchema = z
  .string()
  .max(300)
  .regex(/^\$(args|result)\.[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/, "Must be $args.<path> or $result.<path>")
  .refine((ref) => ref.split(".").slice(1).every(notForbiddenKey), "Path contains a reserved segment (__proto__, constructor, prototype)")
  .refine((ref) => ref.split(".").length <= 17, "Path may have at most 16 segments");

const CompensationArgNameSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9_-]+$/, "Argument names may contain only letters, digits, '_' and '-'")
  .refine(notForbiddenKey, FORBIDDEN_KEY_MESSAGE);

/** Default time a compensation stays executable after the original call (7 days). */
export const DEFAULT_COMPENSATION_WINDOW_SECONDS = 7 * 24 * 3600;

export const CompensationSpecSchema = z.strictObject({
  /** Compensating tool on the same server (an exact name, no globs). */
  tool: z.string().min(1).max(256).regex(/^[A-Za-z0-9_.\-/:]+$/, "Must be an exact tool name"),
  /** Compensating argument name -> where its value comes from. */
  arg_map: z
    .record(CompensationArgNameSchema, CompensationSourceSchema)
    .refine((m) => Object.keys(m).length >= 1 && Object.keys(m).length <= 32, "arg_map must have 1-32 entries"),
  window_seconds: z.number().int().min(1).max(366 * 24 * 3600).optional(),
});

export type CompensationSpec = z.infer<typeof CompensationSpecSchema>;
export type RuleAccountability = z.infer<typeof RuleAccountabilitySchema>;

const accountabilityFields = {
  accountability: RuleAccountabilitySchema.optional(),
  /** Default inferred: read_only -> reversible; compensation -> compensable; else irreversible. */
  reversibility: z.enum(["reversible", "compensable", "irreversible"]).optional(),
  compensation: CompensationSpecSchema.optional(),
};

export const DenyRuleSchema = z.strictObject({ ...ruleBase, effect: z.literal("deny") });
export const AllowRuleSchema = z.strictObject({ ...ruleBase, ...flowFields, ...accountabilityFields, effect: z.literal("allow") });
export const ApprovalRuleSchema = z.strictObject({
  ...ruleBase,
  ...flowFields,
  ...accountabilityFields,
  effect: z.literal("require_approval"),
  approval: ApprovalConfigSchema,
});

export const RuleSchema = z.discriminatedUnion("effect", [DenyRuleSchema, ApprovalRuleSchema, AllowRuleSchema]);

export type Rule = z.infer<typeof RuleSchema>;
export type RuleEffect = Rule["effect"];

// ---------------------------------------------------------------------------
// Servers & credentials
// ---------------------------------------------------------------------------

export const CredentialSourceSchema = z.discriminatedUnion("from", [
  z.strictObject({ from: z.literal("env"), key: EnvVarNameSchema }),
  z.strictObject({ from: z.literal("file"), path: z.string().min(1).max(1024) }),
]);

const RequireDelegationSchema = z.boolean().default(false);

// --- Tool schema pinning (rug-pull / tool-poisoning protection) -------------

/** `sha256:<64 lowercase hex>` digest of a tool's canonical {name, description, inputSchema}. */
export const ToolPinDigestSchema = z.string().regex(TOOL_PIN_PATTERN, "Must be sha256:<64 lowercase hex> (see `gatezero pin`)");

/** An exact tool name (any printable text, no control characters). */
const PinnedToolNameSchema = z
  .string()
  .min(1)
  .max(256)
  .regex(/^[^ -]+$/, "Tool names may not contain control characters")
  .refine(notForbiddenKey, FORBIDDEN_KEY_MESSAGE);

/** Tool name -> pinned digest. */
export const ToolPinsSchema = z
  .record(PinnedToolNameSchema, ToolPinDigestSchema)
  .refine((pins) => Object.keys(pins).length <= 2000, "At most 2000 pinned tools");

/**
 * Policy-wide schema pinning. Present (or any server with `schema_pins`) =
 * every `tools/list` is inspected:
 * - a pinned tool whose definition hash differs is TOOL_SCHEMA_DRIFT;
 * - with detect_tool_poisoning, a definition with hidden instructions is
 *   TOOL_POISONING_DETECTED.
 * mode "enforce" (default) removes such tools from the listing and denies
 * every call to them; "warn" only audits.
 */
export const SchemaPinningSchema = z.strictObject({
  mode: z.enum(["enforce", "warn"]).default("enforce"),
  /** Pins that apply to every server (per-server `schema_pins` take precedence). */
  pins: ToolPinsSchema.default({}),
  detect_tool_poisoning: z.boolean().default(true),
});

export type SchemaPinning = z.infer<typeof SchemaPinningSchema>;
export type SchemaPinningMode = SchemaPinning["mode"];

/** Local stdio server, spawned by GateZero (the default transport). */
export const StdioServerSchema = z.strictObject({
  transport: z.literal("stdio"),
  command: z.string().min(1).max(1024),
  args: z.array(z.string().max(4096)).max(256).default([]),
  /** Map of downstream env var name -> where GateZero reads the secret from. */
  credentials: z.record(EnvVarNameSchema, CredentialSourceSchema).default({}),
  /**
   * Every call to this server must carry a valid delegation chain
   * (`_meta.gatezero.delegation`) rooted in a trusted key. Default false.
   */
  require_delegation: RequireDelegationSchema,
  /** Exact tool definition pins for this server (`gatezero pin`); enables schema pinning. */
  schema_pins: ToolPinsSchema.optional(),
});

// --- Remote Streamable HTTP servers ----------------------------------------

const LOOPBACK_HOSTNAMES: ReadonlySet<string> = new Set(["127.0.0.1", "[::1]", "localhost"]);

/**
 * Downstream URL guard (SSRF / plaintext): https only, except plain http to
 * an explicit loopback host. No credentials or fragments in the URL (secrets
 * belong in `headers` secret references, never inline in the YAML).
 */
export const DownstreamUrlSchema = z
  .string()
  .min(1)
  .max(2048)
  .superRefine((value, ctx) => {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      ctx.addIssue({ code: "custom", message: "Must be an absolute URL" });
      return;
    }
    if (url.protocol === "http:") {
      if (!LOOPBACK_HOSTNAMES.has(url.hostname.toLowerCase())) {
        ctx.addIssue({ code: "custom", message: "Plain http:// is only allowed for loopback hosts (127.0.0.1, [::1], localhost); use https://" });
      }
    } else if (url.protocol !== "https:") {
      ctx.addIssue({ code: "custom", message: "Must use https:// (or http:// to a loopback host)" });
    }
    if (url.username !== "" || url.password !== "") {
      ctx.addIssue({ code: "custom", message: "Credentials in the URL are not allowed; use a secret header reference" });
    }
    if (url.hash !== "") ctx.addIssue({ code: "custom", message: "URL fragments are not allowed" });
  });

/** Headers the MCP transport or HTTP itself controls; a policy must not override them. */
export const RESERVED_HEADER_NAMES: ReadonlySet<string> = new Set([
  "host", "content-length", "content-type", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer",
  "accept", "accept-encoding", "expect", "mcp-session-id", "mcp-protocol-version", "last-event-id", "origin",
]);

/** Header names whose value is a credential: they must come from a secret reference. */
const SENSITIVE_HEADER = /authorization|cookie|token|secret|password|passwd|api[-_]?key|auth|session|signature/i;

/** RFC 9110 token characters. Checked in the record refinement so errors name the header. */
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const HeaderNameSchema = z.string().min(1).max(128).refine(notForbiddenKey, FORBIDDEN_KEY_MESSAGE);

/** Static header text: printable, no CR/LF (header injection). */
const HeaderTextSchema = z.string().max(4096).regex(/^[	 -~]*$/, "Header values must be printable ASCII without line breaks");

/** A secret reference with an optional static prefix, e.g. `prefix: "Bearer "`. */
export const HeaderSecretSchema = z.discriminatedUnion("from", [
  z.strictObject({ from: z.literal("env"), key: EnvVarNameSchema, prefix: HeaderTextSchema.max(64).optional() }),
  z.strictObject({ from: z.literal("file"), path: z.string().min(1).max(1024), prefix: HeaderTextSchema.max(64).optional() }),
]);

export const HeaderValueSchema = z.union([HeaderTextSchema.min(1), HeaderSecretSchema]);

export const HttpServerSchema = z.strictObject({
  transport: z.literal("http"),
  url: DownstreamUrlSchema,
  /** Extra request headers: static text, or secrets resolved at startup (never inlined in YAML). */
  headers: z
    .record(HeaderNameSchema, HeaderValueSchema)
    .default({})
    .superRefine((headers, ctx) => {
      const names = Object.keys(headers);
      if (names.length > 32) ctx.addIssue({ code: "custom", message: "At most 32 headers" });
      const seen = new Set<string>();
      for (const name of names) {
        const lower = name.toLowerCase();
        if (!HEADER_NAME.test(name)) ctx.addIssue({ code: "custom", path: [name], message: "Must be a valid HTTP header name" });
        if (RESERVED_HEADER_NAMES.has(lower)) {
          ctx.addIssue({ code: "custom", path: [name], message: "This header is controlled by the MCP transport and cannot be set" });
        }
        if (seen.has(lower)) ctx.addIssue({ code: "custom", path: [name], message: "Duplicate header (header names are case-insensitive)" });
        seen.add(lower);
        if (typeof headers[name] === "string" && SENSITIVE_HEADER.test(name)) {
          ctx.addIssue({
            code: "custom",
            path: [name],
            message: "Credential headers must use a secret reference ({ from: env | file }), never an inline value",
          });
        }
      }
    }),
  require_delegation: RequireDelegationSchema,
  /** Exact tool definition pins for this server (`gatezero pin`); enables schema pinning. */
  schema_pins: ToolPinsSchema.optional(),
});

/**
 * A downstream server. `transport` defaults to "stdio", so v0.1 policies
 * (no `transport` key) parse unchanged.
 */
export const ServerSchema = z.preprocess(
  (value) =>
    typeof value === "object" && value !== null && !Array.isArray(value) && !Object.hasOwn(value, "transport")
      ? { ...value, transport: "stdio" }
      : value,
  z.discriminatedUnion("transport", [StdioServerSchema, HttpServerSchema]),
);

export type StdioServerConfig = z.infer<typeof StdioServerSchema>;
export type HttpServerConfig = z.infer<typeof HttpServerSchema>;
export type HeaderSecret = z.infer<typeof HeaderSecretSchema>;
export type ServerConfig = z.infer<typeof ServerSchema>;

// ---------------------------------------------------------------------------
// Audit (validated here because it lives in the policy file; used by src/audit)
// ---------------------------------------------------------------------------

/** Built-in detectors only: policies cannot supply regular expressions (no ReDoS). */
export const DetectorNameSchema = z.enum(DETECTOR_NAMES);

export const AuditConfigSchema = z.strictObject({
  sink: z.literal("file"),
  path: z.string().min(1).max(1024),
  /** Hash chaining is mandatory (tamper-evident logs). */
  hash_chain: z.literal(true),
  redact: z
    .strictObject({
      keys: z.array(z.string().min(1).max(128)).max(256).default([]),
      detectors: z
        .array(DetectorNameSchema)
        .max(DETECTOR_NAMES.length)
        .default([])
        .refine((list) => new Set(list).size === list.length, "Duplicate detector"),
    })
    .optional(),
});

export type AuditConfig = z.infer<typeof AuditConfigSchema>;

/** Upper bound on any count limit (bounds the breaker's sliding-window memory). */
export const MAX_LIMIT_COUNT = 100_000;

export const ToolLimitSchema = z.strictObject({
  /** Tool-name globs sharing this budget. */
  tools: z.array(ToolPatternSchema).min(1).max(256),
  max_calls: z.number().int().positive().max(MAX_LIMIT_COUNT),
  window_seconds: z.number().int().positive().max(7 * 24 * 3600),
});

/**
 * Blast-radius limits for the gateway (circuit breaker).
 * - max_calls_per_minute: sliding 60 s window over all tool calls.
 * - max_consecutive_denies: trips the breaker (every call denied) after N denies in a row.
 * - tool_limits: per-tool-group budgets, e.g. 10 writes per hour.
 * - cooldown_seconds: auto-reset of a tripped breaker; omitted or 0 = stays
 *   tripped until a human resets it (fail-closed).
 */
export const LimitsSchema = z.strictObject({
  max_calls_per_minute: z.number().int().positive().max(MAX_LIMIT_COUNT).optional(),
  max_consecutive_denies: z.number().int().positive().max(MAX_LIMIT_COUNT).optional(),
  tool_limits: z.array(ToolLimitSchema).max(64).optional(),
  cooldown_seconds: z.number().int().min(0).max(30 * 24 * 3600).optional(),
});

export type Limits = z.infer<typeof LimitsSchema>;
export type ToolLimit = z.infer<typeof ToolLimitSchema>;

// ---------------------------------------------------------------------------
// Budget (hard spend envelope)
// ---------------------------------------------------------------------------

/** ISO 4217-style currency code. */
export const CurrencySchema = z.string().regex(/^[A-Z]{3}$/, "Must be a 3-letter uppercase currency code (e.g. USD)");

/** Money is ALWAYS an integer number of minor units (e.g. cents). Never floats. */
export const MinorAmountSchema = z.number().refine(Number.isSafeInteger, "Must be a safe integer (minor units)").refine((n) => n >= 0, "Must not be negative");
const PositiveMinorSchema = MinorAmountSchema.refine((n) => n > 0, "Must be greater than 0");

/**
 * How a metered tool's cost is determined (first matching extractor wins):
 * - `{ tools, arg, unit }`: read the amount from an argument (dot path).
 *   `unit: minor` = integer minor units; `unit: major` = a decimal with at most
 *   2 fraction digits (e.g. "12.50" -> 1250), parsed exactly, never via floats.
 * - `{ tools, fixed_cost_minor }`: a known per-call cost.
 */
export const CostExtractorSchema = z.union([
  z.strictObject({
    tools: z.array(ToolPatternSchema).min(1).max(256),
    arg: ArgPathSchema,
    unit: z.enum(["minor", "major"]),
  }),
  z.strictObject({
    tools: z.array(ToolPatternSchema).min(1).max(256),
    fixed_cost_minor: MinorAmountSchema,
  }),
]);

export const BudgetSchema = z
  .strictObject({
    currency: CurrencySchema,
    /** Hard ceiling for one call: anything above is DENIED. */
    max_per_call_minor: PositiveMinorSchema,
    /** Metered calls costing MORE than this need a human approval (even if a rule allows them). */
    approval_threshold_minor: MinorAmountSchema.optional(),
    /** TTL of approvals created by the threshold escalation. */
    approval_ttl_seconds: z.number().int().min(1).max(3600).default(300),
    /** Total spend cap within the sliding window. */
    window_limit_minor: PositiveMinorSchema,
    window_seconds: z.number().int().positive().max(366 * 24 * 3600),
    cost_extractors: z.array(CostExtractorSchema).min(1).max(256),
  })
  .superRefine((b, ctx) => {
    if (b.approval_threshold_minor !== undefined && b.approval_threshold_minor > b.max_per_call_minor) {
      ctx.addIssue({ code: "custom", path: ["approval_threshold_minor"], message: "Must be <= max_per_call_minor" });
    }
  });

export type Budget = z.infer<typeof BudgetSchema>;
export type CostExtractor = z.infer<typeof CostExtractorSchema>;

// ---------------------------------------------------------------------------
// Policy document
// ---------------------------------------------------------------------------

export const PolicySchema = z
  .strictObject({
    version: z.literal(1),
    name: z.string().min(1).max(128),
    description: z.string().max(1024).optional(),
    /** Only "deny" is accepted: GateZero is fail-closed. */
    default: z.literal("deny"),
    servers: z.record(ServerIdSchema, ServerSchema),
    rules: z.array(RuleSchema).max(1000),
    audit: AuditConfigSchema.optional(),
    limits: LimitsSchema.optional(),
    budget: BudgetSchema.optional(),
    /**
     * Information Flow Control: once the session is tainted, EVERY tool needs a
     * trusted context unless all of its matching rules are `read_only: true`
     * (fail-closed: an unclassified tool counts as state-mutating / egress).
     */
    isolate_untrusted_flow: z.boolean().optional(),
    /** Policy-wide default for rules without their own `on_tainted` (default "deny"). */
    on_tainted: OnTaintedSchema.optional(),
    /** Tool schema pinning & tool-poisoning detection (rug-pull protection). */
    schema_pinning: SchemaPinningSchema.optional(),
  })
  .superRefine((policy, ctx) => {
    const seen = new Set<string>();
    const isolated = policy.isolate_untrusted_flow === true;
    policy.rules.forEach((rule, index) => {
      if (rule.effect !== "deny") {
        if (rule.taint_labels !== undefined && rule.untrusted_source !== true) {
          ctx.addIssue({ code: "custom", message: `Rule "${rule.id}": taint_labels requires untrusted_source: true`, path: ["rules", index, "taint_labels"] });
        }
        if (rule.read_only === true && rule.requires_trusted_context === true) {
          ctx.addIssue({
            code: "custom",
            message: `Rule "${rule.id}": read_only and requires_trusted_context contradict each other`,
            path: ["rules", index, "read_only"],
          });
        }
        if (rule.compensation !== undefined && rule.reversibility !== undefined && rule.reversibility !== "compensable") {
          ctx.addIssue({
            code: "custom",
            message: `Rule "${rule.id}": a rule with compensation is compensable, not ${rule.reversibility}`,
            path: ["rules", index, "reversibility"],
          });
        }
        if (rule.reversibility === "compensable" && rule.compensation === undefined) {
          ctx.addIssue({ code: "custom", message: `Rule "${rule.id}": reversibility compensable requires a compensation block`, path: ["rules", index, "compensation"] });
        }
        if (rule.on_tainted !== undefined && rule.requires_trusted_context !== true && !(isolated && rule.read_only !== true)) {
          ctx.addIssue({
            code: "custom",
            message: `Rule "${rule.id}": on_tainted has no effect without requires_trusted_context: true (or isolate_untrusted_flow)`,
            path: ["rules", index, "on_tainted"],
          });
        }
      }
      if (seen.has(rule.id)) {
        ctx.addIssue({ code: "custom", message: `Duplicate rule id "${rule.id}"`, path: ["rules", index, "id"] });
      }
      seen.add(rule.id);
      if (!Object.hasOwn(policy.servers, rule.server)) {
        ctx.addIssue({
          code: "custom",
          message: `Rule "${rule.id}" references unknown server "${rule.server}"`,
          path: ["rules", index, "server"],
        });
      }
    });
  });

export type Policy = z.infer<typeof PolicySchema>;
