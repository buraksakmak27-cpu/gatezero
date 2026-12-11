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
import { VaultSecretNameSchema } from "../broker/vault.js";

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

/**
 * Name of an env var GIVEN TO a downstream server. `GATEZERO_*` is reserved
 * for GateZero's own host-only variables (vault passphrase, GATEZERO_SECRET_*),
 * which are never passed to downstream processes.
 */
const DownstreamEnvNameSchema = EnvVarNameSchema.refine(
  (name) => !name.toUpperCase().startsWith("GATEZERO_"),
  "GATEZERO_* variables are host-only and are never passed to downstream servers",
);

/** Provider ids of the credential broker. */
export const BrokerProviderIdSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/, "Provider ids may contain only letters, digits, '_', '.' and '-'")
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

// --- Credential broker binding ---------------------------------------------

/** RFC 6749 scope-token: printable ASCII except space, '"' and '\\'. */
export const OAuthScopeSchema = z
  .string()
  .min(1)
  .max(256)
  .regex(/^[\x21\x23-\x5B\x5D-\x7E]+$/, "Must be an RFC 6749 scope token (printable ASCII, no spaces, quotes or backslashes)");

/**
 * Per-rule credential binding: after the call is authorized, GateZero obtains
 * a credential from `provider` (an OAuth 2.1 token narrowed to `scopes`, or an
 * ephemeral secret) and injects it into this one downstream call:
 * - header: as an HTTP request header (`name`, default Authorization; prefix
 *   default "Bearer "): only for `transport: http` servers;
 * - arg: as the tool argument `name` (default access_token; prefix default "").
 * The agent never sees the credential; it is not in the audit log either.
 * (Per-process env injection of an ephemeral secret is a server credential:
 * `credentials: { NAME: { from: broker, provider } }`.)
 */
export const BrokerAuthSchema = z.strictObject({
  provider: BrokerProviderIdSchema,
  /** Requested scopes: must be a subset of the provider's allowed_scopes (else BROKER_SCOPE_DENIED). */
  scopes: z.array(OAuthScopeSchema).max(64).default([]),
  inject_as: z.enum(["header", "arg"]),
  name: z.string().min(1).max(128).regex(/^[A-Za-z0-9_.-]+$/, "Must be a header or argument name").refine(notForbiddenKey, FORBIDDEN_KEY_MESSAGE).optional(),
  prefix: z.string().max(64).regex(/^[ -~]*$/, "Printable ASCII only").optional(),
  /** Never reuse a cached token: mint one for this call only. */
  single_use: z.boolean().default(false),
  /** Allow minting (always single-use) for a tainted session. Default false: BROKER_TAINTED_SESSION. */
  allow_tainted_session: z.boolean().default(false),
});

export type BrokerAuth = z.infer<typeof BrokerAuthSchema>;

const brokerFields = { broker_auth: BrokerAuthSchema.optional() };

export const DenyRuleSchema = z.strictObject({ ...ruleBase, effect: z.literal("deny") });
export const AllowRuleSchema = z.strictObject({ ...ruleBase, ...flowFields, ...accountabilityFields, ...brokerFields, effect: z.literal("allow") });
export const ApprovalRuleSchema = z.strictObject({
  ...ruleBase,
  ...flowFields,
  ...accountabilityFields,
  ...brokerFields,
  effect: z.literal("require_approval"),
  approval: ApprovalConfigSchema,
});

export const RuleSchema = z.discriminatedUnion("effect", [DenyRuleSchema, ApprovalRuleSchema, AllowRuleSchema]);

export type Rule = z.infer<typeof RuleSchema>;
export type RuleEffect = Rule["effect"];

// ---------------------------------------------------------------------------
// Servers & credentials
// ---------------------------------------------------------------------------

/**
 * Where a secret comes from:
 * - env: a host environment variable;
 * - file: a file (e.g. a mounted secret);
 * - vault: a named secret in the encrypted GateZero vault (`gatezero vault set`);
 * - broker: an `ephemeral_secret` provider of the credential broker.
 */
export const CredentialSourceSchema = z.discriminatedUnion("from", [
  z.strictObject({ from: z.literal("env"), key: EnvVarNameSchema }),
  z.strictObject({ from: z.literal("file"), path: z.string().min(1).max(1024) }),
  z.strictObject({ from: z.literal("vault"), name: VaultSecretNameSchema }),
  z.strictObject({ from: z.literal("broker"), provider: BrokerProviderIdSchema }),
]);

/** A secret reference for broker configuration (no broker indirection: no cycles). */
export const BrokerSecretRefSchema = z.discriminatedUnion("from", [
  z.strictObject({ from: z.literal("env"), key: EnvVarNameSchema }),
  z.strictObject({ from: z.literal("file"), path: z.string().min(1).max(1024) }),
  z.strictObject({ from: z.literal("vault"), name: VaultSecretNameSchema }),
]);

export type BrokerSecretRef = z.infer<typeof BrokerSecretRefSchema>;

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
// --- Local STDIO process isolation -------------------------------------------

/** Host variable names that hold credentials: never passed through `pass_env` (use `credentials`). */
const SECRET_LIKE_ENV_NAME = /(token|secret|passw(or)?d|passwd|api[-_]?key|apikey|access[-_]?key|private[-_]?key|credential|auth|cookie|session|dsn)/i;

export const OS_SANDBOX_MODES = ["off", "auto", "required"] as const;

/**
 * Optional hardening of a local stdio server. Absent = v0.2 behaviour
 * (minimal env allowlist, GateZero's cwd, no caps).
 */
export const IsolationSchema = z
  .strictObject({
    /** strict: OS-minimal baseline only; minimal: the v0.2 safe allowlist without the SDK's extra defaults. */
    env_mode: z.enum(["strict", "minimal"]).optional(),
    /** Extra NON-secret host variables to pass through (e.g. LANG, NODE_OPTIONS). */
    pass_env: z
      .array(
        DownstreamEnvNameSchema.refine((n) => !SECRET_LIKE_ENV_NAME.test(n), "Looks like a secret: declare it under credentials (vault / broker / env reference)"),
      )
      .max(64)
      .default([]),
    /** Directory the server is confined to (canonicalized; symlink and `..` escapes are refused). */
    allowed_cwd: z.string().min(1).max(1024).optional(),
    /** Working directory, inside allowed_cwd (default: allowed_cwd itself). */
    cwd: z.string().min(1).max(1024).optional(),
    /** Hard cap on one stdout frame (JSON-RPC line) and on buffered stderr, in bytes. */
    max_output_bytes: z.number().int().min(1024).max(256 * 1024 * 1024).optional(),
    /** Per-call deadline; a runaway server's whole process tree is killed. */
    call_timeout_ms: z.number().int().min(100).max(3_600_000).optional(),
    /** OS sandbox: bubblewrap (Linux) / sandbox-exec (macOS). required = refuse to start without one. */
    os_sandbox: z.enum(OS_SANDBOX_MODES).default("off"),
    /** Network access inside the OS sandbox (default false: --unshare-net / deny network*). */
    allow_network: z.boolean().default(false),
  })
  .superRefine((iso, ctx) => {
    if (iso.cwd !== undefined && iso.allowed_cwd === undefined) {
      ctx.addIssue({ code: "custom", path: ["cwd"], message: "cwd requires allowed_cwd (the directory it must stay inside)" });
    }
    if (iso.os_sandbox !== "off" && iso.allowed_cwd === undefined) {
      ctx.addIssue({ code: "custom", path: ["os_sandbox"], message: "os_sandbox needs allowed_cwd (the only writable workspace)" });
    }
  });

export type IsolationConfig = z.infer<typeof IsolationSchema>;

export const StdioServerSchema = z.strictObject({
  transport: z.literal("stdio"),
  command: z.string().min(1).max(1024),
  args: z.array(z.string().max(4096)).max(256).default([]),
  /** Map of downstream env var name -> where GateZero reads the secret from. */
  credentials: z.record(DownstreamEnvNameSchema, CredentialSourceSchema).default({}),
  /**
   * Every call to this server must carry a valid delegation chain
   * (`_meta.gatezero.delegation`) rooted in a trusted key. Default false.
   */
  require_delegation: RequireDelegationSchema,
  /** Exact tool definition pins for this server (`gatezero pin`); enables schema pinning. */
  schema_pins: ToolPinsSchema.optional(),
  /** Process isolation (env allowlist, cwd confinement, output cap, timeout, OS sandbox). */
  isolation: IsolationSchema.optional(),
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
// Credential broker (zero standing secrets)
// ---------------------------------------------------------------------------

export const TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

/** Absolute http(s) URL without credentials or fragment (transport rules are checked per provider). */
const BrokerUrlSchema = z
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
    if (url.protocol !== "https:" && url.protocol !== "http:") ctx.addIssue({ code: "custom", message: "Must use https://" });
    if (url.username !== "" || url.password !== "") ctx.addIssue({ code: "custom", message: "Credentials in the URL are not allowed" });
    if (url.hash !== "") ctx.addIssue({ code: "custom", message: "URL fragments are not allowed" });
  });

export const OAuth2ProviderSchema = z
  .strictObject({
    type: z.literal("oauth2"),
    token_url: BrokerUrlSchema,
    /** Optional RFC 7009 revocation endpoint (tokens are revoked there on session taint). */
    revocation_url: BrokerUrlSchema.optional(),
    client_id: z.string().min(1).max(256).regex(/^[ -~]+$/, "Printable ASCII only"),
    /** Confidential clients: resolved from the host (env / file / vault), never inline. */
    client_secret_ref: BrokerSecretRefSchema.optional(),
    grant_type: z.enum(["client_credentials", "token_exchange"]),
    /** RFC 8693: the token GateZero exchanges (required for token_exchange). */
    subject_token_ref: BrokerSecretRefSchema.optional(),
    subject_token_type: z.string().min(1).max(256).default(ACCESS_TOKEN_TYPE),
    audience: z.string().min(1).max(512).optional(),
    resource: BrokerUrlSchema.optional(),
    /** Hard allowlist: the maximum scopes any rule may request. */
    allowed_scopes: z.array(OAuthScopeSchema).min(1).max(256),
    /** Hard cap on how long a token is used (and cached), whatever the server says. */
    max_ttl_seconds: z.number().int().min(1).max(3600).default(300),
    /** Interactive / delegated flows use S256 PKCE (src/broker/pkce.ts). */
    pkce: z.boolean().optional(),
    /** Permit plain http:// to 127.0.0.1 / localhost / [::1] (local tests only). */
    allow_insecure_localhost: z.boolean().default(false),
  })
  .superRefine((p, ctx) => {
    for (const key of ["token_url", "revocation_url"] as const) {
      const value = p[key];
      if (value === undefined) continue;
      const url = new URL(value);
      if (url.protocol === "http:") {
        const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname.toLowerCase());
        if (!loopback || !p.allow_insecure_localhost) {
          ctx.addIssue({ code: "custom", path: [key], message: "Must use https:// (http:// only to a loopback host with allow_insecure_localhost: true)" });
        }
      }
    }
    if (p.grant_type === "token_exchange" && p.subject_token_ref === undefined) {
      ctx.addIssue({ code: "custom", path: ["subject_token_ref"], message: "token_exchange needs subject_token_ref" });
    }
    if (new Set(p.allowed_scopes).size !== p.allowed_scopes.length) ctx.addIssue({ code: "custom", path: ["allowed_scopes"], message: "Duplicate scope" });
  });

/**
 * Zero Standing Env: a named secret held only by GateZero's host process,
 * from the encrypted vault or a host-only `GATEZERO_SECRET_<NAME>` variable
 * (never passed to any downstream process).
 */
export const EphemeralSecretProviderSchema = z.strictObject({
  type: z.literal("ephemeral_secret"),
  source: z.discriminatedUnion("from", [
    z.strictObject({ from: z.literal("vault"), name: VaultSecretNameSchema }),
    z.strictObject({ from: z.literal("host_env"), name: z.string().min(1).max(100).regex(/^[A-Z0-9_]+$/, "Uppercase letters, digits and '_' (read from GATEZERO_SECRET_<NAME>)") }),
  ]),
});

export const BrokerProviderSchema = z.discriminatedUnion("type", [OAuth2ProviderSchema, EphemeralSecretProviderSchema]);

export const BrokerSchema = z.strictObject({
  providers: z.record(BrokerProviderIdSchema, BrokerProviderSchema).refine((p) => Object.keys(p).length <= 64, "At most 64 providers"),
});

export type OAuth2Provider = z.infer<typeof OAuth2ProviderSchema>;
export type EphemeralSecretProvider = z.infer<typeof EphemeralSecretProviderSchema>;
export type BrokerProvider = z.infer<typeof BrokerProviderSchema>;
export type BrokerConfig = z.infer<typeof BrokerSchema>;

// ---------------------------------------------------------------------------
// Agent-to-Agent (A2A) gateway
// ---------------------------------------------------------------------------

export const A2APeerIdSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/, "Peer ids may contain only letters, digits, '_', '.' and '-'")
  .refine(notForbiddenKey, FORBIDDEN_KEY_MESSAGE);

/** A secret HTTP header for an A2A peer (static API keys): always a reference, never inline. */
export const A2AHeaderSecretSchema = z.discriminatedUnion("from", [
  z.strictObject({ from: z.literal("env"), key: EnvVarNameSchema, prefix: HeaderTextSchema.max(64).optional() }),
  z.strictObject({ from: z.literal("file"), path: z.string().min(1).max(1024), prefix: HeaderTextSchema.max(64).optional() }),
  z.strictObject({ from: z.literal("vault"), name: VaultSecretNameSchema, prefix: HeaderTextSchema.max(64).optional() }),
]);

const A2A_RESERVED_HEADERS: ReadonlySet<string> = new Set(["host", "content-length", "content-type", "transfer-encoding", "connection", "accept", "x-gatezero-taint", "x-gatezero-receipt"]);

export const A2APeerSchema = z.strictObject({
  /** The peer's A2A JSON-RPC endpoint (https, or http to a loopback host). Its Agent Card is at <origin>/.well-known/agent.json. */
  url: DownstreamUrlSchema,
  /** sha256 digest of the peer's canonical Agent Card (`gatezero a2a pin`). */
  card_pin: ToolPinDigestSchema.optional(),
  /** Skills (exact or glob) the local agent may invoke on this peer. Absent = the a2a.default decision. */
  allowed_skills: z.array(ToolPatternSchema).max(256).optional(),
  /** untrusted (default): every response taints the calling session. */
  trust: z.enum(["trusted", "untrusted"]).default("untrusted"),
  /** Taint labels recorded when this peer taints a session. */
  taint_labels: z.array(TaintLabelSchema).min(1).max(16).optional(),
  /** Let an already-tainted session still dispatch tasks to this peer (default false: TAINT_VIOLATION). */
  allow_tainted_outbound: z.boolean().default(false),
  /** Hard per-task spend cap in integer cents (the task must declare metadata.cost_cents). */
  max_cost_cents: MinorAmountSchema.optional(),
  /** Every task to this peer needs a human approval bound to its canonical params. */
  require_approval: z.boolean().default(false),
  approval_ttl_seconds: z.number().int().min(1).max(3600).default(300),
  /** Outbound credential from the token broker (sent as an HTTP header). */
  broker_auth: BrokerAuthSchema.optional(),
  /** Static secret headers (vault / env / file references), scrubbed from every response. */
  headers: z
    .record(HeaderNameSchema, A2AHeaderSecretSchema)
    .default({})
    .superRefine((headers, ctx) => {
      if (Object.keys(headers).length > 16) ctx.addIssue({ code: "custom", message: "At most 16 headers" });
      for (const name of Object.keys(headers)) {
        if (!HEADER_NAME.test(name)) ctx.addIssue({ code: "custom", path: [name], message: "Must be a valid HTTP header name" });
        if (A2A_RESERVED_HEADERS.has(name.toLowerCase())) ctx.addIssue({ code: "custom", path: [name], message: "This header is controlled by the A2A gateway and cannot be set" });
      }
    }),
});

export const A2ASchema = z.strictObject({
  /** Decision for peers without allowed_skills. Unknown peers are always denied (there is nowhere to route them). */
  default: z.enum(["deny", "allow"]).default("deny"),
  peers: z.record(A2APeerIdSchema, A2APeerSchema).refine((p) => Object.keys(p).length <= 256, "At most 256 peers").default({}),
});

export type A2APeer = z.infer<typeof A2APeerSchema>;
export type A2AConfig = z.infer<typeof A2ASchema>;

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
    /** Credential broker: OAuth 2.1 scoped tokens and ephemeral secrets (zero standing secrets). */
    broker: BrokerSchema.optional(),
    /** Agent-to-Agent gateway: peers, Agent Card pins, skills, taint and spend rules. */
    a2a: A2ASchema.optional(),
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
      if (rule.effect !== "deny" && rule.broker_auth !== undefined) checkBrokerBinding(policy, rule.broker_auth, rule.server, ["rules", index, "broker_auth"], ctx);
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
    for (const [serverId, server] of Object.entries(policy.servers)) {
      if (server.transport !== "stdio") continue;
      for (const [name, source] of Object.entries(server.credentials)) {
        if (source.from !== "broker") continue;
        const provider = brokerProvider(policy, source.provider);
        if (provider === undefined) {
          ctx.addIssue({ code: "custom", path: ["servers", serverId, "credentials", name], message: `Unknown broker provider "${source.provider}"` });
        } else if (provider.type !== "ephemeral_secret") {
          ctx.addIssue({
            code: "custom",
            path: ["servers", serverId, "credentials", name],
            message: "Only ephemeral_secret providers can be injected into a process environment; inject OAuth tokens per call (broker_auth inject_as header | arg)",
          });
        }
      }
    }
    for (const [peerId, peer] of Object.entries(policy.a2a?.peers ?? {})) {
      const binding = peer.broker_auth;
      if (binding === undefined) continue;
      const path = ["a2a", "peers", peerId, "broker_auth"];
      if (binding.inject_as !== "header") ctx.addIssue({ code: "custom", path: [...path, "inject_as"], message: "A2A peers accept broker credentials as an HTTP header only (inject_as: header)" });
      const provider = brokerProvider(policy, binding.provider);
      if (provider === undefined) {
        ctx.addIssue({ code: "custom", path: [...path, "provider"], message: `Unknown broker provider "${binding.provider}"` });
      } else if (provider.type === "oauth2") {
        const excess = binding.scopes.filter((sc) => !provider.allowed_scopes.includes(sc));
        if (excess.length > 0) ctx.addIssue({ code: "custom", path: [...path, "scopes"], message: `BROKER_SCOPE_DENIED: scopes ${excess.join(", ")} exceed provider "${binding.provider}" allowed_scopes` });
        if (binding.scopes.length === 0) ctx.addIssue({ code: "custom", path: [...path, "scopes"], message: "An oauth2 binding must request at least one scope" });
      } else if (binding.scopes.length > 0) {
        ctx.addIssue({ code: "custom", path: [...path, "scopes"], message: "ephemeral_secret providers have no scopes" });
      }
      const header = (binding.name ?? "Authorization").toLowerCase();
      if (A2A_RESERVED_HEADERS.has(header)) {
        ctx.addIssue({ code: "custom", path: [...path, "name"], message: "This header is controlled by the A2A gateway and cannot be set" });
      }
    }
  });

function brokerProvider(policy: { readonly broker?: BrokerConfig | undefined }, id: string): BrokerProvider | undefined {
  const providers = policy.broker?.providers;
  return providers !== undefined && Object.hasOwn(providers, id) ? providers[id] : undefined;
}

/** Validate a rule's broker binding against its provider and server (fail-closed at load time). */
function checkBrokerBinding(
  policy: { readonly broker?: BrokerConfig | undefined; readonly servers: Record<string, ServerConfig> },
  binding: BrokerAuth,
  serverId: string,
  path: (string | number)[],
  ctx: z.RefinementCtx,
): void {
  const provider = brokerProvider(policy, binding.provider);
  if (provider === undefined) {
    ctx.addIssue({ code: "custom", path: [...path, "provider"], message: `Unknown broker provider "${binding.provider}"` });
    return;
  }
  if (provider.type === "oauth2") {
    const allowed = new Set(provider.allowed_scopes);
    const excess = binding.scopes.filter((s) => !allowed.has(s));
    if (excess.length > 0) {
      ctx.addIssue({ code: "custom", path: [...path, "scopes"], message: `BROKER_SCOPE_DENIED: scopes ${excess.join(", ")} exceed provider "${binding.provider}" allowed_scopes` });
    }
    if (binding.scopes.length === 0) ctx.addIssue({ code: "custom", path: [...path, "scopes"], message: "An oauth2 binding must request at least one scope" });
  } else if (binding.scopes.length > 0) {
    ctx.addIssue({ code: "custom", path: [...path, "scopes"], message: "ephemeral_secret providers have no scopes" });
  }
  const server = Object.hasOwn(policy.servers, serverId) ? policy.servers[serverId] : undefined;
  if (binding.inject_as === "header" && server !== undefined && server.transport !== "http") {
    ctx.addIssue({ code: "custom", path: [...path, "inject_as"], message: "inject_as: header needs a transport: http server (use arg for stdio servers)" });
  }
  if (binding.inject_as === "header" && binding.name !== undefined && RESERVED_HEADER_NAMES.has(binding.name.toLowerCase())) {
    ctx.addIssue({ code: "custom", path: [...path, "name"], message: "This header is controlled by the MCP transport and cannot be set" });
  }
}

export type Policy = z.infer<typeof PolicySchema>;
