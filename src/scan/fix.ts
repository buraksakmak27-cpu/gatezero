/**
 * `gatezero scan --fix`: generate a fail-closed GateZero policy for the
 * discovered servers, plus a side-by-side MCP config that wraps each of them
 * with `gatezero run`.
 *
 * Non-destructive by construction:
 * - the user's IDE / client configs are only ever read;
 * - output files are created with O_EXCL (never overwritten without --force);
 * - no secret value is copied: env vars become `{ from: env }` credential
 *   references, and command-line arguments holding a credential are replaced
 *   by a marker the user must move into a credential.
 *
 * The generated YAML is validated with the real policy loader before it is written.
 */
import { stat, writeFile } from "node:fs/promises";
import { Document } from "yaml";
import { DETECTOR_NAMES } from "../audit/detectors.js";
import { classifyTool, DESTRUCTIVE_PATTERNS } from "../learn/generator.js";
import { parsePolicy } from "../policy/loader.js";
import { DownstreamUrlSchema, FORBIDDEN_KEYS, RESERVED_HEADER_NAMES } from "../policy/schema.js";
import { VERSION } from "../version.js";
import { isGatezeroWrapped, launchSpec, profileServer } from "./checks.js";
import { detectArgSecrets, detectSecret, detectUrlSecret, SENSITIVE_NAME } from "./secrets.js";
import type { DiscoveredConfig, McpServerEntry, ProbeResult } from "./types.js";

export const FIX_POLICY_FILE = "gatezero-policy.yaml";
export const FIX_WRAPPER_FILE = "mcp.gatezero.json";

/** Replaces a command-line argument that held a credential. */
export const REDACTED_ARG = "REDACTED-move-this-secret-into-a-credential";

const EXTRA_DESTRUCTIVE = ["*_destroy", "*_drop", "*_purge", "*_truncate", "*_remove", "wipe_*", "erase_*"];
const READ_GLOBS = ["get_*", "list_*", "read_*", "search_*", "describe_*", "fetch_*", "find_*", "view_*"];
const WRITE_GLOBS = [
  "create_*", "update_*", "write_*", "edit_*", "set_*", "add_*", "insert_*", "upsert_*", "move_*", "rename_*", "send_*", "post_*",
  "put_*", "patch_*", "push_*", "merge_*", "execute_*", "exec_*", "run_*", "apply_*", "upload_*", "commit_*", "publish_*",
  "deploy_*", "transfer_*", "pay_*", "refund_*", "charge_*",
];

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const LITERAL_TOOL_NAME = /^[A-Za-z0-9_.\-/:]+$/;

export interface FixInput {
  readonly configs: readonly DiscoveredConfig[];
  readonly probes?: readonly ProbeResult[] | undefined;
  /** Absolute path the policy will be written to (referenced by the wrapper config). */
  readonly policyPath: string;
  readonly generatedAt?: Date;
}

export interface FixOutput {
  readonly policyYaml: string;
  readonly wrapperJson: string;
  /** Server id in the policy -> original server name / file. */
  readonly servers: readonly { readonly id: string; readonly name: string; readonly file: string }[];
  readonly notes: readonly string[];
}

function serverId(name: string, taken: Set<string>): string {
  let base = name.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^[^A-Za-z0-9]+/, "").slice(0, 56);
  if (base.length === 0 || FORBIDDEN_KEYS.has(base)) base = `server-${base}`.replace(/-+$/, "") || "server";
  let id = base;
  for (let i = 2; taken.has(id.toLowerCase()); i++) id = `${base}-${i}`;
  taken.add(id.toLowerCase());
  return id;
}

interface PlannedServer {
  readonly id: string;
  readonly entry: McpServerEntry;
  readonly file: string;
  readonly config: Record<string, unknown>;
  readonly secretEnv: readonly string[];
  readonly plainEnv: Readonly<Record<string, string>>;
}

function planServer(entry: McpServerEntry, file: string, id: string, notes: string[]): PlannedServer | null {
  const secretEnv: string[] = [];
  const plainEnv: Record<string, string> = {};
  const credentials: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(entry.env)) {
    if (!ENV_NAME.test(name) || FORBIDDEN_KEYS.has(name)) {
      notes.push(`${id}: env var ${JSON.stringify(name.slice(0, 40))} skipped (not a valid variable name)`);
      continue;
    }
    credentials[name] = { from: "env", key: name };
    if (detectSecret(value, name) !== null || SENSITIVE_NAME.test(name)) secretEnv.push(name);
    else plainEnv[name] = value;
  }

  if (entry.command !== undefined) {
    const secretArgs = new Set(detectArgSecrets(entry.args).map((h) => h.index));
    const args = entry.args.map((a, i) => (secretArgs.has(i) ? REDACTED_ARG : a));
    if (secretArgs.size > 0) notes.push(`${id}: ${secretArgs.size} command-line argument(s) held a credential and were replaced by ${REDACTED_ARG}; pass it via an env credential instead`);
    const spec = launchSpec(entry);
    if (!spec.pinned) {
      const example = spec.runner === "docker" ? "image@sha256:<digest>" : spec.runner === "uvx" || spec.runner === "pipx" ? `${spec.pkg ?? "pkg"}==x.y.z` : `${spec.pkg ?? "pkg"}@x.y.z`;
      notes.push(`${id}: pin an exact package version (e.g. ${example}) in servers.${id}.args`);
    }
    return {
      id,
      entry,
      file,
      secretEnv,
      plainEnv,
      config: { command: entry.command, args, ...(Object.keys(credentials).length > 0 ? { credentials } : {}) },
    };
  }

  if (entry.url !== undefined) {
    if (detectUrlSecret(entry.url) !== null || !DownstreamUrlSchema.safeParse(entry.url).success) {
      notes.push(`${id}: remote URL skipped (it embeds a credential or is not https://); add it by hand with a secret header reference`);
      return null;
    }
    const headers: Record<string, unknown> = {};
    for (const [name, value] of Object.entries(entry.headers)) {
      if (!HEADER_NAME.test(name) || RESERVED_HEADER_NAMES.has(name.toLowerCase()) || FORBIDDEN_KEYS.has(name)) continue;
      if (SENSITIVE_NAME.test(name) || detectSecret(value, name) !== null || !/^[\t -~]*$/.test(value) || value.length > 4096) {
        const envName = `GATEZERO_${id}_${name}`.toUpperCase().replace(/[^A-Z0-9_]/g, "_");
        headers[name] = { from: "env", key: envName };
        secretEnv.push(envName);
      } else if (value.length > 0) {
        headers[name] = value;
      }
    }
    return { id, entry, file, secretEnv, plainEnv, config: { transport: "http", url: entry.url, ...(Object.keys(headers).length > 0 ? { headers } : {}) } };
  }
  return null;
}

function rulesFor(plan: PlannedServer, probe: ProbeResult | undefined): Record<string, unknown>[] {
  const profile = profileServer(plan.entry);
  const server = plan.id;
  const untrusted = profile.untrusted.length > 0;
  const guarded = profile.privileged.length > 0 || profile.unboundedCategory !== undefined;
  const label = `${(profile.untrusted[0] ?? "external")}-content`;

  let destructive: string[] = [...DESTRUCTIVE_PATTERNS, ...EXTRA_DESTRUCTIVE];
  let reads = READ_GLOBS;
  let writes = WRITE_GLOBS;
  if (probe !== undefined && probe.ok && probe.tools.length > 0) {
    const r: string[] = [];
    const w: string[] = [];
    const d: string[] = [];
    for (const t of probe.tools) {
      if (!LITERAL_TOOL_NAME.test(t.name) || t.name.length > 256) continue;
      const cls = classifyTool(t.name);
      (cls === "read" ? r : cls === "write" ? w : d).push(t.name);
    }
    destructive = [...destructive, ...d];
    reads = r;
    writes = w;
  }

  const rules: Record<string, unknown>[] = [
    { id: `${server}.deny-destructive`, effect: "deny", server, tools: destructive, reason: "Destructive operations are prohibited (gatezero scan --fix)." },
  ];
  if (writes.length > 0) {
    rules.push({
      id: `${server}.approve-writes`,
      effect: "require_approval",
      server,
      tools: writes,
      ...(guarded || untrusted ? { requires_trusted_context: true } : {}),
      approval: { ttl_seconds: 300, single_use: true },
      reason: guarded
        ? `Privileged ${profile.unboundedCategory ?? profile.privileged.join("/")} writes need a human approval and a trusted (untainted) session.`
        : "Writes need a human approval (gatezero scan --fix).",
    });
  }
  if (reads.length > 0) {
    rules.push({
      id: `${server}.allow-reads`,
      effect: "allow",
      server,
      tools: reads,
      read_only: true,
      ...(untrusted ? { untrusted_source: true, taint_labels: [label] } : {}),
      reason: untrusted
        ? `Reads bring untrusted ${profile.untrusted.join("/")} content into the session and taint it (IFC).`
        : "Read-only tools (gatezero scan --fix).",
    });
  }
  return rules;
}

/** Build the policy and wrapper config (pure; nothing is written). */
export function generateFix(input: FixInput): FixOutput {
  const notes: string[] = [];
  const taken = new Set<string>();
  const plans: PlannedServer[] = [];
  const seen = new Set<string>();
  for (const config of input.configs) {
    for (const entry of config.servers) {
      if (isGatezeroWrapped(entry)) continue;
      const fingerprint = JSON.stringify([entry.name, entry.command, entry.args, entry.url]);
      if (seen.has(fingerprint)) continue;
      seen.add(fingerprint);
      const plan = planServer(entry, config.path, serverId(entry.name, taken), notes);
      if (plan !== null) plans.push(plan);
    }
  }

  const probeFor = (plan: PlannedServer): ProbeResult | undefined => input.probes?.find((p) => p.server === plan.entry.name && p.file === plan.file);
  const servers: Record<string, unknown> = {};
  const rules: Record<string, unknown>[] = [];
  let anyUntrusted = false;
  for (const plan of plans) {
    const probe = probeFor(plan);
    const pins = probe?.ok === true ? Object.fromEntries(probe.tools.map((t) => [t.name, t.digest])) : undefined;
    servers[plan.id] = { ...plan.config, ...(pins !== undefined && Object.keys(pins).length > 0 ? { schema_pins: pins } : {}) };
    rules.push(...rulesFor(plan, probe));
    if (profileServer(plan.entry).untrusted.length > 0) anyUntrusted = true;
    if (profileServer(plan.entry).unboundedCategory === "payment") {
      notes.push(`${plan.id}: payment server - add a budget: block (max_per_call_minor, approval_threshold_minor, cost_extractors) for a hard spend envelope`);
    }
    if (pins === undefined) notes.push(`${plan.id}: no schema pins yet - run \`gatezero pin --policy ${FIX_POLICY_FILE} --server ${plan.id} --update\``);
  }

  const policy = {
    version: 1,
    name: "gatezero-scan-fix",
    description: `Fail-closed policy generated by gatezero scan --fix (v${VERSION}) for ${plans.length} MCP server(s). Review before use.`,
    default: "deny",
    ...(anyUntrusted ? { isolate_untrusted_flow: true, on_tainted: "deny" } : {}),
    schema_pinning: { mode: "enforce", detect_tool_poisoning: true },
    servers,
    rules,
    limits: { max_calls_per_minute: 120, max_consecutive_denies: 10, cooldown_seconds: 60 },
    audit: {
      sink: "file",
      path: "./logs/gatezero-audit.jsonl",
      hash_chain: true,
      redact: { keys: ["token", "authorization", "password", "secret", "api_key", "cookie"], detectors: [...DETECTOR_NAMES] },
    },
  };

  const doc = new Document(policy);
  doc.commentBefore = [
    ` GateZero policy generated by \`gatezero scan --fix\` on ${(input.generatedAt ?? new Date()).toISOString()}.`,
    " REVIEW BEFORE USE. Fail-closed: anything not matched below is DENIED (default: deny).",
    " - Destructive tools are denied; writes need a human approval; reads are allowed.",
    " - Untrusted-content servers taint the session (IFC); tainted sessions cannot write.",
    " - schema_pinning blocks tools whose definition changed (TOOL_SCHEMA_DRIFT) or hides",
    "   instructions (TOOL_POISONING_DETECTED). Add exact pins with `gatezero pin --update`.",
    " - Secrets are NOT in this file: each env var is read from GateZero's environment ({ from: env }).",
  ].join("\n");
  const policyYaml = doc.toString({ lineWidth: 0 });
  const parsed = parsePolicy(policyYaml);
  if (!parsed.ok) throw new Error(`generated policy failed validation: ${parsed.error.message}`);

  const wrapper: Record<string, unknown> = {};
  for (const plan of plans) {
    wrapper[plan.entry.name] = {
      command: "npx",
      args: ["-y", `gatezero-core@${VERSION}`, "run", "--policy", input.policyPath, "--server", plan.id],
      ...(Object.keys(plan.plainEnv).length > 0 || plan.secretEnv.length > 0 ? { env: { ...plan.plainEnv } } : {}),
    };
  }
  const secretNames = [...new Set(plans.flatMap((p) => p.secretEnv))].sort();
  const wrapperDoc = {
    _gatezero: {
      generatedBy: `gatezero scan --fix (v${VERSION})`,
      howToUse: "Copy these entries into your MCP client config in place of the originals. This file was generated next to it; your original config was not modified.",
      ...(secretNames.length > 0
        ? { secrets: `Set ${secretNames.join(", ")} in the environment that launches your MCP client (or switch them to { from: file } in the policy). They are intentionally not copied here.` }
        : {}),
    },
    mcpServers: wrapper,
  };
  return { policyYaml, wrapperJson: `${JSON.stringify(wrapperDoc, null, 2)}\n`, servers: plans.map((p) => ({ id: p.id, name: p.entry.name, file: p.file })), notes };
}

export class FixFileExistsError extends Error {}

/** Write both files, refusing to overwrite existing ones unless `force`. */
export async function writeFix(output: FixOutput, paths: { readonly policy: string; readonly wrapper: string }, force = false): Promise<void> {
  const flag = force ? "w" : "wx";
  if (!force) {
    // Check both first so a conflict on the second file never leaves a half-written fix behind.
    for (const path of [paths.policy, paths.wrapper]) {
      if (await stat(path).then(() => true, () => false)) throw new FixFileExistsError(`${path} already exists; refusing to overwrite (use --force or --out-dir)`);
    }
  }
  const write = async (path: string, data: string): Promise<void> => {
    try {
      await writeFile(path, data, { encoding: "utf8", flag });
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") throw new FixFileExistsError(`${path} already exists; refusing to overwrite (use --force or --out-dir)`);
      throw err;
    }
  };
  await write(paths.policy, output.policyYaml);
  await write(paths.wrapper, output.wrapperJson);
}
