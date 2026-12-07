/**
 * `gatezero learn`: an observe-only MCP stdio proxy.
 *
 * Default (fail-closed): `tools/list` is proxied and every discovered tool
 * name is recorded; `tools/call` is DENIED (the requested name is still
 * recorded) and never reaches the downstream server.
 *
 * `passthrough: true` (CLI `--passthrough`, development only): `tools/call`
 * is forwarded WITHOUT any policy, equivalent to connecting the client to the
 * server directly (plus env isolation and response scrubbing). Never part of
 * `gatezero run`; no audit log is written in either mode.
 *
 * Only tool NAMES and annotations are recorded; argument values never are.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { DETECTOR_NAMES } from "../audit/detectors.js";
import { resolveCredentials } from "../config/secrets.js";
import { connectDownstream, type DownstreamConnection } from "../proxy/downstream.js";
import { createResponseScrubber } from "../proxy/scrub.js";
import { VERSION } from "../version.js";
import type { ObservedTool, ToolAnnotations } from "./generator.js";

export interface LearnSessionOptions {
  readonly command: string;
  readonly args: readonly string[];
  /** Env var names passed through to the downstream server (values never logged or stored). */
  readonly credentialEnv?: readonly string[];
  readonly parentEnv?: Readonly<Record<string, string | undefined>>;
  readonly stderr?: "inherit" | "pipe" | "ignore";
  /** Forward tools/call unchecked (development only). Default false: calls are denied. */
  readonly passthrough?: boolean;
  /** Called when the downstream server exits on its own. */
  readonly onDownstreamClose?: () => void;
}

export interface LearnSession {
  readonly server: Server;
  /** Tools seen so far: names + annotations, in first-seen order. */
  observed(): ObservedTool[];
  /** Number of tools/call requests proxied. */
  readonly callCount: number;
  close(): Promise<void>;
}

/** Cap on distinct recorded names, so a hostile server cannot exhaust memory. */
const MAX_OBSERVED_TOOLS = 10_000;
const MAX_NAME_LENGTH = 1024;

function annotationsOf(value: unknown): ToolAnnotations {
  if (typeof value !== "object" || value === null) return {};
  const a = value as Record<string, unknown>;
  return {
    ...(typeof a["readOnlyHint"] === "boolean" ? { readOnlyHint: a["readOnlyHint"] } : {}),
    ...(typeof a["destructiveHint"] === "boolean" ? { destructiveHint: a["destructiveHint"] } : {}),
  };
}

export async function startLearnSession(options: LearnSessionOptions): Promise<LearnSession> {
  const env = options.parentEnv ?? process.env;
  const credentials = Object.fromEntries((options.credentialEnv ?? []).map((name) => [name, { from: "env" as const, key: name }]));
  const secrets = await resolveCredentials(credentials, { env });
  const scrub = createResponseScrubber(secrets, [...DETECTOR_NAMES]);

  const downstream: DownstreamConnection = await connectDownstream({
    config: { transport: "stdio", command: options.command, args: [...options.args], credentials: {}, require_delegation: false },
    secrets,
    parentEnv: env,
    stderr: options.stderr ?? "inherit",
    ...(options.onDownstreamClose !== undefined ? { onClose: options.onDownstreamClose } : {}),
  });

  const tools = new Map<string, ToolAnnotations>();
  let callCount = 0;
  const record = (name: unknown, annotations: ToolAnnotations = {}): void => {
    if (typeof name !== "string" || name.length === 0 || name.length > MAX_NAME_LENGTH) return;
    if (!tools.has(name) && tools.size >= MAX_OBSERVED_TOOLS) return;
    const prev = tools.get(name) ?? {};
    tools.set(name, { ...prev, ...annotations });
  };

  const server = new Server({ name: "gatezero-learn", version: VERSION }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async (request, extra) => {
    const result = await downstream.listTools(request.params, { signal: extra.signal });
    for (const tool of result.tools) record(tool.name, annotationsOf(tool.annotations));
    return scrub(result) as typeof result;
  });
  server.setRequestHandler(CallToolRequestSchema, async (request, extra): Promise<CallToolResult> => {
    callCount++;
    record(request.params.name);
    if (options.passthrough !== true) {
      return {
        content: [
          {
            type: "text",
            text: "GateZero learn (observe-only): tools/call is denied; the tool name was recorded. Re-run with --passthrough to forward calls (development only).",
          },
        ],
        isError: true,
      };
    }
    try {
      const result = await downstream.callTool(request.params.name, request.params.arguments ?? {}, { signal: extra.signal, timeoutMs: 60_000 });
      return scrub(result) as CallToolResult;
    } catch (err: unknown) {
      const message = scrub.text(err instanceof Error ? err.message : String(err)).slice(0, 1000);
      return { content: [{ type: "text", text: `Downstream tool call failed: ${message}` }], isError: true };
    }
  });

  return {
    server,
    observed: () => [...tools].map(([name, annotations]) => ({ name, annotations })),
    get callCount() {
      return callCount;
    },
    close: async () => {
      await server.close().catch(() => undefined);
      await downstream.close();
    },
  };
}
