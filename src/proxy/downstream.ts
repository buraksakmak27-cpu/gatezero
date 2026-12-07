/**
 * Connection to the single downstream MCP server:
 * - stdio: spawned with a minimal env plus its credentials;
 * - http:  Streamable HTTP, with the resolved secret headers injected into
 *          every outbound request. Cross-origin redirects are never followed
 *          (the SDK's default 'same-origin' policy), so headers cannot leak to
 *          another origin. Error messages are scrubbed of secret values before
 *          they leave this module.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  CallToolResultSchema,
  type CallToolResult,
  type ListToolsRequest,
  type ListToolsResult,
} from "@modelcontextprotocol/sdk/types.js";
import { buildHttpHeaders, type ResolvedSecrets } from "../config/secrets.js";
import type { ServerConfig } from "../policy/schema.js";
import { buildDownstreamEnv } from "./env.js";
import { createResponseScrubber } from "./scrub.js";
import { VERSION } from "../version.js";

export interface CallOptions {
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
}

/** What the gateway needs from a downstream server. */
export interface DownstreamTools {
  listTools(params: ListToolsRequest["params"], options?: CallOptions): Promise<ListToolsResult>;
  callTool(name: string, args: Record<string, unknown>, options?: CallOptions): Promise<CallToolResult>;
}

export interface DownstreamConnection extends DownstreamTools {
  close(): Promise<void>;
}

export interface ConnectDownstreamOptions {
  readonly config: ServerConfig;
  readonly secrets: ResolvedSecrets;
  /** Parent env to take the safe base variables from (default process.env). */
  readonly parentEnv?: Readonly<Record<string, string | undefined>>;
  /** Downstream stderr handling (default "inherit": goes to GateZero's stderr, never stdout). */
  readonly stderr?: "inherit" | "pipe" | "ignore";
  readonly cwd?: string;
  /** Called if the downstream connection closes unexpectedly. */
  readonly onClose?: () => void;
}

const toRequestOptions = (options: CallOptions = {}): { signal?: AbortSignal; timeout?: number } => ({
  ...(options.signal ? { signal: options.signal } : {}),
  ...(options.timeoutMs !== undefined ? { timeout: options.timeoutMs } : {}),
});

function createTransport(options: ConnectDownstreamOptions): Transport {
  const { config } = options;
  if (config.transport === "http") {
    return new StreamableHTTPClientTransport(new URL(config.url), {
      requestInit: { headers: buildHttpHeaders(config, options.secrets), credentials: "omit" },
      redirectPolicy: "same-origin",
    });
  }
  return new StdioClientTransport({
    command: config.command,
    args: [...config.args],
    env: buildDownstreamEnv(options.secrets, options.parentEnv),
    stderr: options.stderr ?? "inherit",
    ...(options.cwd !== undefined ? { cwd: options.cwd } : {}),
  });
}

export async function connectDownstream(options: ConnectDownstreamOptions): Promise<DownstreamConnection> {
  const scrub = createResponseScrubber(options.secrets, []);
  /** Re-throw with secret values removed (an HTTP error body could echo a header). */
  const scrubbed = async <T>(work: () => Promise<T>): Promise<T> => {
    try {
      return await work();
    } catch (err: unknown) {
      throw new Error(scrub.text(err instanceof Error ? err.message : String(err)));
    }
  };
  const transport = createTransport(options);
  const client = new Client({ name: "gatezero", version: VERSION }, { capabilities: {} });
  let closing = false;
  client.onclose = () => {
    if (!closing) options.onClose?.();
  };
  await scrubbed(() => client.connect(transport));

  return {
    listTools: (params, callOptions) => scrubbed(() => client.listTools(params, toRequestOptions(callOptions))),
    callTool: (name, args, callOptions) =>
      scrubbed(() =>
        client.request({ method: "tools/call", params: { name, arguments: args } }, CallToolResultSchema, toRequestOptions(callOptions)),
      ),
    close: async () => {
      closing = true;
      await client.close();
    },
  };
}
