/**
 * Connection to the single downstream MCP server (spawned over stdio).
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  CallToolResultSchema,
  type CallToolResult,
  type ListToolsRequest,
  type ListToolsResult,
} from "@modelcontextprotocol/sdk/types.js";
import type { ResolvedSecrets } from "../config/secrets.js";
import type { ServerConfig } from "../policy/schema.js";
import { buildDownstreamEnv } from "./env.js";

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

export async function connectDownstream(options: ConnectDownstreamOptions): Promise<DownstreamConnection> {
  const transport = new StdioClientTransport({
    command: options.config.command,
    args: [...options.config.args],
    env: buildDownstreamEnv(options.secrets, options.parentEnv),
    stderr: options.stderr ?? "inherit",
    ...(options.cwd !== undefined ? { cwd: options.cwd } : {}),
  });
  const client = new Client({ name: "gatezero", version: "0.1.0" }, { capabilities: {} });
  let closing = false;
  client.onclose = () => {
    if (!closing) options.onClose?.();
  };
  await client.connect(transport);

  return {
    listTools: (params, callOptions) => client.listTools(params, toRequestOptions(callOptions)),
    callTool: (name, args, callOptions) =>
      client.request({ method: "tools/call", params: { name, arguments: args } }, CallToolResultSchema, toRequestOptions(callOptions)),
    close: async () => {
      closing = true;
      await client.close();
    },
  };
}
