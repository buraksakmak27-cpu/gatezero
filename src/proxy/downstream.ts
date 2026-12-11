/**
 * Connection to the single downstream MCP server:
 * - stdio: spawned with a minimal env plus its credentials;
 * - http:  Streamable HTTP, with the resolved secret headers injected into
 *          every outbound request. Cross-origin redirects are never followed
 *          (the SDK's default 'same-origin' policy), so headers cannot leak to
 *          another origin. Error messages are scrubbed of secret values before
 *          they leave this module.
 */
import { AsyncLocalStorage } from "node:async_hooks";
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
import { IsolatedStdioTransport, IsolationError, planIsolation, type IsolationPlan } from "./isolation.js";
import { createResponseScrubber } from "./scrub.js";
import { VERSION } from "../version.js";

export interface CallOptions {
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  /**
   * Extra HTTP headers for this one call (credential broker injection).
   * Only HTTP downstreams support them; a stdio downstream rejects the call.
   */
  readonly headers?: Readonly<Record<string, string>> | undefined;
}

/** What the gateway needs from a downstream server. */
export interface DownstreamTools {
  listTools(params: ListToolsRequest["params"], options?: CallOptions): Promise<ListToolsResult>;
  callTool(name: string, args: Record<string, unknown>, options?: CallOptions): Promise<CallToolResult>;
}

export interface DownstreamConnection extends DownstreamTools {
  close(): Promise<void>;
  /** How an isolated stdio server was launched (undefined without `isolation`). */
  readonly isolation?: IsolationPlan | undefined;
}

/** Isolation was violated at runtime (output cap or call deadline): the process tree was killed. */
export interface IsolationViolationEvent {
  readonly code: "ISOLATION_LIMIT_EXCEEDED" | "ISOLATION_TIMEOUT";
  readonly message: string;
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
  /** Base directory for a relative isolation.allowed_cwd (the policy's directory). */
  readonly baseDir?: string;
  /** Isolation violations (audited by the caller as isolation_violation). */
  readonly onIsolationViolation?: (event: IsolationViolationEvent) => void;
  /** OS sandbox lookup override (tests). */
  readonly findSandbox?: (name: "bwrap" | "sandbox-exec") => string | undefined;
}

const toRequestOptions = (options: CallOptions = {}): { signal?: AbortSignal; timeout?: number } => ({
  ...(options.signal ? { signal: options.signal } : {}),
  ...(options.timeoutMs !== undefined ? { timeout: options.timeoutMs } : {}),
});

/** Per-call headers, visible only to the fetch calls made while that call is being sent. */
const callHeaders = new AsyncLocalStorage<Readonly<Record<string, string>>>();

/** fetch that adds the current call's broker headers (if any) on top of the static ones. */
const fetchWithCallHeaders = (input: string | URL, init?: RequestInit): Promise<Response> => {
  const extra = callHeaders.getStore();
  if (extra === undefined) return fetch(input, init);
  const headers = new Headers(init?.headers);
  for (const [name, value] of Object.entries(extra)) headers.set(name, value);
  return fetch(input, { ...init, headers });
};

function createTransport(options: ConnectDownstreamOptions, onViolation: (err: IsolationError) => void): { transport: Transport; plan?: IsolationPlan } {
  const { config } = options;
  if (config.transport !== "http" && config.isolation !== undefined) {
    // Throws IsolationError (cwd violation, sandbox required but unavailable): the server is not started.
    const plan = planIsolation({
      command: config.command,
      args: config.args,
      isolation: config.isolation,
      secrets: options.secrets,
      parentEnv: options.parentEnv ?? process.env,
      baseDir: options.baseDir ?? process.cwd(),
      ...(options.findSandbox !== undefined ? { findSandbox: options.findSandbox } : {}),
    });
    return { transport: new IsolatedStdioTransport({ plan, stderr: options.stderr ?? "inherit", onViolation }), plan };
  }
  return { transport: createPlainTransport(options) };
}

function createPlainTransport(options: ConnectDownstreamOptions): Transport {
  const { config } = options;
  if (config.transport === "http") {
    return new StreamableHTTPClientTransport(new URL(config.url), {
      requestInit: { headers: buildHttpHeaders(config, options.secrets), credentials: "omit" },
      redirectPolicy: "same-origin",
      fetch: fetchWithCallHeaders,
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
      // After an isolation violation every pending/later call fails with the violation itself.
      if (violation !== undefined) throw new Error(scrub.text(violation.message));
      throw new Error(scrub.text(err instanceof Error ? err.message : String(err)));
    }
  };
  let violation: IsolationError | undefined;
  const report = (err: IsolationError): void => {
    if (violation !== undefined) return;
    violation = err;
    if (err.code === "ISOLATION_LIMIT_EXCEEDED" || err.code === "ISOLATION_TIMEOUT") options.onIsolationViolation?.({ code: err.code, message: err.message });
  };
  const { transport, plan } = createTransport(options, report);
  const client = new Client({ name: "gatezero", version: VERSION }, { capabilities: {} });
  let closing = false;
  client.onclose = () => {
    if (!closing) options.onClose?.();
  };
  await scrubbed(() => client.connect(transport));

  /** Per-call deadline of an isolated server: a runaway server's process tree is killed. */
  const deadline = <T>(work: () => Promise<T>): Promise<T> => {
    const ms = plan?.callTimeoutMs;
    if (ms === undefined) return work();
    if (violation !== undefined) return Promise.reject(violation);
    return new Promise<T>((resolveCall, rejectCall) => {
      const timer = setTimeout(() => {
        const err = new IsolationError("ISOLATION_TIMEOUT", `call exceeded call_timeout_ms (${ms}); process tree killed`);
        report(err);
        if (transport instanceof IsolatedStdioTransport) transport.kill();
        rejectCall(err);
      }, ms);
      work().then(
        (value) => {
          clearTimeout(timer);
          resolveCall(value);
        },
        (err: unknown) => {
          clearTimeout(timer);
          rejectCall(err);
        },
      );
    });
  };

  return {
    isolation: plan,
    listTools: (params, callOptions) => scrubbed(() => deadline(() => client.listTools(params, toRequestOptions(callOptions)))),
    callTool: (name, args, callOptions) =>
      scrubbed(() => deadline(() => {
        const send = (): Promise<CallToolResult> =>
          client.request({ method: "tools/call", params: { name, arguments: args } }, CallToolResultSchema, toRequestOptions(callOptions));
        const headers = callOptions?.headers;
        if (headers === undefined || Object.keys(headers).length === 0) return send();
        if (options.config.transport !== "http") return Promise.reject(new Error("per-call header injection needs an HTTP downstream (fail-closed)"));
        return callHeaders.run(headers, send);
      })),
    close: async () => {
      closing = true;
      await client.close();
    },
  };
}
