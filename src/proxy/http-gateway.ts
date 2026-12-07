/**
 * `gatezero serve`: GateZero exposed over MCP Streamable HTTP.
 *
 * This module is transport plumbing only. Every session gets its own MCP
 * `Server` from `createGatewayServer(gateway)`, and all of them share the ONE
 * `Gateway` instance, so tools/list and tools/call go through exactly the same
 * pipeline as `gatezero run` (circuit breaker -> delegation -> deterministic
 * policy -> audit -> approval -> forwarding -> response scrubbing). No
 * authorization decision is made here.
 *
 * HTTP-level guards (all fail-closed, all BEFORE the body is parsed or any
 * MCP message is handled):
 * - `Authorization: Bearer <token>` on every request (constant-time).
 * - Host check when bound to loopback (DNS-rebinding guard).
 * - Only `/mcp`; only POST / GET / DELETE.
 * - Body cap (default 1 MiB), header and request-receive timeouts.
 * - Bounded number of sessions; idle sessions are closed.
 */
import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { createBearerVerifier, MIN_TOKEN_LENGTH } from "../approval/http-server.js";
import { createGatewayServer, type Gateway } from "./gateway.js";
import { VERSION } from "../version.js";

export const MCP_PATH = "/mcp";
export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
export const DEFAULT_MAX_SESSIONS = 64;
export const DEFAULT_SESSION_IDLE_MS = 30 * 60 * 1000;

const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["127.0.0.1", "::1", "localhost"]);

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host.toLowerCase().replace(/^\[|\]$/g, ""));
}

export interface HttpGatewayOptions {
  /** The single enforcement pipeline shared by every session. */
  readonly gateway: Gateway;
  /** Bearer token clients must present (>= 32 characters). */
  readonly authToken: string;
  /** Bind address (default 127.0.0.1). */
  readonly host?: string;
  /** Port (default 0 = random). */
  readonly port?: number;
  readonly maxBodyBytes?: number;
  readonly maxSessions?: number;
  readonly sessionIdleTimeoutMs?: number;
  /** Time allowed to receive request headers (default 10 s). */
  readonly headersTimeoutMs?: number;
  /** Time allowed to receive a whole request incl. body (default 30 s). Responses may stream longer (approvals). */
  readonly requestTimeoutMs?: number;
  readonly serverInfo?: { readonly name: string; readonly version: string };
  readonly log?: (message: string) => void;
}

export interface HttpGateway {
  /** e.g. http://127.0.0.1:8080/mcp */
  readonly url: string;
  readonly host: string;
  readonly port: number;
  readonly sessionCount: number;
  close(): Promise<void>;
}

interface Session {
  readonly transport: StreamableHTTPServerTransport;
  readonly close: () => Promise<void>;
  lastSeen: number;
  inFlight: number;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly headers: Readonly<Record<string, string>> = {},
  ) {
    super(message);
  }
}

/** JSON-RPC-shaped error body (what MCP clients expect from this endpoint). */
function sendError(res: ServerResponse, status: number, message: string, headers: Readonly<Record<string, string>> = {}): void {
  if (res.headersSent) {
    res.end();
    return;
  }
  const body = JSON.stringify({ jsonrpc: "2.0", error: { code: status === 400 ? -32700 : -32000, message }, id: null });
  res.writeHead(status, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), "Cache-Control": "no-store", ...headers });
  res.end(body);
}

async function readBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const declared = Number(req.headers["content-length"] ?? "0");
  if (Number.isFinite(declared) && declared > maxBytes) throw new HttpError(413, "Request body too large");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > maxBytes) throw new HttpError(413, "Request body too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export async function startHttpGateway(options: HttpGatewayOptions): Promise<HttpGateway> {
  if (typeof options.authToken !== "string" || options.authToken.length < MIN_TOKEN_LENGTH) {
    throw new Error(`HTTP gateway auth token must be at least ${MIN_TOKEN_LENGTH} characters`);
  }
  const verifyBearer = createBearerVerifier(options.authToken);
  const bindHost = options.host ?? "127.0.0.1";
  const loopback = isLoopbackHost(bindHost);
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const maxSessions = options.maxSessions ?? DEFAULT_MAX_SESSIONS;
  const idleMs = options.sessionIdleTimeoutMs ?? DEFAULT_SESSION_IDLE_MS;
  const info = options.serverInfo ?? { name: "gatezero", version: VERSION };
  const log = options.log ?? ((message: string) => void process.stderr.write(`[gatezero] ${message}\n`));

  const sessions = new Map<string, Session>();
  let pendingInits = 0;
  let port = 0;

  const openSession = async (): Promise<Session> => {
    let session: Session | undefined;
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => {
        if (session !== undefined) sessions.set(id, session);
      },
      onsessionclosed: (id) => void sessions.delete(id),
    });
    const mcp = createGatewayServer(options.gateway, info);
    const close = async (): Promise<void> => {
      const id = transport.sessionId;
      if (id !== undefined) sessions.delete(id);
      await mcp.close().catch(() => undefined);
    };
    transport.onclose = () => {
      const id = transport.sessionId;
      if (id !== undefined) sessions.delete(id);
    };
    session = { transport, close, lastSeen: Date.now(), inFlight: 0 };
    await mcp.connect(transport);
    return session;
  };

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    // 1. DNS-rebinding guard (loopback binds only; behind a proxy the Host is the public name).
    if (loopback) {
      const host = (req.headers.host ?? "").toLowerCase();
      const allowed = [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`];
      if (!allowed.includes(host)) throw new HttpError(421, "Misdirected request");
    }
    // 2. Route.
    const path = new URL(req.url ?? "/", "http://localhost").pathname;
    if (path !== MCP_PATH) throw new HttpError(404, "Not found");
    // 3. Authentication, before reading the body or touching any session.
    if (!verifyBearer(req.headers.authorization)) {
      throw new HttpError(401, "Unauthorized", { "WWW-Authenticate": 'Bearer realm="gatezero"' });
    }
    if (req.method !== "POST" && req.method !== "GET" && req.method !== "DELETE") {
      throw new HttpError(405, "Method not allowed", { Allow: "GET, POST, DELETE" });
    }

    let body: unknown;
    if (req.method === "POST") {
      const raw = await readBody(req, maxBodyBytes);
      try {
        body = JSON.parse(raw.toString("utf8")) as unknown;
      } catch {
        throw new HttpError(400, "Parse error: body is not valid JSON");
      }
    }

    const header = req.headers["mcp-session-id"];
    const sessionId = typeof header === "string" ? header : undefined;
    let session: Session | undefined;
    if (sessionId !== undefined) {
      session = sessions.get(sessionId);
      if (session === undefined) throw new HttpError(404, "Session not found");
    } else if (req.method === "POST" && isInitializeRequest(body)) {
      if (sessions.size + pendingInits >= maxSessions) throw new HttpError(503, "Too many sessions", { "Retry-After": "30" });
      pendingInits++;
      try {
        session = await openSession();
      } finally {
        pendingInits--;
      }
    } else {
      throw new HttpError(400, "Bad request: missing Mcp-Session-Id (send initialize first)");
    }

    session.lastSeen = Date.now();
    session.inFlight++;
    try {
      await session.transport.handleRequest(req, res, body);
    } finally {
      session.inFlight--;
      session.lastSeen = Date.now();
    }
  };

  const server: HttpServer = createServer((req, res) => {
    handle(req, res).catch((err: unknown) => {
      if (err instanceof HttpError) {
        sendError(res, err.status, err.message, err.headers);
        if (err.status === 413) req.resume();
        return;
      }
      log(`http gateway error: ${err instanceof Error ? err.name : "unknown"}`);
      sendError(res, 500, "Internal error (fail-closed)");
    });
  });
  server.headersTimeout = options.headersTimeoutMs ?? 10_000;
  server.requestTimeout = options.requestTimeoutMs ?? 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;

  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, bindHost, () => {
      server.off("error", reject);
      resolveListen();
    });
  });
  port = (server.address() as AddressInfo).port;

  const sweep = setInterval(
    () => {
      const cutoff = Date.now() - idleMs;
      for (const session of [...sessions.values()]) {
        if (session.inFlight === 0 && session.lastSeen < cutoff) void session.close();
      }
    },
    Math.max(1000, Math.min(60_000, idleMs)),
  );
  sweep.unref();

  const urlHost = bindHost.includes(":") ? `[${bindHost}]` : bindHost;
  return {
    url: `http://${urlHost}:${port}${MCP_PATH}`,
    host: bindHost,
    port,
    get sessionCount() {
      return sessions.size;
    },
    close: async () => {
      clearInterval(sweep);
      await Promise.all([...sessions.values()].map((s) => s.close()));
      sessions.clear();
      server.closeAllConnections();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    },
  };
}
