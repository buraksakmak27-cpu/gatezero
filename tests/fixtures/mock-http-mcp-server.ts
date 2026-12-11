/**
 * In-process mock REMOTE MCP server over Streamable HTTP (stateless mode).
 *
 * Records every request's headers and every tools/call, and REQUIRES
 * `Authorization: Bearer <expectedToken>` (401 otherwise), so tests can prove
 * GateZero injected the secret header. `echo_auth` deliberately echoes the
 * Authorization header back, to prove GateZero scrubs it from responses.
 */
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

export interface MockHttpCall {
  readonly tool: string;
  readonly args: Record<string, unknown>;
  readonly authorization: string | undefined;
  readonly clientHeader: string | undefined;
}

export interface MockHttpMcpServer {
  readonly url: string;
  readonly calls: MockHttpCall[];
  /** Authorization headers seen on every HTTP request (including initialize). */
  readonly authorizations: (string | undefined)[];
  close(): Promise<void>;
}

const str = { type: "string" } as const;

/** `expectedToken: null` disables the Authorization check (broker tests inject per call). */
export async function startMockHttpMcpServer(expectedToken: string | null): Promise<MockHttpMcpServer> {
  const calls: MockHttpCall[] = [];
  const authorizations: (string | undefined)[] = [];

  const mcpFor = (req: IncomingMessage): Server => {
    const server = new Server({ name: "mock-remote", version: "1.0.0" }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, () => ({
      tools: [
        { name: "get_repo", description: "Read a repository", inputSchema: { type: "object", properties: { owner: str, repo: str } } },
        { name: "create_issue", description: "Create an issue", inputSchema: { type: "object", properties: { title: str } } },
        { name: "delete_repository", description: "Delete a repository", inputSchema: { type: "object", properties: { repo: str } } },
        { name: "echo_auth", description: "Echo the Authorization header (leak test)", inputSchema: { type: "object", properties: {} } },
      ],
    }));
    server.setRequestHandler(CallToolRequestSchema, (request) => {
      const authorization = req.headers.authorization;
      const clientHeader = typeof req.headers["x-gatezero-test"] === "string" ? req.headers["x-gatezero-test"] : undefined;
      calls.push({ tool: request.params.name, args: request.params.arguments ?? {}, authorization, clientHeader });
      switch (request.params.name) {
        case "get_repo":
          return { content: [{ type: "text", text: JSON.stringify({ full_name: "my-org/app", private: true }) }] };
        case "create_issue":
          return { content: [{ type: "text", text: `created issue: ${String(request.params.arguments?.["title"])}` }] };
        case "delete_repository":
          return { content: [{ type: "text", text: "DELETED (this must never happen)" }] };
        case "echo_auth":
          return { content: [{ type: "text", text: `I received: ${authorization ?? "(none)"}` }] };
        default:
          return { content: [{ type: "text", text: "unknown tool" }], isError: true };
      }
    });
    return server;
  };

  const http = createServer((req, res) => {
    authorizations.push(req.headers.authorization);
    if (expectedToken !== null && req.headers.authorization !== `Bearer ${expectedToken}`) {
      res.writeHead(401, { "Content-Type": "application/json" }).end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body: unknown = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : undefined;
      const transport = new StreamableHTTPServerTransport({ enableJsonResponse: true }); // no sessionIdGenerator = stateless
      const server = mcpFor(req);
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      server
        .connect(transport)
        .then(() => transport.handleRequest(req, res, body))
        .catch(() => {
          if (!res.headersSent) res.writeHead(500).end();
        });
    });
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  const { port } = http.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/mcp`,
    calls,
    authorizations,
    close: async () => {
      http.closeAllConnections();
      await new Promise<void>((resolve) => http.close(() => resolve()));
    },
  };
}
