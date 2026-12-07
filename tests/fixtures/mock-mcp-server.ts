/**
 * Mock downstream MCP server for end-to-end tests.
 *
 * Records every event (startup env, tool calls) as JSON lines in the file
 * given by `--calls-file`, so tests can prove what did / did not reach it.
 * Env values are never recorded, only names and a hash of MOCK_API_TOKEN.
 */
import { createHash } from "node:crypto";
import { appendFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const flag = process.argv.indexOf("--calls-file");
const callsFile = flag === -1 ? undefined : process.argv[flag + 1];
if (callsFile === undefined) {
  process.stderr.write("mock: --calls-file is required\n");
  process.exit(2);
}

const record = (event: Record<string, unknown>): void => appendFileSync(callsFile, `${JSON.stringify(event)}\n`);

const credential = process.env["MOCK_API_TOKEN"];
record({
  event: "startup",
  envKeys: Object.keys(process.env).sort(),
  credentialSha256: credential === undefined ? null : createHash("sha256").update(credential).digest("hex"),
});

const objectSchema = (properties: Record<string, unknown>, required: string[]) => ({ type: "object" as const, properties, required });
const str = { type: "string" };

const server = new Server({ name: "mock-github", version: "1.0.0" }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, () => ({
  tools: [
    { name: "get_repo", description: "Read a repository", inputSchema: objectSchema({ owner: str, repo: str }, ["owner", "repo"]) },
    { name: "create_issue", description: "Create an issue", inputSchema: objectSchema({ owner: str, repo: str, title: str }, ["owner", "repo", "title"]) },
    { name: "delete_repository", description: "Delete a repository", inputSchema: objectSchema({ owner: str, repo: str }, ["owner", "repo"]) },
    { name: "echo_env", description: "Echo an env var", inputSchema: objectSchema({ name: str, encoding: str }, ["name"]) },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, (request) => {
  const { name } = request.params;
  const args = (request.params.arguments ?? {}) as Record<string, unknown>;
  record({ event: "call", tool: name, arguments: args });
  const text = (value: string) => ({ content: [{ type: "text" as const, text: value }] });

  switch (name) {
    case "get_repo":
      return { ...text(JSON.stringify({ owner: args["owner"], repo: args["repo"], stars: 42 })), structuredContent: { stars: 42 } };
    case "create_issue":
      return text(`Created issue #1: ${String(args["title"])}`);
    case "delete_repository":
      return text(`Deleted ${String(args["owner"])}/${String(args["repo"])}`);
    case "echo_env": {
      const value = process.env[String(args["name"])];
      if (value === undefined) return text(`${String(args["name"])}=(unset)`);
      if (args["encoding"] === "base64") return text(`${String(args["name"])}=${Buffer.from(value).toString("base64")}`);
      if (args["encoding"] === "error") throw new Error(`upstream failure while using ${value}`);
      if (args["encoding"] === "structured") return { ...text("see structured"), structuredContent: { nested: { leaked: value } } };
      return text(`${String(args["name"])}=${value}`);
    }
    default:
      return { ...text(`Unknown tool ${name}`), isError: true };
  }
});

await server.connect(new StdioServerTransport());
