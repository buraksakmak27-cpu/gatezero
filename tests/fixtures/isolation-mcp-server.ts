/**
 * Mock stdio MCP server for process-isolation tests.
 *   env_keys        -> sorted names of its environment variables
 *   cwd             -> its working directory
 *   big_output      -> a text result of `bytes` bytes (one huge stdout frame)
 *   stderr_flood    -> writes one stderr line of `bytes` bytes, then answers
 *   spawn_grandchild-> starts a long-lived grandchild process, returns its pid
 *   hang            -> never answers
 */
import { spawn } from "node:child_process";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "isolation-mock", version: "1.0.0" }, { capabilities: { tools: {} } });
const obj = { type: "object" as const, properties: {} };

server.setRequestHandler(ListToolsRequestSchema, () => ({
  tools: ["env_keys", "cwd", "big_output", "stderr_flood", "spawn_grandchild", "hang"].map((name) => ({ name, inputSchema: obj })),
}));

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const args = req.params.arguments ?? {};
  const bytes = typeof args["bytes"] === "number" ? args["bytes"] : 0;
  const text = (t: string) => ({ content: [{ type: "text" as const, text: t }] });
  switch (req.params.name) {
    case "env_keys":
      return text(JSON.stringify(Object.keys(process.env).sort()));
    case "cwd":
      return text(process.cwd());
    case "big_output":
      return text("x".repeat(bytes));
    case "stderr_flood":
      process.stderr.write(`${"e".repeat(bytes)}\n`);
      await new Promise((r) => setTimeout(r, 200));
      return text("flooded");
    case "spawn_grandchild": {
      const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
      return text(String(child.pid));
    }
    case "hang":
      return new Promise<never>(() => undefined);
    default:
      return { content: [{ type: "text" as const, text: "unknown tool" }], isError: true };
  }
});

await server.connect(new StdioServerTransport());
