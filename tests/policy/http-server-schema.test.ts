import { describe, expect, it } from "vitest";
import { parsePolicy } from "../../src/policy/index.js";

function policy(server: string): string {
  return `version: 1
name: t
default: deny
servers:
  remote:
${server
  .split("\n")
  .map((l) => `    ${l}`)
  .join("\n")}
rules: []
`;
}

const parse = (server: string) => parsePolicy(policy(server));
const error = (server: string): string => {
  const r = parse(server);
  if (r.ok) throw new Error("expected a validation error");
  return r.error.message;
};

describe("servers[id].transport", () => {
  it("defaults to stdio (v0.1 policies parse unchanged)", () => {
    const r = parse("command: npx");
    expect(r.ok && r.value.policy.servers["remote"]).toEqual({ transport: "stdio", command: "npx", args: [], credentials: {}, require_delegation: false });
  });

  it("accepts an http server with secret header references and static headers", () => {
    const r = parse(`transport: http
url: https://mcp.example.com/mcp
headers:
  Authorization: { from: env, key: REMOTE_TOKEN, prefix: "Bearer " }
  X-Api-Key: { from: file, path: ./secrets/key }
  X-Team: platform
require_delegation: true`);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.policy.servers["remote"]).toEqual({
        transport: "http",
        url: "https://mcp.example.com/mcp",
        headers: {
          Authorization: { from: "env", key: "REMOTE_TOKEN", prefix: "Bearer " },
          "X-Api-Key": { from: "file", path: "./secrets/key" },
          "X-Team": "platform",
        },
        require_delegation: true,
      });
    }
  });

  it.each(["http://127.0.0.1:8080/mcp", "http://localhost:3000/mcp", "http://[::1]:9000/mcp", "https://10.0.0.5/mcp"])("accepts %s", (url) => {
    expect(parse(`transport: http\nurl: "${url}"`).ok).toBe(true);
  });

  it.each([
    ["plaintext to a public host", "http://example.com/mcp", /loopback/],
    ["plaintext to a private IP", "http://10.0.0.5/mcp", /loopback/],
    ["plaintext to a look-alike host", "http://127.0.0.1.evil.com/mcp", /loopback/],
    ["other scheme", "ftp://example.com/mcp", /https/],
    ["file scheme", "file:///etc/passwd", /https/],
    ["credentials in the URL", "https://user:pass@example.com/mcp", /Credentials in the URL/],
    ["fragment", "https://example.com/mcp#x", /fragment/],
    ["not a URL", "mcp.example.com", /absolute URL/],
  ])("rejects %s", (_name, url, message) => {
    expect(error(`transport: http\nurl: "${url}"`)).toMatch(message);
  });

  it("rejects inline values for credential headers (secrets never live in the YAML)", () => {
    for (const name of ["Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "Private-Token"]) {
      expect(error(`transport: http\nurl: https://x.example/mcp\nheaders:\n  ${name}: ghp_inline_secret`)).toMatch(/secret reference/);
    }
  });

  it("rejects header injection, transport-controlled headers and case-insensitive duplicates", () => {
    const yamlString = (s: string): string => JSON.stringify(s); // JSON escapes are valid YAML double-quoted escapes
    expect(error(`transport: http\nurl: https://x.example/mcp\nheaders:\n  X-Team: ${yamlString("a\r\nX-Evil: 1")}`)).toMatch(/printable ASCII/);
    expect(error(`transport: http\nurl: https://x.example/mcp\nheaders:\n  Authorization: { from: env, key: T, prefix: ${yamlString("Bearer \n")} }`)).toMatch(/printable ASCII/);
    for (const reserved of ["Host", "Content-Length", "Mcp-Session-Id", "mcp-protocol-version", "Transfer-Encoding"]) {
      expect(error(`transport: http\nurl: https://x.example/mcp\nheaders:\n  ${reserved}: x`)).toMatch(/controlled by the MCP transport/);
    }
    expect(error(`transport: http\nurl: https://x.example/mcp\nheaders:\n  X-Team: a\n  x-team: b`)).toMatch(/Duplicate header/);
    expect(error(`transport: http\nurl: https://x.example/mcp\nheaders:\n  "Bad Header": a`)).toMatch(/header name/);
  });

  it("is strict per transport: stdio fields on http (and vice versa) are rejected", () => {
    expect(parse(`transport: http\nurl: https://x.example/mcp\ncommand: npx`).ok).toBe(false);
    expect(parse(`transport: http\nurl: https://x.example/mcp\ncredentials: { A: { from: env, key: A } }`).ok).toBe(false);
    expect(parse(`transport: stdio\ncommand: npx\nurl: https://x.example/mcp`).ok).toBe(false);
    expect(parse(`transport: http`).ok).toBe(false);
    expect(parse(`transport: websocket\nurl: https://x.example/mcp`).ok).toBe(false);
  });
});
