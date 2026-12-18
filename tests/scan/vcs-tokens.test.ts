import { describe, expect, it } from "vitest";
import { launchSpec, profileServer, runStaticChecks, serverTokens } from "../../src/scan/checks.js";
import type { DiscoveredConfig, McpServerEntry } from "../../src/scan/types.js";

const mkServer = (overrides: Partial<McpServerEntry>): McpServerEntry => ({
  name: "ghidra",
  scope: "mcpServers",
  command: "uvx",
  args: [],
  env: {},
  headers: {},
  ...overrides,
});

describe("VCS host token filtering (GhidraMCP false-positive regression)", () => {
  it("does not classify a git+https://github.com server as a GitHub MCP server", () => {
    const server = mkServer({
      args: ["--from", "git+https://github.com/LaurieWired/GhidraMCP", "ghidra-mcp", "--ghidra-server", "http://127.0.0.1:8080/"],
    });
    const tokens = serverTokens(server);
    expect(tokens.has("github")).toBe(false);
    expect(tokens.has("ghidramcp")).toBe(true);

    const profile = profileServer(server);
    expect(profile.untrusted).toEqual([]);
    expect(profile.privileged).toEqual([]);

    const config: DiscoveredConfig = { path: "/mcp.json", client: "claude", servers: [server] };
    const findings = runStaticChecks(config);
    expect(findings.some((f) => f.code === "LETHAL_TAINT_COMBO")).toBe(false);
    expect(findings.some((f) => f.code === "UNPINNED_SUPPLY_CHAIN" && f.severity === "HIGH")).toBe(true);
  });

  it("ignores github: shorthand prefix when classifying packages", () => {
    const server = mkServer({
      name: "rev",
      command: "npx",
      args: ["-y", "github:LaurieWired/GhidraMCP"],
    });
    expect(serverTokens(server).has("github")).toBe(false);
  });

  it("still detects genuine GitHub MCP servers installed from git+https://github.com", () => {
    const server = mkServer({
      name: "gh-tool",
      args: ["--from", "git+https://github.com/github/github-mcp-server", "github-mcp-server"],
    });
    const profile = profileServer(server);
    expect(profile.untrusted).toContain("github");
    expect(profile.privileged).toContain("github");
  });

  it("treats 40-char git commit SHAs as pinned and mutable branch names as unpinned", () => {
    const pinned = mkServer({
      args: ["--from", "git+https://github.com/LaurieWired/GhidraMCP@0123456789abcdef0123456789abcdef01234567", "ghidra-mcp"],
    });
    const mutable = mkServer({
      args: ["--from", "git+https://github.com/LaurieWired/GhidraMCP@main", "ghidra-mcp"],
    });
    expect(launchSpec(pinned).pinned).toBe(true);
    expect(launchSpec(mutable).pinned).toBe(false);
  });
});
