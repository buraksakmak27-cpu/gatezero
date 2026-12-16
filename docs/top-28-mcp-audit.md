> **Audit Date:** December 16, 2026
> **Methodology:** Automated scan of public GitHub `README.md` setup JSON blocks across top-starred MCP server repositories (261 candidates queried, 28 valid JSON MCP configs extracted). No live systems were touched.
> **Reproducible Script:** [`scripts/audit_top_mcp.py`](../scripts/audit_top_mcp.py)
> **Note:** This audit documents common ecosystem onboarding defaults (unpinned package execution & plaintext JSON credentials) — it is not meant to single out individual maintainers.
# Top 28 GitHub MCP Server README Security Audit

- **MCP server repos audited (valid JSON config in official README):** 28
- **Unpinned runtime package (`npx`, `uvx`, `docker :latest`, or unpinned `git+https`):** 20/28 (71.4%)
  - *Of which unpinned `npx`/`bunx`/`pnpx`:* 13/28 (46.4%)
- **Instruct users to place plaintext API keys/tokens in JSON (`env`, `headers`, or CLI args):** 8/28 (28.6%)
- **At least one of the two risks above (unpinned execution OR plaintext secret):** 21/28 (75.0%)
- **Both unpinned execution AND plaintext secret in the same README config:** 7/28 (25.0%)

## Per-Repository Breakdown

| Repo | Stars | Unpinned Exec | Plaintext Secret | Sample Command |
|---|---:|---|---|---|
| `ChromeDevTools/chrome-devtools-mcp` | 63,802 | Yes | No | `npx -y chrome-devtools-mcp@latest` |
| `microsoft/playwright-mcp` | 41,132 | Yes | No | `npx @playwright/mcp@latest` |
| `DayuanJiang/next-ai-draw-io` | 37,599 | Yes | No | `npx @next-ai-drawio/mcp-server@latest` |
| `github/github-mcp-server` | 35,324 | No | No | `HTTP: https://api.githubcopilot.com/mcp/` |
| `googleapis/mcp-toolbox` | 17,272 | Yes | No | `npx -y @toolbox-sdk/server --prebuilt=postgres --stdio` |
| `GLips/Figma-Context-MCP` | 16,451 | Yes | Yes | `npx -y figma-developer-mcp --figma-api-key=YOUR-KEY --stdio` |
| `LaurieWired/GhidraMCP` | 12,282 | Yes | No | `uvx --from git+https://github.com/LaurieWired/GhidraMCP ghidra-mcp --g` |
| `wonderwhy-er/DesktopCommanderMCP` | 10,625 | Yes | No | `npx -y @wonderwhy-er/desktop-commander@latest` |
| `awslabs/mcp` | 10,035 | Yes | No | `uvx awslabs.core-mcp-server@latest` |
| `gary23w/f-ck_data_brokers` | 10,028 | No | No | `python /path/to/fuck_data_brokers.py mcp` |
| `irinabuht12-oss/google-ads-meta-ads-mcp` | 9,318 | No | No | `HTTP: https://connector.get-ryze.ai/mcp` |
| `idosal/git-mcp` | 8,565 | No | No | `HTTP: https://gitmcp.io/{owner}/{repo}` |
| `AgentDeskAI/browser-tools-mcp` | 7,349 | Yes | No | `npx -y @agentdeskai/browser-tools-mcp@latest` |
| `sooperset/mcp-atlassian` | 6,221 | Yes | Yes | `uvx mcp-atlassian` |
| `makenotion/notion-mcp-server` | 4,750 | Yes | Yes | `npx -y @notionhq/notion-mcp-server` |
| `MarkusPfundstein/mcp-obsidian` | 4,584 | Yes | Yes | `uv --directory <dir_to>/mcp-obsidian run mcp-obsidian` |
| `stickerdaniel/linkedin-mcp-server` | 4,507 | Yes | No | `uvx mcp-server-linkedin@latest` |
| `antvis/mcp-server-chart` | 4,445 | Yes | No | `npx -y @antv/mcp-server-chart` |
| `Pimzino/spec-workflow-mcp` | 4,303 | Yes | No | `npx -y @pimzino/spec-workflow-mcp@latest /path/to/your/project` |
| `bostrot/wslmanager` | 4,104 | Yes | Yes | `npx -y mcp-remote http://127.0.0.1:59133/mcp --header` |
| `aws/agent-toolkit-for-aws` | 3,833 | Yes | No | `uvx mcp-proxy-for-aws-cli@latest https://aws-mcp.us-east-1.api.aws/mcp` |
| `grafana/mcp-grafana` | 3,790 | Yes | Yes | `uvx mcp-grafana` |
| `DIYgod/pinky` | 3,488 | No | No | `pinkyctl mcp` |
| `browserbase/mcp-server-browserbase` | 3,397 | No | No | `HTTP: https://mcp.browserbase.com/mcp` |
| `duty1g/x64dbg-mcp-server` | 2,997 | No | Yes | `HTTP: http://localhost:9094/` |
| `brightdata/brightdata-mcp` | 2,807 | Yes | Yes | `npx @brightdata/mcp` |
| `figma/mcp-server-guide` | 2,637 | No | No | `HTTP: https://mcp.figma.com/mcp` |
| `containers/kubernetes-mcp-server` | 2,329 | Yes | No | `npx -y kubernetes-mcp-server@latest` |

