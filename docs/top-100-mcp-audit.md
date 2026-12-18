# State of MCP Security: Top 100 GitHub MCP Server Quickstart Audit (2026-12-18)

> **Scope & Transparency Note:** This static audit evaluates **default README quickstart configurations** (the copy-paste setup snippets developers actually deploy), not server source code vulnerabilities. All scoring rules are deterministic and reproducible via `scripts/audit_top100_mcp.py`.

## Headline Findings

- **Audited:** Top **100** MCP server repositories on GitHub (by stars) containing client setup configs.
- **Default risk exposure:** **80.0%** (80/100) ship at least one High or Medium default configuration risk.
- **Unpinned execution (`npx`/`uvx`/Docker `:latest`):** **73.0%** (73/100)
- **Plaintext secrets in JSON config:** **24.0%** (24/100)
- **Secrets passed via CLI flags:** **9.0%** (9/100)
- **Insecure install / non-TLS pattern:** **11.0%** (11/100)

## Grade Distribution (A–F)

| Grade | Score Range | Count | Share |
| :---: | :---: | ---: | ---: |
| **A** | 90–100 | 20 | 20.0% |
| **B** | 75–89 | 4 | 4.0% |
| **C** | 60–74 | 46 | 46.0% |
| **D** | 40–59 | 16 | 16.0% |
| **F** | 0–39 | 14 | 14.0% |

## Full Scorecard (Sorted by GitHub Stars)

| # | Repository | Stars | Grade | Score | Key Default Config Findings |
| ---: | --- | ---: | :---: | ---: | --- |
| 1 | [ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp) | 63,915 | **C** | 70 | `UNPINNED_EXECUTION` |
| 2 | [DeusData/codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp) | 50,143 | **B** | 85 | `INSECURE_INSTALL_OR_TRANSPORT` |
| 3 | [microsoft/playwright-mcp](https://github.com/microsoft/playwright-mcp) | 41,213 | **C** | 70 | `UNPINNED_EXECUTION` |
| 4 | [ahujasid/mcp-for-blender](https://github.com/ahujasid/mcp-for-blender) | 39,885 | **D** | 55 | `UNPINNED_EXECUTION`, `INSECURE_INSTALL_OR_TRANSPORT` |
| 5 | [DayuanJiang/next-ai-draw-io](https://github.com/DayuanJiang/next-ai-draw-io) | 37,622 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 6 | [github/github-mcp-server](https://github.com/github/github-mcp-server) | 35,365 | **D** | 40 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG` |
| 7 | [zhouxiaoka/autoclip](https://github.com/zhouxiaoka/autoclip) | 24,500 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 8 | [czlonkowski/n8n-mcp](https://github.com/czlonkowski/n8n-mcp) | 23,427 | **A** | 100 | Clean default config |
| 9 | [Evil0ctal/Douyin_TikTok_Download_API](https://github.com/Evil0ctal/Douyin_TikTok_Download_API) | 21,982 | **A** | 100 | Clean default config |
| 10 | [apify/apify-mcp-server](https://github.com/apify/apify-mcp-server) | 21,465 | **D** | 40 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG` |
| 11 | [xpzouying/xiaohongshu-mcp](https://github.com/xpzouying/xiaohongshu-mcp) | 17,792 | **F** | 30 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 12 | [kajisho5/ffmpeg-skill](https://github.com/kajisho5/ffmpeg-skill) | 17,655 | **C** | 70 | `UNPINNED_EXECUTION` |
| 13 | [googleapis/mcp-toolbox](https://github.com/googleapis/mcp-toolbox) | 17,299 | **C** | 70 | `UNPINNED_EXECUTION` |
| 14 | [GLips/Figma-Context-MCP](https://github.com/GLips/Figma-Context-MCP) | 16,458 | **F** | 30 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 15 | [0x4m4/hexstrike-ai](https://github.com/0x4m4/hexstrike-ai) | 15,241 | **A** | 100 | Clean default config |
| 16 | [CursorTouch/Windows-MCP](https://github.com/CursorTouch/Windows-MCP) | 13,065 | **F** | 15 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `CLI_FLAG_SECRET`, `NO_SECURITY_GUIDANCE` |
| 17 | [hangwin/mcp-chrome](https://github.com/hangwin/mcp-chrome) | 12,601 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 18 | [LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP) | 12,328 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 19 | [BeehiveInnovations/pal-mcp-server](https://github.com/BeehiveInnovations/pal-mcp-server) | 11,929 | **F** | 30 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 20 | [mobile-next/mobile-mcp](https://github.com/mobile-next/mobile-mcp) | 11,449 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 21 | [mutonby/openshorts](https://github.com/mutonby/openshorts) | 10,663 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 22 | [wonderwhy-er/DesktopCommanderMCP](https://github.com/wonderwhy-er/DesktopCommanderMCP) | 10,647 | **D** | 45 | `UNPINNED_EXECUTION`, `INSECURE_INSTALL_OR_TRANSPORT`, `NO_SECURITY_GUIDANCE` |
| 23 | [awslabs/mcp](https://github.com/awslabs/mcp) | 10,039 | **C** | 70 | `UNPINNED_EXECUTION` |
| 24 | [homarr-labs/dashboard-icons](https://github.com/homarr-labs/dashboard-icons) | 9,275 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 25 | [idosal/git-mcp](https://github.com/idosal/git-mcp) | 8,569 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 26 | [homeassistant-ai/ha-mcp](https://github.com/homeassistant-ai/ha-mcp) | 8,483 | **A** | 100 | Clean default config |
| 27 | [firecrawl/firecrawl-mcp-server](https://github.com/firecrawl/firecrawl-mcp-server) | 8,094 | **D** | 40 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG` |
| 28 | [BrowserMCP/mcp](https://github.com/BrowserMCP/mcp) | 7,510 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 29 | [AgentDeskAI/browser-tools-mcp](https://github.com/AgentDeskAI/browser-tools-mcp) | 7,349 | **C** | 70 | `UNPINNED_EXECUTION` |
| 30 | [Coding-Solo/godot-mcp](https://github.com/Coding-Solo/godot-mcp) | 7,153 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 31 | [massCodeIO/massCode](https://github.com/massCodeIO/massCode) | 7,131 | **A** | 100 | Clean default config |
| 32 | [21st-dev/magic-mcp](https://github.com/21st-dev/magic-mcp) | 7,116 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 33 | [jacob-bd/gemini-notebook-mcp-cli](https://github.com/jacob-bd/gemini-notebook-mcp-cli) | 6,751 | **C** | 70 | `UNPINNED_EXECUTION` |
| 34 | [getsentry/MobileBuildMCP](https://github.com/getsentry/MobileBuildMCP) | 6,669 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 35 | [bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp) | 6,521 | **B** | 85 | `INSECURE_INSTALL_OR_TRANSPORT` |
| 36 | [sooperset/mcp-atlassian](https://github.com/sooperset/mcp-atlassian) | 6,228 | **F** | 30 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 37 | [jgraph/drawio-mcp](https://github.com/jgraph/drawio-mcp) | 6,000 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 38 | [excalidraw/excalidraw-mcp](https://github.com/excalidraw/excalidraw-mcp) | 5,770 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 39 | [executeautomation/mcp-playwright](https://github.com/executeautomation/mcp-playwright) | 5,686 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 40 | [atilaahmettaner/tradingmcp](https://github.com/atilaahmettaner/tradingmcp) | 5,417 | **D** | 45 | `UNPINNED_EXECUTION`, `INSECURE_INSTALL_OR_TRANSPORT`, `NO_SECURITY_GUIDANCE` |
| 41 | [Manavarya09/design-extract](https://github.com/Manavarya09/design-extract) | 5,351 | **D** | 45 | `UNPINNED_EXECUTION`, `CLI_FLAG_SECRET`, `NO_SECURITY_GUIDANCE` |
| 42 | [openclaw/mcporter](https://github.com/openclaw/mcporter) | 5,176 | **C** | 70 | `UNPINNED_EXECUTION` |
| 43 | [samuelgursky/davinci-resolve-mcp](https://github.com/samuelgursky/davinci-resolve-mcp) | 4,861 | **C** | 70 | `UNPINNED_EXECUTION` |
| 44 | [makenotion/notion-mcp-server](https://github.com/makenotion/notion-mcp-server) | 4,755 | **F** | 25 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `CLI_FLAG_SECRET` |
| 45 | [MarkusPfundstein/mcp-obsidian](https://github.com/MarkusPfundstein/mcp-obsidian) | 4,584 | **D** | 40 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG` |
| 46 | [stickerdaniel/linkedin-mcp-server](https://github.com/stickerdaniel/linkedin-mcp-server) | 4,528 | **F** | 25 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `INSECURE_INSTALL_OR_TRANSPORT` |
| 47 | [open-webui/mcpo](https://github.com/open-webui/mcpo) | 4,447 | **F** | 0 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `CLI_FLAG_SECRET`, `INSECURE_INSTALL_OR_TRANSPORT`, `NO_SECURITY_GUIDANCE` |
| 48 | [antvis/mcp-server-chart](https://github.com/antvis/mcp-server-chart) | 4,445 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 49 | [haris-musa/excel-mcp-server](https://github.com/haris-musa/excel-mcp-server) | 4,428 | **C** | 70 | `UNPINNED_EXECUTION` |
| 50 | [googleanalytics/google-analytics-mcp](https://github.com/googleanalytics/google-analytics-mcp) | 4,006 | **B** | 85 | `CLI_FLAG_SECRET` |
| 51 | [mixelpixx/KiCAD-MCP-Server](https://github.com/mixelpixx/KiCAD-MCP-Server) | 4,006 | **A** | 100 | Clean default config |
| 52 | [helloHub1212/dsh-windows-mcp](https://github.com/helloHub1212/dsh-windows-mcp) | 3,922 | **C** | 70 | `UNPINNED_EXECUTION` |
| 53 | [grafana/mcp-grafana](https://github.com/grafana/mcp-grafana) | 3,799 | **D** | 40 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG` |
| 54 | [neka-nat/freecad-mcp](https://github.com/neka-nat/freecad-mcp) | 3,798 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 55 | [Minidoracat/mcp-feedback-enhanced](https://github.com/Minidoracat/mcp-feedback-enhanced) | 3,745 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 56 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp) | 3,674 | **C** | 70 | `UNPINNED_EXECUTION` |
| 57 | [southleft/figma-console-mcp](https://github.com/southleft/figma-console-mcp) | 3,633 | **D** | 40 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG` |
| 58 | [ahujasid/ableton-mcp](https://github.com/ahujasid/ableton-mcp) | 3,595 | **C** | 70 | `UNPINNED_EXECUTION` |
| 59 | [liaokongVFX/MCP-Chinese-Getting-Started-Guide](https://github.com/liaokongVFX/MCP-Chinese-Getting-Started-Guide) | 3,589 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 60 | [vybenetwork/solana-mcp-vybe](https://github.com/vybenetwork/solana-mcp-vybe) | 3,589 | **C** | 70 | `UNPINNED_EXECUTION` |
| 61 | [crystaldba/postgres-mcp](https://github.com/crystaldba/postgres-mcp) | 3,554 | **D** | 55 | `UNPINNED_EXECUTION`, `INSECURE_INSTALL_OR_TRANSPORT` |
| 62 | [vibheksoni/stealth-browser-mcp](https://github.com/vibheksoni/stealth-browser-mcp) | 3,444 | **C** | 60 | `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 63 | [blazickjp/arxiv-mcp-server](https://github.com/blazickjp/arxiv-mcp-server) | 3,347 | **C** | 70 | `UNPINNED_EXECUTION` |
| 64 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp) | 3,341 | **D** | 45 | `UNPINNED_EXECUTION`, `INSECURE_INSTALL_OR_TRANSPORT`, `NO_SECURITY_GUIDANCE` |
| 65 | [zhizhuodemao/js-reverse-mcp](https://github.com/zhizhuodemao/js-reverse-mcp) | 3,155 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 66 | [Jpisnice/shadcn-ui-mcp-server](https://github.com/Jpisnice/shadcn-ui-mcp-server) | 3,131 | **D** | 45 | `UNPINNED_EXECUTION`, `CLI_FLAG_SECRET`, `NO_SECURITY_GUIDANCE` |
| 67 | [chrisryugj/korean-law-mcp](https://github.com/chrisryugj/korean-law-mcp) | 3,020 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 68 | [zcaceres/markdownify-mcp](https://github.com/zcaceres/markdownify-mcp) | 3,014 | **C** | 70 | `UNPINNED_EXECUTION` |
| 69 | [jgravelle/jcodemunch-mcp](https://github.com/jgravelle/jcodemunch-mcp) | 2,913 | **C** | 70 | `UNPINNED_EXECUTION` |
| 70 | [brightdata/brightdata-mcp](https://github.com/brightdata/brightdata-mcp) | 2,811 | **F** | 30 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 71 | [srbhptl39/MCP-SuperAssistant](https://github.com/srbhptl39/MCP-SuperAssistant) | 2,766 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 72 | [yctimlin/mcp_excalidraw](https://github.com/yctimlin/mcp_excalidraw) | 2,763 | **C** | 70 | `UNPINNED_EXECUTION` |
| 73 | [Joooook/12306-mcp](https://github.com/Joooook/12306-mcp) | 2,574 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 74 | [tavily-ai/tavily-mcp](https://github.com/tavily-ai/tavily-mcp) | 2,532 | **F** | 30 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 75 | [knowsuchagency/mcp2cli](https://github.com/knowsuchagency/mcp2cli) | 2,460 | **D** | 55 | `UNPINNED_EXECUTION`, `CLI_FLAG_SECRET` |
| 76 | [6551Team/opennews-mcp](https://github.com/6551Team/opennews-mcp) | 2,452 | **C** | 60 | `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 77 | [AminForou/mcp-gsc](https://github.com/AminForou/mcp-gsc) | 2,435 | **B** | 85 | `INSECURE_INSTALL_OR_TRANSPORT` |
| 78 | [containers/kubernetes-mcp-server](https://github.com/containers/kubernetes-mcp-server) | 2,341 | **C** | 70 | `UNPINNED_EXECUTION` |
| 79 | [jamubc/gemini-mcp-tool](https://github.com/jamubc/gemini-mcp-tool) | 2,333 | **D** | 45 | `UNPINNED_EXECUTION`, `INSECURE_INSTALL_OR_TRANSPORT`, `NO_SECURITY_GUIDANCE` |
| 80 | [coleam00/mcp-crawl4ai-rag](https://github.com/coleam00/mcp-crawl4ai-rag) | 2,274 | **F** | 30 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 81 | [chigwell/telegram-mcp](https://github.com/chigwell/telegram-mcp) | 2,262 | **A** | 100 | Clean default config |
| 82 | [joshuayoes/ios-simulator-mcp](https://github.com/joshuayoes/ios-simulator-mcp) | 2,248 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 83 | [benborla/mcp-server-mysql](https://github.com/benborla/mcp-server-mysql) | 2,246 | **C** | 70 | `UNPINNED_EXECUTION` |
| 84 | [doobidoo/mcp-memory-service](https://github.com/doobidoo/mcp-memory-service) | 2,215 | **A** | 100 | Clean default config |
| 85 | [chongdashu/unreal-mcp](https://github.com/chongdashu/unreal-mcp) | 2,172 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 86 | [zereight/gitlab-mcp](https://github.com/zereight/gitlab-mcp) | 2,160 | **F** | 25 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `CLI_FLAG_SECRET` |
| 87 | [microsoft/azure-devops-mcp](https://github.com/microsoft/azure-devops-mcp) | 2,118 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 88 | [mattt/iMCP](https://github.com/mattt/iMCP) | 2,099 | **A** | 100 | Clean default config |
| 89 | [anysearch-ai/anysearch-mcp-server](https://github.com/anysearch-ai/anysearch-mcp-server) | 2,060 | **D** | 40 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG` |
| 90 | [MicrosoftDocs/mcp](https://github.com/MicrosoftDocs/mcp) | 2,054 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 91 | [CoderGamester/mcp-unity](https://github.com/CoderGamester/mcp-unity) | 2,023 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 92 | [arabold/docs-mcp-server](https://github.com/arabold/docs-mcp-server) | 1,979 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 93 | [googlecolab/colab-mcp](https://github.com/googlecolab/colab-mcp) | 1,978 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 94 | [Mcp-Brasil/mcp-brasil](https://github.com/Mcp-Brasil/mcp-brasil) | 1,904 | **F** | 30 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `NO_SECURITY_GUIDANCE` |
| 95 | [mukul975/cve-mcp-server](https://github.com/mukul975/cve-mcp-server) | 1,826 | **C** | 70 | `PLAINTEXT_SECRET_CONFIG` |
| 96 | [HexRaysSA/ida-mcp](https://github.com/HexRaysSA/ida-mcp) | 1,823 | **C** | 60 | `UNPINNED_EXECUTION`, `NO_SECURITY_GUIDANCE` |
| 97 | [jau123/MeiGen-AI-Design-MCP](https://github.com/jau123/MeiGen-AI-Design-MCP) | 1,822 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
| 98 | [bitbonsai/mcpvault](https://github.com/bitbonsai/mcpvault) | 1,767 | **C** | 70 | `UNPINNED_EXECUTION` |
| 99 | [punkpeye/mcp-remote](https://github.com/punkpeye/mcp-remote) | 1,709 | **F** | 25 | `UNPINNED_EXECUTION`, `PLAINTEXT_SECRET_CONFIG`, `CLI_FLAG_SECRET` |
| 100 | [noopstudios/interactive-feedback-mcp](https://github.com/noopstudios/interactive-feedback-mcp) | 1,700 | **A** | 90 | `NO_SECURITY_GUIDANCE` |
