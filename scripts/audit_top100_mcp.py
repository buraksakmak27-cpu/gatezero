import concurrent.futures
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
USER_AGENT = "gatezero-mcp-security-audit/1.2"

EXCLUDE_NAME_TERMS = [
    "awesome", "list", "directory", "specification", "spec", "registry",
    "gatezero", "tutorial", "course", "roadmap", "curated", "collection",
    "sdk", "client", "inspector", "framework", "gateway", "proxy", "router",
    "template", "boilerplate", "starter", "docs", "agent", "chat", "studio",
    "editor", "radar", "benchmark", "eval", "bridge", "manager", "hub"
]

EXCLUDE_REPOS = {
    "modelcontextprotocol/modelcontextprotocol",
    "modelcontextprotocol/specification",
    "modelcontextprotocol/docs",
    "modelcontextprotocol/inspector",
    "modelcontextprotocol/python-sdk",
    "modelcontextprotocol/typescript-sdk",
    "punkpeye/awesome-mcp-servers",
    "wong2/awesome-mcp-servers",
    "appcypher/awesome-mcp-servers",
    "ruvnet/ruflo",
    "sansan0/TrendRadar",
    "pascalorg/editor",
    "onehumanbeing/esp32-iphone-agent",
    "INK-Q/agy-fast",
    "lastmile-ai/mcp-agent",
}


def http_get(url: str, timeout: int = 14) -> str | None:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code == 403 and "api.github.com" in url:
            print(f"      [UYARI] GitHub API limit (403) -> {url[:75]}...")
        return None
    except (urllib.error.URLError, TimeoutError):
        return None


def is_candidate_mcp_server(full_name: str, desc: str) -> bool:
    if full_name in EXCLUDE_REPOS:
        return False
    repo_name = full_name.split("/")[-1].lower()
    desc_low = (desc or "").lower()

    has_server_in_name = (
        "server" in repo_name
        or repo_name.endswith("-mcp")
        or repo_name.startswith("mcp-")
        or repo_name == "mcp"
    )
    if any(t in repo_name for t in EXCLUDE_NAME_TERMS) and "server" not in repo_name:
        return False

    if "mcp" in repo_name:
        return True
    if has_server_in_name and ("mcp" in desc_low or "model context protocol" in desc_low):
        return True
    if "mcp server" in desc_low or "model context protocol server" in desc_low:
        return True
    return False


def fetch_candidate_repos() -> list[dict]:
    repos = []
    seen = set()
    searches = [
        ("mcp in:name stars:>80", 1),
        ("mcp in:name stars:>80", 2),
        ("mcp in:name stars:>80", 3),
        ("topic:mcp-server stars:>150", 1),
    ]
    for q, page in searches:
        encoded = urllib.parse.quote(q)
        url = (
            f"https://api.github.com/search/repositories"
            f"?q={encoded}&sort=stars&order=desc&per_page=100&page={page}"
        )
        raw = http_get(url, timeout=15)
        if not raw:
            time.sleep(2)
            continue
        data = json.loads(raw)
        for item in data.get("items", []):
            full = item["full_name"]
            desc = (item.get("description") or "").replace("\n", " ").strip()
            if full in seen or item.get("archived") or item.get("fork"):
                continue
            if not is_candidate_mcp_server(full, desc):
                continue
            seen.add(full)
            repos.append({
                "full_name": full,
                "stars": item.get("stargazers_count", 0),
                "default_branch": item.get("default_branch", "main"),
                "url": item.get("html_url", f"https://github.com/{full}"),
                "description": desc[:160],
            })
        time.sleep(1.5)

    repos.sort(key=lambda r: r["stars"], reverse=True)
    return repos[:320]


def fetch_readme(repo: dict) -> tuple[dict, str | None]:
    full = repo["full_name"]
    branch = repo["default_branch"]
    for fname in ("README.md", "readme.md", "Readme.md"):
        url = f"https://raw.githubusercontent.com/{full}/{branch}/{fname}"
        text = http_get(url, timeout=10)
        if text and len(text) > 150:
            return repo, text
    return repo, None


def is_mcp_server_readme(text: str) -> bool:
    has_config = any(
        re.search(m, text, re.IGNORECASE)
        for m in [
            r'"mcpServers"', r'"servers"\s*:\s*\{', r'claude_desktop_config',
            r'mcp\.json', r'claude\s+mcp\s+add', r'cursor.*mcp'
        ]
    )
    has_exec = bool(
        re.search(
            r'"command"\s*:\s*"(npx|uvx|node|python|python3|docker|uv)"|\bnpx\b|\buvx\b|\bdocker\s+run\b',
            text,
        )
    )
    return has_config and has_exec


def extract_code_blocks(text: str) -> str:
    return "\n".join(re.findall(r"```[\s\S]*?```", text))


def has_unpinned_execution(code: str) -> tuple[bool, list[str]]:
    evidence = []

    def is_valid_pkg(p: str) -> bool:
        if not p or p.startswith("-") or p.startswith("/") or p.startswith("http"):
            return False
        if re.match(r"^\d+(\.\d+)*$", p):
            return False
        if "@modelcontextprotocol/inspector" in p:
            return False
        return True

    def pick_pkg_from_args(args: list[str], value_flags: set[str]) -> str | None:
        skip_next = False
        for a in args:
            if skip_next:
                skip_next = False
                continue
            if a in value_flags:
                skip_next = True
                continue
            if is_valid_pkg(a):
                return a
        return None

    # 1. JSON command: "npx"
    for m in re.finditer(r'"command"\s*:\s*"npx"[\s\S]{0,400}?"args"\s*:\s*\[([^\]]+)\]', code):
        args = re.findall(r'"([^"]+)"', m.group(1))
        pkg = pick_pkg_from_args(args, {"-p", "--package", "-c", "--call"})
        if pkg and not re.search(r"@\d", pkg) and not pkg.endswith(".js"):
            evidence.append(f"unpinned npx ({pkg})")
            break

    # 2. Shell npx
    if not evidence:
        for m in re.finditer(
            r'\bnpx\s+(?:-y\s+|--yes\s+)?(@?[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)?(?:@[^\s"\'`]+)?)',
            code,
        ):
            pkg = m.group(1)
            if is_valid_pkg(pkg) and not re.search(r"@\d", pkg):
                evidence.append(f"unpinned npx ({pkg})")
                break

    # 3. JSON command: "uvx"
    for m in re.finditer(r'"command"\s*:\s*"uvx"[\s\S]{0,400}?"args"\s*:\s*\[([^\]]+)\]', code):
        args = re.findall(r'"([^"]+)"', m.group(1))
        pkg = pick_pkg_from_args(
            args, {"-p", "--python", "--with", "-w", "--index", "--index-url", "--directory", "-C"}
        )
        if pkg and "==" not in pkg and not re.search(r"@\d", pkg):
            evidence.append(f"unpinned uvx ({pkg})")
            break

    # 4. Shell uvx
    if not any("uvx" in e for e in evidence):
        for m in re.finditer(
            r'\buvx\s+(?:--from\s+)?([a-zA-Z][a-zA-Z0-9._-]+(?:==[^\s"\'`]+)?)',
            code,
        ):
            pkg = m.group(1)
            if is_valid_pkg(pkg) and "==" not in pkg and not re.search(r"@\d", pkg):
                evidence.append(f"unpinned uvx ({pkg})")
                break

    # 5. Docker :latest or untagged
    for m in re.finditer(r'"command"\s*:\s*"docker"[\s\S]{0,500}?"args"\s*:\s*\[([^\]]+)\]', code):
        args = re.findall(r'"([^"]+)"', m.group(1))
        for a in reversed(args):
            if "/" in a and not a.startswith("-") and not a.startswith("http"):
                tail = a.split("/")[-1]
                if "@sha256:" not in a and (":" not in tail or tail.endswith(":latest")):
                    evidence.append(f"unpinned docker ({a})")
                break

    deduped = list(dict.fromkeys(evidence))
    return (len(deduped) > 0), deduped[:2]


def has_plaintext_secret_in_config(code: str) -> tuple[bool, list[str]]:
    evidence = []
    secret_key_re = re.compile(
        r'(?:^|_)(?:API_KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|AUTH_TOKEN|PAT)(?:$|_)',
        re.IGNORECASE,
    )
    non_secret_suffix_re = re.compile(
        r'(?:_PORT|_URL|_URI|_HOST|_PATH|_DIR|_FILE|_ENABLED|_MODE|_TIMEOUT|_ENDPOINT|_DOMAIN|_REGION|_CLIENT_ID|_CALLBACK)$',
        re.IGNORECASE,
    )

    for m in re.finditer(r'"env"\s*:\s*\{([^}]{1,1500})\}', code):
        env_block = m.group(1)
        for kv in re.finditer(r'"([A-Z0-9_]{3,64})"\s*:\s*"([^"]*)"', env_block, re.IGNORECASE):
            key_name, val = kv.group(1), kv.group(2).strip()
            if not secret_key_re.search(key_name) or non_secret_suffix_re.search(key_name):
                continue
            if not val or val.startswith("${") or val.startswith("$"):
                continue
            if val.lower() in {"true", "false", "0", "1"} or val.isdigit():
                continue
            evidence.append(f"plaintext env ({key_name})")
            break
        if evidence:
            break

    if not evidence:
        if re.search(r'"Authorization"\s*:\s*"Bearer\s+(?!\$\{)[^"]+"', code, re.IGNORECASE):
            evidence.append("plaintext Bearer header in JSON")

    deduped = list(dict.fromkeys(evidence))
    return (len(deduped) > 0), deduped[:2]


def has_cli_flag_secret(code: str) -> tuple[bool, list[str]]:
    patterns = [
        r'--[a-z0-9-]*(?:api-key|token|secret|password|auth-key)[a-z0-9-]*(?:=|\s|"\s*,\s*")',
        r'"--(?:api-key|token|password|secret|figma-api-key|auth-key|key)"',
    ]
    for pat in patterns:
        m = re.search(pat, code, re.IGNORECASE)
        if m:
            return True, [f"secret via CLI flag ({m.group(0).strip()[:32]})"]
    return False, []


def has_insecure_transport_or_install(code: str) -> tuple[bool, list[str]]:
    evidence = []
    if re.search(r'(curl|wget)[^\n|]{1,120}\|\s*(sudo\s+)?(ba)?sh\b', code, re.IGNORECASE):
        evidence.append("curl-pipe-shell install")
    if re.search(r'NODE_TLS_REJECT_UNAUTHORIZED\s*["\':=]\s*["\']?0', code):
        evidence.append("TLS verification disabled")
    for m in re.finditer(
        r'"(?:url|serverUrl|endpoint)"\s*:\s*"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])([^"]+)"',
        code,
        re.IGNORECASE,
    ):
        evidence.append(f"non-TLS remote endpoint (http://{m.group(1)[:30]})")
        break
    return (len(evidence) > 0), evidence[:2]


def has_security_guidance(full_readme: str) -> bool:
    hardening_terms = [
        "least privilege", "read-only", "readonly", "keychain",
        "secret manager", "1password", "vault", "do not commit",
        "never commit", "pin the version", "pin version", "version pinning",
        "security considerations", "security note", "minimal permissions",
        "rotate your", "scoped token"
    ]
    low = full_readme.lower()
    return any(t in low for t in hardening_terms)


def score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def audit_repo(repo: dict, readme: str) -> dict:
    code = extract_code_blocks(readme)
    score = 100
    findings = []

    unpinned, ev1 = has_unpinned_execution(code)
    if unpinned:
        score -= 30
        findings.append({"rule": "UNPINNED_EXECUTION", "severity": "HIGH", "penalty": -30, "detail": "; ".join(ev1)})

    plaintext, ev2 = has_plaintext_secret_in_config(code)
    if plaintext:
        score -= 30
        findings.append({"rule": "PLAINTEXT_SECRET_CONFIG", "severity": "HIGH", "penalty": -30, "detail": "; ".join(ev2)})

    cli_sec, ev3 = has_cli_flag_secret(code)
    if cli_sec:
        score -= 15
        findings.append({"rule": "CLI_FLAG_SECRET", "severity": "MEDIUM", "penalty": -15, "detail": "; ".join(ev3)})

    insecure, ev4 = has_insecure_transport_or_install(code)
    if insecure:
        score -= 15
        findings.append({"rule": "INSECURE_INSTALL_OR_TRANSPORT", "severity": "MEDIUM", "penalty": -15, "detail": "; ".join(ev4)})

    guidance = has_security_guidance(readme)
    if not guidance:
        score -= 10
        findings.append({"rule": "NO_SECURITY_GUIDANCE", "severity": "LOW", "penalty": -10, "detail": "No least-privilege/secret-hygiene note in README"})

    score = max(0, score)
    return {
        "repo": repo["full_name"],
        "url": repo["url"],
        "stars": repo["stars"],
        "description": repo["description"],
        "score": score,
        "grade": score_to_grade(score),
        "unpinned": unpinned,
        "plaintext_secret": plaintext,
        "cli_flag_secret": cli_sec,
        "insecure_pattern": insecure,
        "has_security_guidance": guidance,
        "findings": findings,
    }


def main():
    print("[1/3] GitHub'dan saf MCP sunucu repoları çekiliyor...")
    candidates = fetch_candidate_repos()
    print(f"      {len(candidates)} saf MCP adayı bulundu. README dosyaları paralel indiriliyor...")

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=14) as ex:
        for repo, readme in ex.map(fetch_readme, candidates):
            if not readme:
                continue
            if not is_mcp_server_readme(readme):
                continue
            results.append(audit_repo(repo, readme))
            if len(results) >= 100:
                break

    results.sort(key=lambda x: x["stars"], reverse=True)
    results = results[:100]
    total = len(results)
    if total == 0:
        print("HATA: Hiç repo indirilemedi.")
        sys.exit(1)

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    grades = {g: sum(1 for r in results if r["grade"] == g) for g in ("A", "B", "C", "D", "F")}
    unpinned_cnt = sum(1 for r in results if r["unpinned"])
    plaintext_cnt = sum(1 for r in results if r["plaintext_secret"])
    cli_cnt = sum(1 for r in results if r["cli_flag_secret"])
    insecure_cnt = sum(1 for r in results if r["insecure_pattern"])
    any_high_cnt = sum(1 for r in results if r["unpinned"] or r["plaintext_secret"] or r["cli_flag_secret"] or r["insecure_pattern"])

    summary = {
        "generated_at": now,
        "total_audited": total,
        "any_risk_count": any_high_cnt,
        "any_risk_pct": round(any_high_cnt * 100 / total, 1),
        "unpinned_count": unpinned_cnt,
        "unpinned_pct": round(unpinned_cnt * 100 / total, 1),
        "plaintext_secret_count": plaintext_cnt,
        "plaintext_secret_pct": round(plaintext_cnt * 100 / total, 1),
        "cli_flag_secret_count": cli_cnt,
        "cli_flag_secret_pct": round(cli_cnt * 100 / total, 1),
        "insecure_pattern_count": insecure_cnt,
        "insecure_pattern_pct": round(insecure_cnt * 100 / total, 1),
        "grades": grades,
    }

    os.makedirs("docs", exist_ok=True)
    with open("docs/top-100-data.json", "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "repos": results}, f, indent=2, ensure_ascii=False)

    lines = [
        f"# State of MCP Security: Top {total} GitHub MCP Server Quickstart Audit ({now})",
        "",
        "> **Scope & Transparency Note:** This static audit evaluates **default README quickstart configurations** (the copy-paste setup snippets developers actually deploy), not server source code vulnerabilities. All scoring rules are deterministic and reproducible via `scripts/audit_top100_mcp.py`.",
        "",
        "## Headline Findings",
        "",
        f"- **Audited:** Top **{total}** MCP server repositories on GitHub (by stars) containing client setup configs.",
        f"- **Default risk exposure:** **{summary['any_risk_pct']}%** ({any_high_cnt}/{total}) ship at least one High or Medium default configuration risk.",
        f"- **Unpinned execution (`npx`/`uvx`/Docker `:latest`):** **{summary['unpinned_pct']}%** ({unpinned_cnt}/{total})",
        f"- **Plaintext secrets in JSON config:** **{summary['plaintext_secret_pct']}%** ({plaintext_cnt}/{total})",
        f"- **Secrets passed via CLI flags:** **{summary['cli_flag_secret_pct']}%** ({cli_cnt}/{total})",
        f"- **Insecure install / non-TLS pattern:** **{summary['insecure_pattern_pct']}%** ({insecure_cnt}/{total})",
        "",
        "## Grade Distribution (A–F)",
        "",
        "| Grade | Score Range | Count | Share |",
        "| :---: | :---: | ---: | ---: |",
    ]
    ranges = {"A": "90–100", "B": "75–89", "C": "60–74", "D": "40–59", "F": "0–39"}
    for g in ("A", "B", "C", "D", "F"):
        lines.append(f"| **{g}** | {ranges[g]} | {grades[g]} | {round(grades[g]*100/total, 1)}% |")

    lines += [
        "",
        "## Full Scorecard (Sorted by GitHub Stars)",
        "",
        "| # | Repository | Stars | Grade | Score | Key Default Config Findings |",
        "| ---: | --- | ---: | :---: | ---: | --- |",
    ]
    for idx, r in enumerate(results, 1):
        f_txt = ", ".join(f"`{x['rule']}`" for x in r["findings"]) if r["findings"] else "Clean default config"
        lines.append(f"| {idx} | [{r['repo']}]({r['url']}) | {r['stars']:,} | **{r['grade']}** | {r['score']} | {f_txt} |")

    with open("docs/top-100-mcp-audit.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print("\n=== AUDIT TAMAMLANDI ===")
    print(f"Taranan MCP Sunucusu : {total}")
    print(f"En az 1 riskli repo  : {any_high_cnt}/{total} (%{summary['any_risk_pct']})")
    print(f"Unpinned execution   : {unpinned_cnt}/{total} (%{summary['unpinned_pct']})")
    print(f"Plaintext secret     : {plaintext_cnt}/{total} (%{summary['plaintext_secret_pct']})")
    print(f"CLI flag secret      : {cli_cnt}/{total} (%{summary['cli_flag_secret_pct']})")
    print(f"Insecure pattern     : {insecure_cnt}/{total} (%{summary['insecure_pattern_pct']})")
    print(f"Not Dağılımı         : {grades}")
    print("\nEn yüksek yıldızlı D/F alan ilk 10 repo (kanıtlı):")
    df_top = [r for r in results if r["grade"] in ("D", "F")][:10]
    for r in df_top:
        rules = ", ".join(f"{x['rule']} [{x['detail']}]" for x in r["findings"] if x["severity"] != "LOW")
        print(f"  - {r['repo']} ({r['stars']}*) -> {r['grade']} ({r['score']}) | {rules}")
    print("\nDosyalar yazıldı: docs/top-100-data.json ve docs/top-100-mcp-audit.md")


if __name__ == "__main__":
    main()