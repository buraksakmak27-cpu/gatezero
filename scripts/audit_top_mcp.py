import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

TARGET_VALID_REPOS = 40
OUT_DIR = Path("audit_output")
CFG_DIR = OUT_DIR / "configs"
CFG_DIR.mkdir(parents=True, exist_ok=True)

HEADERS = {"User-Agent": "GateZero-MCP-Research/2.0", "Accept": "application/vnd.github+json"}
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
SECRET_KEY_RE = re.compile(
    r"(KEY|TOKEN|SECRET|PASS|PWD|AUTH|CRED|API|PAT|COOKIE|BEARER|DATABASE_URL|CONNECTION_STRING)",
    re.IGNORECASE,
)
FINDING_RE = re.compile(r"^\s*(CRITICAL|HIGH|MEDIUM|LOW)\s+([A-Z][A-Z0-9_]{3,})\b", re.MULTILINE)
SKIP_WORDS = ("awesome", "skills", "prompts", "cursor-rules", "tutorial", "cookbook", "course")


def fetch_text(url: str, timeout: int = 15) -> str | None:
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None


def clean_json(raw: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", raw, flags=re.DOTALL)
    text = re.sub(r"(?m)(^|\s)//.*$", r"\1", text)
    text = re.sub(r"(?m)^\s*\.\.\.\s*,?\s*$", "", text)
    text = re.sub(r",\s*([}\]])", r"\1", text)
    return text.strip()


def extract_mcp_config(readme: str, repo_short: str) -> dict | None:
    blocks = re.findall(r"```(?:jsonc?|javascript|js)?\s*\n(.*?)```", readme, flags=re.DOTALL | re.IGNORECASE)
    for block in blocks:
        if "mcpServers" not in block and '"servers"' not in block and '"command"' not in block:
            continue
        cleaned = clean_json(block)
        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        if isinstance(data.get("mcpServers"), dict) and data["mcpServers"]:
            return {"mcpServers": data["mcpServers"]}
        if isinstance(data.get("servers"), dict) and data["servers"]:
            return {"mcpServers": data["servers"]}
        if isinstance(data.get("mcp"), dict) and isinstance(data["mcp"].get("servers"), dict):
            return {"mcpServers": data["mcp"]["servers"]}
        if "command" in data and isinstance(data.get("command"), str):
            return {"mcpServers": {repo_short: data}}
    return None


def analyze_structure(cfg: dict) -> dict:
    unpinned_npx = False
    unpinned_other = False
    plaintext_secret = False
    sample_cmd = ""

    for srv in cfg.get("mcpServers", {}).values():
        if not isinstance(srv, dict):
            continue
        cmd = str(srv.get("command", "")).strip()
        cmd_l = cmd.lower()
        args = [str(a) for a in (srv.get("args") or [])]

        if cmd and not sample_cmd:
            sample_cmd = " ".join([cmd] + args[:4])[:70]
        elif srv.get("url") and not sample_cmd:
            sample_cmd = f"HTTP: {str(srv['url'])[:60]}"

        # 1) Unpinned npx / bunx / pnpx
        if cmd_l in ("npx", "npx.cmd", "bunx", "pnpx") or any(a.lower() in ("npx", "npx.cmd") for a in args[:2]):
            pkg = next(
                (a for a in args if not a.startswith("-") and a.lower() not in ("/c", "npx", "npx.cmd", "dlx")),
                "",
            )
            if pkg:
                ver = pkg[1:].split("@", 1)[1] if "@" in pkg[1:] else ""
                if not ver or ver in ("latest", "next") or not ver[0].isdigit():
                    unpinned_npx = True

        # 2) Unpinned uvx / git+https / docker
        if cmd_l in ("uvx", "uv"):
            joined_args = " ".join(args)
            if "git+http" in joined_args:
                if "@" not in joined_args.split("git+http", 1)[1]:
                    unpinned_other = True
            elif not any("==" in a for a in args):
                unpinned_other = True

        if cmd_l == "docker" and "run" in args:
            # Son non-flag veya image benzeri arguman
            img = next((a for a in reversed(args) if not a.startswith("-") and "=" not in a), "")
            if img and "@sha256:" not in img and (":" not in img or img.endswith(":latest")):
                unpinned_other = True

        # 3) Plaintext secret in env OR headers OR Authorization args
        for field in ("env", "headers"):
            mapping = srv.get(field)
            if isinstance(mapping, dict):
                for k, v in mapping.items():
                    if SECRET_KEY_RE.search(str(k)) or SECRET_KEY_RE.search(str(v)):
                        plaintext_secret = True
        for a in args:
            if any(flag in a.lower() for flag in ("api-key", "api_key", "token=", "authorization")):
                plaintext_secret = True

    return {
        "unpinned_npx": unpinned_npx,
        "unpinned_any": unpinned_npx or unpinned_other,
        "plaintext_secret": plaintext_secret,
        "sample_cmd": sample_cmd or "-",
    }


def run_gatezero(npx_bin: str, cfg_path: Path) -> tuple[Counter, list[str]]:
    env = os.environ.copy()
    env["NO_COLOR"] = "1"
    proc = subprocess.run(
        [npx_bin, "--no-install", "gatezero-core", "scan", str(cfg_path)],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    out = ANSI_RE.sub("", (proc.stdout or "") + "\n" + (proc.stderr or ""))
    sev = Counter()
    rules = []
    for level, rule in FINDING_RE.findall(out):
        sev[level] += 1
        rules.append(rule)
    return sev, rules


def fetch_candidate_repos() -> list[dict]:
    seen = set()
    items = []
    queries = [
        "mcp server in:name,description",
        "topic:mcp-server",
    ]
    for q in queries:
        for page in (1, 2):
            url = (
                f"https://api.github.com/search/repositories?"
                f"q={urllib.parse.quote(q)}&sort=stars&order=desc&per_page=80&page={page}"
            )
            raw = fetch_text(url)
            if not raw:
                continue
            for r in json.loads(raw).get("items", []):
                full = r["full_name"]
                if full not in seen:
                    seen.add(full)
                    items.append(r)
            time.sleep(0.6)
    items.sort(key=lambda x: x.get("stargazers_count", 0), reverse=True)
    return items


def main():
    npx_bin = shutil.which("npx") or ("npx.cmd" if os.name == "nt" else "npx")
    print("[1/3] GitHub'da en cok yildiz alan MCP sunuculari cekiliyor (2 sorgu x 2 sayfa)...")
    repos = fetch_candidate_repos()
    if not repos:
        print("HATA: GitHub API yanit vermedi (rate limit olabilir, 1 dk bekleyip tekrar dene).")
        return

    results = []
    rule_totals = Counter()
    print(f"[2/3] {len(repos)} aday repo taranip ilk {TARGET_VALID_REPOS} gecerli MCP sunucusu ayiklaniyor...\n")

    for r in repos:
        if len(results) >= TARGET_VALID_REPOS:
            break
        full = r["full_name"]
        name_l = r["name"].lower()
        if any(w in name_l for w in SKIP_WORDS):
            continue
        branch = r.get("default_branch", "main")
        stars = r.get("stargazers_count", 0)

        readme = fetch_text(f"https://raw.githubusercontent.com/{full}/{branch}/README.md")
        if not readme:
            readme = fetch_text(f"https://raw.githubusercontent.com/{full}/{branch}/readme.md")
        if not readme:
            continue

        cfg = extract_mcp_config(readme, r["name"])
        if not cfg:
            continue

        safe_name = full.replace("/", "__") + ".json"
        cfg_path = CFG_DIR / safe_name
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

        struct = analyze_structure(cfg)
        try:
            sev, rules = run_gatezero(npx_bin, cfg_path)
        except Exception:
            sev, rules = Counter(), []

        rule_totals.update(rules)
        results.append(
            {
                "repo": full,
                "stars": stars,
                "struct": struct,
                "critical": sev["CRITICAL"],
                "high": sev["HIGH"],
                "medium": sev["MEDIUM"],
                "rules": sorted(set(rules)),
            }
        )
        print(
            f"  [{len(results):02d}/{TARGET_VALID_REPOS}] {full} ({stars:,}*) -> "
            f"unpinned={struct['unpinned_any']} (npx={struct['unpinned_npx']}) | "
            f"secret={struct['plaintext_secret']} | GZ C:{sev['CRITICAL']} H:{sev['HIGH']}"
        )
        time.sleep(0.1)

    n = len(results)
    if n == 0:
        print("Gecerli MCP config bulunamadi.")
        return

    unpinned_npx_n = sum(1 for x in results if x["struct"]["unpinned_npx"])
    unpinned_any_n = sum(1 for x in results if x["struct"]["unpinned_any"])
    secret_n = sum(1 for x in results if x["struct"]["plaintext_secret"])
    either_risk_n = sum(1 for x in results if x["struct"]["unpinned_any"] or x["struct"]["plaintext_secret"])
    both_risk_n = sum(1 for x in results if x["struct"]["unpinned_any"] and x["struct"]["plaintext_secret"])
    pct = lambda c: round(100 * c / n, 1)

    summary = f"""# Top {n} GitHub MCP Server README Security Audit

- **MCP server repos audited (valid JSON config in official README):** {n}
- **Unpinned runtime package (`npx`, `uvx`, `docker :latest`, or unpinned `git+https`):** {unpinned_any_n}/{n} ({pct(unpinned_any_n)}%)
  - *Of which unpinned `npx`/`bunx`/`pnpx`:* {unpinned_npx_n}/{n} ({pct(unpinned_npx_n)}%)
- **Instruct users to place plaintext API keys/tokens in JSON (`env`, `headers`, or CLI args):** {secret_n}/{n} ({pct(secret_n)}%)
- **At least one of the two risks above (unpinned execution OR plaintext secret):** {either_risk_n}/{n} ({pct(either_risk_n)}%)
- **Both unpinned execution AND plaintext secret in the same README config:** {both_risk_n}/{n} ({pct(both_risk_n)}%)

## Per-Repository Breakdown

| Repo | Stars | Unpinned Exec | Plaintext Secret | Sample Command |
|---|---:|---|---|---|
"""
    for x in results:
        cmd_clean = x["struct"]["sample_cmd"].replace("|", "\\|")
        summary += (
            f"| `{x['repo']}` | {x['stars']:,} | "
            f"{'Yes' if x['struct']['unpinned_any'] else 'No'} | "
            f"{'Yes' if x['struct']['plaintext_secret'] else 'No'} | "
            f"`{cmd_clean}` |\n"
        )

    (OUT_DIR / "report.md").write_text(summary, encoding="utf-8")
    (OUT_DIR / "summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    print("\n" + "=" * 68)
    print("[3/3] TAMAMLANDI -> audit_output/report.md kaydedildi.\n")
    print("\n".join(summary.splitlines()[:10]))
    print("=" * 68)


if __name__ == "__main__":
    main()