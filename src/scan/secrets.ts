/**
 * Plaintext credential detection for MCP client configs.
 *
 * Every hit is reduced to a masked label (`sk-***`, `ghp_***`,
 * `postgres://[REDACTED]`, `[REDACTED]`) on the spot: the raw value never
 * leaves `detectSecret()`. Patterns are fixed and linear-time.
 */

export interface SecretHit {
  /** Human name of the credential type, e.g. "GitHub token". */
  readonly kind: string;
  /** Masked representation, safe to print. */
  readonly masked: string;
}

interface Pattern {
  readonly re: RegExp;
  readonly kind: string;
  /** Masked label; receives the match (only ever use a known, public prefix of it). */
  readonly mask: (m: RegExpExecArray) => string;
}

const PATTERNS: readonly Pattern[] = [
  { re: /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----/, kind: "private key", mask: () => "[REDACTED private key]" },
  { re: /\bsk-ant-[A-Za-z0-9_-]{20,}/, kind: "Anthropic API key", mask: () => "sk-ant-***" },
  { re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/, kind: "OpenAI API key", mask: () => "sk-***" },
  { re: /\bgithub_pat_[A-Za-z0-9_]{20,}/, kind: "GitHub token", mask: () => "github_pat_***" },
  { re: /\b(gh[pousr]_)[A-Za-z0-9]{30,}/, kind: "GitHub token", mask: (m) => `${m[1] ?? "gh"}***` },
  { re: /\b((?:sk|rk)_(?:live|test)_)[A-Za-z0-9]{10,}/, kind: "Stripe secret key", mask: (m) => `${m[1] ?? "sk_"}***` },
  { re: /\b(xox[abposr]-)[A-Za-z0-9-]{10,}/, kind: "Slack token", mask: (m) => `${m[1] ?? "xox"}***` },
  { re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, kind: "AWS access key", mask: (m) => `${m[1] ?? "AKIA"}***` },
  { re: /\bAIza[0-9A-Za-z_-]{35}\b/, kind: "Google API key", mask: () => "AIza***" },
  { re: /\bglpat-[A-Za-z0-9_-]{20,}/, kind: "GitLab token", mask: () => "glpat-***" },
  { re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/, kind: "JWT", mask: () => "eyJ***" },
  { re: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i, kind: "Bearer token", mask: () => "Bearer [REDACTED]" },
];

/** Connection URI with an embedded password: scheme://user:password@host */
const DB_URI = /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse):\/\/([^\s:@/]*):([^\s@/]+)@/i;

/** Env var / header / flag names that hold credentials. */
export const SENSITIVE_NAME = /(token|secret|passw(or)?d|passwd|api[-_]?key|apikey|access[-_]?key|private[-_]?key|credential|auth|cookie|session[-_]?key|client[-_]?secret|dsn|connection[-_]?string)/i;

/** Values that reference a secret instead of containing it. */
export function isPlaceholder(value: string): boolean {
  const v = value.trim();
  if (v.length < 8) return true;
  if (v.includes("${") || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v) || /^%[^%]+%$/.test(v)) return true;
  if (/^<[^>]*>$/.test(v) || /^\[[^\]]*\]$/.test(v) || /^\{\{.*\}\}$/.test(v)) return true;
  if (/^(op|vault|env|secret|keychain|aws-sm|gcp-sm):/i.test(v)) return true;
  if (/^(your|my|insert|replace|enter|put|add|todo|changeme|change[-_]me|placeholder|example|sample|dummy|fake|none|null|undefined|redacted)\b/i.test(v)) return true;
  if (/^(x{4,}|\*{3,}|\.{3,}|-{3,})/i.test(v) || /(x{6,}|\*{4,})$/i.test(v)) return true;
  if (/^(true|false|on|off|yes|no|enabled|disabled|debug|info|warn|error|production|development|staging|test)$/i.test(v)) return true;
  return false;
}

/** Detect a known credential format anywhere in `value`. */
export function detectKnownSecret(value: string): SecretHit | null {
  for (const p of PATTERNS) {
    const m = p.re.exec(value);
    if (m !== null) return { kind: p.kind, masked: p.mask(m) };
  }
  const db = DB_URI.exec(value);
  if (db !== null && !isPlaceholder(db[3] ?? "") && !/^\$\{|^\$[A-Z_]/i.test(db[3] ?? "")) {
    return { kind: "database URI with embedded password", masked: `${(db[1] ?? "db").toLowerCase()}://[REDACTED]` };
  }
  return null;
}

/**
 * Detect a credential in a named value (env var, header, or `--flag=value`):
 * a known format anywhere, or a sensitive name holding a literal, non-placeholder value.
 */
export function detectSecret(value: string, name?: string): SecretHit | null {
  const known = detectKnownSecret(value);
  if (known !== null) return known;
  if (name !== undefined && SENSITIVE_NAME.test(name) && !isPlaceholder(value) && !/\s/.test(value.trim())) {
    return { kind: `literal value in ${name}`, masked: "[REDACTED]" };
  }
  return null;
}

/** Credentials embedded in a URL: userinfo password or a sensitive query parameter. */
export function detectUrlSecret(raw: string): SecretHit | null {
  const known = detectKnownSecret(raw);
  if (known !== null) return known;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.password !== "" && !isPlaceholder(decodeURIComponent(url.password))) return { kind: "password in URL", masked: `${url.protocol}//[REDACTED]@${url.host}` };
  for (const [key, val] of url.searchParams) {
    if (SENSITIVE_NAME.test(key) && !isPlaceholder(val)) return { kind: `credential in URL query (${key})`, masked: `${url.protocol}//${url.host}/…?${key}=[REDACTED]` };
  }
  return null;
}

export interface ArgSecretHit extends SecretHit {
  readonly index: number;
}

/** Credentials in a command line: known formats, `--token=value`, or `--token value`. */
export function detectArgSecrets(args: readonly string[]): ArgSecretHit[] {
  const hits: ArgSecretHit[] = [];
  args.forEach((arg, index) => {
    const known = detectKnownSecret(arg) ?? (/^[a-z][a-z0-9+.-]*:\/\//i.test(arg) ? detectUrlSecret(arg) : null);
    if (known !== null) {
      hits.push({ ...known, index });
      return;
    }
    const inline = /^--?([A-Za-z0-9_-]+)=(.+)$/.exec(arg);
    if (inline !== null) {
      const hit = detectSecret(inline[2] ?? "", inline[1]);
      if (hit !== null) hits.push({ ...hit, masked: `--${inline[1] ?? ""}=${hit.masked}`, index });
      return;
    }
    const prev = index > 0 ? args[index - 1] : undefined;
    const flag = prev !== undefined ? /^--?([A-Za-z0-9_-]+)$/.exec(prev) : null;
    if (flag !== null && !arg.startsWith("-") && SENSITIVE_NAME.test(flag[1] ?? "") && !isPlaceholder(arg)) {
      hits.push({ kind: `literal value for ${prev ?? "flag"}`, masked: "[REDACTED]", index });
    }
  });
  return hits;
}
