/**
 * Fake credentials assembled at runtime so that no secret-looking literal is
 * committed to the repository (keeps secret scanners quiet).
 */
const repeat = (s: string, n: number): string => s.repeat(n);

export const FAKE = {
  githubClassic: `ghp_${repeat("A1b2C3d4E5", 4)}`, // 40 chars after prefix
  githubFineGrained: `github_pat_${repeat("11ABCDEFG0", 3)}_${repeat("xY", 20)}`,
  openai: `sk-proj-${repeat("Ab3_", 12)}`,
  anthropic: `sk-ant-api03-${repeat("Zx9-", 20)}`,
  aws: `AKIA${"IOSFODNN7EXAMPLE"}`,
  jwt: `eyJhbGciOiJIUzI1NiJ9.${"eyJzdWIiOiIxMjM0In0"}.${repeat("sig_", 8)}`,
  email: "jane.doe+test@example.co.uk",
  privateKey: [`-----BEGIN ${"RSA "}PRIVATE KEY-----`, "MIIEow" + repeat("IBAAKCAQEA", 6), `-----END ${"RSA "}PRIVATE KEY-----`].join("\n"),
} as const;
