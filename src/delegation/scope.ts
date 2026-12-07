/**
 * Scope algebra for delegation tokens.
 *
 * Scopes use the policy engine's safe glob syntax (`*`, `?`, literals; no
 * regex). Attenuation needs "pattern A covers pattern B" (every name matched
 * by B is matched by A). That is decided here by matching the CHILD PATTERN
 * against the PARENT PATTERN token by token:
 *
 *   parent `*`     absorbs any run of child tokens (literals, `?` or `*`)
 *   parent `?`     absorbs exactly one child literal or `?` (never a `*`)
 *   parent literal absorbs only the same child literal
 *
 * If such an alignment exists, substituting any concrete name for the child
 * pattern yields a name the parent matches, so the check is SOUND: it never
 * accepts a widening. It can be conservative for exotic patterns, which only
 * means a delegation is refused (fail-closed). O(|parent| x |child|), both
 * capped at 256 characters.
 */
import { MAX_GLOB_PATTERN_LENGTH, globMatch } from "../policy/glob.js";

type Token = { readonly kind: "star" } | { readonly kind: "one" } | { readonly kind: "lit"; readonly ch: string };

function tokenize(pattern: string): Token[] {
  if (pattern.length > MAX_GLOB_PATTERN_LENGTH) throw new Error(`Scope pattern exceeds ${MAX_GLOB_PATTERN_LENGTH} characters`);
  return Array.from(pattern, (ch): Token => (ch === "*" ? { kind: "star" } : ch === "?" ? { kind: "one" } : { kind: "lit", ch }));
}

/** True iff every name matched by `child` is provably matched by `parent`. */
export function patternCovers(parent: string, child: string): boolean {
  const p = tokenize(parent);
  const c = tokenize(child);
  // dp[i][j]: the first i child tokens are absorbed by the first j parent tokens.
  let prev: boolean[] = new Array<boolean>(p.length + 1).fill(false);
  prev[0] = true;
  for (let j = 1; j <= p.length; j++) prev[j] = p[j - 1]?.kind === "star" && prev[j - 1] === true;
  for (let i = 1; i <= c.length; i++) {
    const row: boolean[] = new Array<boolean>(p.length + 1).fill(false);
    const ct = c[i - 1];
    for (let j = 1; j <= p.length; j++) {
      const pt = p[j - 1];
      if (pt === undefined || ct === undefined) continue;
      if (pt.kind === "star") row[j] = row[j - 1] === true || prev[j] === true;
      else if (pt.kind === "one") row[j] = ct.kind !== "star" && prev[j - 1] === true;
      else row[j] = ct.kind === "lit" && ct.ch === pt.ch && prev[j - 1] === true;
    }
    prev = row;
  }
  return prev[p.length] === true;
}

/** Every child pattern is covered by at least one parent pattern. Returns the first uncovered child pattern, or null. */
export function firstUncovered(parent: readonly string[], child: readonly string[]): string | null {
  for (const pattern of child) {
    if (!parent.some((p) => patternCovers(p, pattern))) return pattern;
  }
  return null;
}

/** A concrete name (server id / tool name) is matched by at least one pattern. */
export function scopeAllows(patterns: readonly string[], name: string): boolean {
  return patterns.some((p) => globMatch(p, name));
}
