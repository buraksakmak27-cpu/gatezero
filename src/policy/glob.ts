/**
 * Safe glob matcher.
 *
 * Supported syntax:
 *   `*` — any sequence of characters (including empty)
 *   `?` — exactly one character (Unicode code point)
 * Every other character matches itself literally. There is no escaping and no
 * character classes.
 *
 * No regular expression is ever compiled, so pattern content cannot cause
 * catastrophic backtracking (ReDoS). The algorithm is the classic iterative
 * wildcard matcher that only remembers the most recent `*`: it never recurses,
 * and its running time is O(|text| · |pattern|) in the worst case, i.e. linear
 * in the text length for a given (policy-bounded) pattern.
 */

/** Maximum pattern length accepted by policies (enforced by the schema too). */
export const MAX_GLOB_PATTERN_LENGTH = 256;

/**
 * Maximum text length (in UTF-16 code units) a glob condition will scan.
 * Longer inputs make the evaluator throw, which the evaluator turns into a
 * deny (fail-closed), so an agent cannot use huge arguments to burn CPU or to
 * slip past a glob-based deny rule.
 */
export const MAX_GLOB_TEXT_LENGTH = 4096;

export class GlobLimitError extends Error {
  override readonly name = "GlobLimitError";
}

export function globMatch(pattern: string, text: string): boolean {
  if (pattern.length > MAX_GLOB_PATTERN_LENGTH) {
    throw new GlobLimitError(`Glob pattern exceeds ${MAX_GLOB_PATTERN_LENGTH} characters`);
  }
  if (text.length > MAX_GLOB_TEXT_LENGTH) {
    throw new GlobLimitError(`Glob input exceeds ${MAX_GLOB_TEXT_LENGTH} characters`);
  }

  // Iterate by code point so `?` consumes one full character (e.g. an emoji).
  const p = Array.from(pattern);
  const t = Array.from(text);

  let px = 0;
  let tx = 0;
  // Position of the last `*` seen in the pattern, and the text position it is
  // currently assumed to extend to. -1 means "no star seen yet".
  let starPx = -1;
  let starTx = -1;

  while (px < p.length || tx < t.length) {
    if (px < p.length) {
      const c = p[px];
      if (c === "*") {
        starPx = px;
        starTx = tx;
        px++;
        continue;
      }
      if (tx < t.length && (c === "?" || c === t[tx])) {
        px++;
        tx++;
        continue;
      }
    }
    // Mismatch: let the last `*` absorb one more character and retry.
    if (starPx >= 0 && starTx < t.length) {
      starTx++;
      px = starPx + 1;
      tx = starTx;
      continue;
    }
    return false;
  }
  return true;
}
