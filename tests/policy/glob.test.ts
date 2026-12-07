import { describe, expect, it } from "vitest";
import { GlobLimitError, MAX_GLOB_TEXT_LENGTH, globMatch } from "../../src/policy/glob.js";

describe("globMatch", () => {
  it.each([
    ["get_*", "get_issue", true],
    ["get_*", "get_", true],
    ["get_*", "list_issue", false],
    ["*_delete", "repo_delete", true],
    ["*_delete", "repo_delete_x", false],
    ["*", "", true],
    ["*", "anything", true],
    ["", "", true],
    ["", "a", false],
    ["a?c", "abc", true],
    ["a?c", "ac", false],
    ["a?c", "abbc", false],
    ["a*b*c", "aXXbYYc", true],
    ["a*b*c", "aXXbYY", false],
    ["**", "abc", true],
    ["exact", "exact", true],
    ["exact", "Exact", false],
    ["?", "😀", true],
    ["a.b", "aXb", false],
    ["[ab]", "a", false],
    ["[ab]", "[ab]", true],
  ])("globMatch(%j, %j) === %j", (pattern, text, expected) => {
    expect(globMatch(pattern, text)).toBe(expected);
  });

  it("treats regex metacharacters literally", () => {
    expect(globMatch("a+b", "aab")).toBe(false);
    expect(globMatch("a+b", "a+b")).toBe(true);
    expect(globMatch("(x|y)", "x")).toBe(false);
  });

  it("handles pathological patterns quickly (no catastrophic backtracking)", () => {
    const pattern = "*a".repeat(100) + "b";
    const text = "a".repeat(MAX_GLOB_TEXT_LENGTH);
    const start = performance.now();
    expect(globMatch(pattern, text)).toBe(false);
    expect(performance.now() - start).toBeLessThan(250);
  });

  it("throws GlobLimitError on oversized input instead of scanning it", () => {
    expect(() => globMatch("*", "a".repeat(MAX_GLOB_TEXT_LENGTH + 1))).toThrow(GlobLimitError);
    expect(() => globMatch("*".repeat(257), "a")).toThrow(GlobLimitError);
  });
});
