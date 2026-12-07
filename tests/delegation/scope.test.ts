import { describe, expect, it } from "vitest";
import { firstUncovered, patternCovers, scopeAllows } from "../../src/delegation/index.js";
import { globMatch } from "../../src/policy/glob.js";

describe("patternCovers (sound glob-over-glob inclusion)", () => {
  it.each<[string, string, boolean]>([
    ["get_*", "get_repo", true],
    ["get_*", "get_*", true],
    ["get_*", "get_?", true],
    ["get_*", "get_*_details", true],
    ["get_*", "get_", true],
    ["*", "*", true],
    ["*", "delete_*", true],
    ["*_repo", "get_repo", true],
    ["get_?", "get_a", true],
    ["get_?", "get_?", true],
    ["create_issue", "create_issue", true],
    // widenings: never accepted
    ["get_*", "*", false],
    ["get_*", "delete_*", false],
    ["get_*", "get*", false],
    ["get_*", "ge?_repo", false],
    ["get_?", "get_*", false],
    ["get_?", "get_ab", false],
    ["create_issue", "create_*", false],
    ["create_issue", "create_issue2", false],
    ["*_repo", "*", false],
    ["a*b", "a*", false],
  ])("%s covers %s -> %s", (parent, child, expected) => {
    expect(patternCovers(parent, child)).toBe(expected);
  });

  it("soundness: whenever coverage is claimed, every sample name matched by the child is matched by the parent", () => {
    const patterns = ["*", "get_*", "get_?", "get_repo", "*_repo", "g*o", "get_*_x", "??t_*", "get_??", "*e*"];
    const names = ["get_repo", "get_", "get_a", "get_ab", "get_a_x", "delete_repo", "gro", "go", "set_x", "xxx", "e", ""];
    for (const parent of patterns) {
      for (const child of patterns) {
        if (!patternCovers(parent, child)) continue;
        for (const name of names) {
          if (globMatch(child, name)) expect(globMatch(parent, name), `${parent} ⊇ ${child} but not on "${name}"`).toBe(true);
        }
      }
    }
  });

  it("firstUncovered / scopeAllows", () => {
    expect(firstUncovered(["get_*", "list_*"], ["get_repo", "list_issues"])).toBeNull();
    expect(firstUncovered(["get_*"], ["get_repo", "delete_repo"])).toBe("delete_repo");
    expect(scopeAllows(["get_*"], "get_repo")).toBe(true);
    expect(scopeAllows(["get_*"], "delete_repo")).toBe(false);
  });

  it("rejects over-long patterns (fail-closed)", () => {
    expect(() => patternCovers("*", "a".repeat(257))).toThrow();
  });
});
