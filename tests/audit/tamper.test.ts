import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AuditLogger, computeEntryHash, verifyAuditLines, verifyAuditLog, type VerifyResult } from "../../src/audit/index.js";
import { canonicalJson } from "../../src/utils/canonical.js";
import { event, loggerOptions, tempDir } from "./helpers.js";

const ENTRY_COUNT = 6;

async function makeLog(): Promise<{ path: string; lines: string[]; lastHash: string }> {
  const path = join(await tempDir(), "audit.jsonl");
  const logger = await AuditLogger.open(loggerOptions(path));
  for (let i = 1; i <= ENTRY_COUNT; i++) await logger.log(event(i));
  const lines = (await readFile(path, "utf8")).split("\n").slice(0, -1);
  expect(lines).toHaveLength(ENTRY_COUNT);
  return { path, lines, lastHash: logger.lastHash };
}

const writeLines = (path: string, lines: readonly string[]): Promise<void> => writeFile(path, lines.map((l) => `${l}\n`).join(""));

function expectFailureAt(result: VerifyResult, line: number): void {
  expect(result.valid).toBe(false);
  if (result.valid) return;
  expect(result.failedLine).toBe(line);
  expect(result.reason.length).toBeGreaterThan(0);
}

describe("tamper detection", () => {
  it("baseline: untouched log verifies", async () => {
    const { path, lastHash } = await makeLog();
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, entryCount: ENTRY_COUNT, lastHash });
  });

  it("modifying ANY single character of any line is caught at exactly that line (exhaustive, in memory)", async () => {
    const { lines } = await makeLog();
    expect(verifyAuditLines(lines).valid).toBe(true);
    for (let target = 1; target <= lines.length; target++) {
      const original = lines[target - 1] ?? "";
      for (let pos = 0; pos < original.length; pos++) {
        const replacement = original[pos] === "a" ? "b" : "a";
        const modified = [...lines];
        modified[target - 1] = original.slice(0, pos) + replacement + original.slice(pos + 1);
        const result = verifyAuditLines(modified);
        if (result.valid || result.failedLine !== target) {
          throw new Error(`Undetected or misplaced tamper at line ${target} char ${pos}: ${JSON.stringify(result)}`);
        }
      }
    }
  });

  it("modifying a single character on disk is caught at exactly that line (sampled positions)", async () => {
    const { path, lines } = await makeLog();
    const original = lines[2] ?? "";
    for (const pos of [0, 1, Math.floor(original.length / 3), Math.floor(original.length / 2), original.length - 2, original.length - 1]) {
      const modified = [...lines];
      modified[2] = original.slice(0, pos) + (original[pos] === "a" ? "b" : "a") + original.slice(pos + 1);
      await writeLines(path, modified);
      expectFailureAt(await verifyAuditLog(path), 3);
    }
  });

  it("a semantically equivalent re-serialization (whitespace) is caught", async () => {
    const { path, lines } = await makeLog();
    const modified = [...lines];
    modified[1] = JSON.stringify(JSON.parse(lines[1] ?? ""), null, 0).replace('"seq":', '"seq": ');
    await writeLines(path, modified);
    expectFailureAt(await verifyAuditLog(path), 2);
  });

  it("a fully re-hashed edited entry is still caught by the next line's prevHash", async () => {
    const { path, lines } = await makeLog();
    const rest: Record<string, unknown> = { ...(JSON.parse(lines[2] ?? "") as Record<string, unknown>), reason: "forged" };
    delete rest["entryHash"];
    const forged = { ...rest, entryHash: computeEntryHash(rest as Parameters<typeof computeEntryHash>[0]) };
    const modified = [...lines];
    modified[2] = canonicalJson(forged);
    await writeLines(path, modified);
    expectFailureAt(await verifyAuditLog(path), 4);
  });

  it("deleting a middle line is caught at that position", async () => {
    const { path, lines } = await makeLog();
    await writeLines(path, lines.filter((_, i) => i !== 2)); // delete line 3
    expectFailureAt(await verifyAuditLog(path), 3);
  });

  it("deleting the first line is caught at line 1", async () => {
    const { path, lines } = await makeLog();
    await writeLines(path, lines.slice(1));
    expectFailureAt(await verifyAuditLog(path), 1);
  });

  it("swapping two lines is caught at the first swapped line", async () => {
    const { path, lines } = await makeLog();
    const modified = [...lines];
    [modified[1], modified[4]] = [lines[4] ?? "", lines[1] ?? ""];
    await writeLines(path, modified);
    expectFailureAt(await verifyAuditLog(path), 2);
  });

  it("duplicating (replaying) a line is caught", async () => {
    const { path, lines } = await makeLog();
    await writeLines(path, [...lines.slice(0, 3), lines[2] ?? "", ...lines.slice(3)]);
    expectFailureAt(await verifyAuditLog(path), 4);
  });

  it("inserting a blank line is caught", async () => {
    const { path, lines } = await makeLog();
    await writeLines(path, [...lines.slice(0, 2), "", ...lines.slice(2)]);
    expectFailureAt(await verifyAuditLog(path), 3);
  });

  it("CRLF line endings are caught", async () => {
    const { path, lines } = await makeLog();
    await writeFile(path, lines.map((l) => `${l}\r\n`).join(""));
    expectFailureAt(await verifyAuditLog(path), 1);
  });

  it("a partial (unterminated) last line is caught", async () => {
    const { path, lines } = await makeLog();
    await writeFile(path, lines.map((l) => `${l}\n`).join("") + (lines[0] ?? "").slice(0, 20));
    expectFailureAt(await verifyAuditLog(path), ENTRY_COUNT + 1);
  });

  it("truncating the newest entries is caught only with expectedLastHash", async () => {
    const { path, lines, lastHash } = await makeLog();
    await writeLines(path, lines.slice(0, 4));
    expect((await verifyAuditLog(path)).valid).toBe(true); // inherent hash-chain limitation
    expectFailureAt(await verifyAuditLog(path, { expectedLastHash: lastHash }), 4);
  });

  it("reports a missing file as invalid", async () => {
    const result = await verifyAuditLog(join(await tempDir(), "missing.jsonl"));
    expect(result.valid).toBe(false);
  });

  it("an empty file is a valid empty chain", async () => {
    const path = join(await tempDir(), "empty.jsonl");
    await writeFile(path, "");
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, entryCount: 0, lastHash: "0".repeat(64) });
  });
});
