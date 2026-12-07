import { appendFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AuditChainError,
  AuditLogger,
  AuditWriteError,
  GENESIS_HASH,
  computeEntryHash,
  verifyAuditLog,
  type AuditEntry,
} from "../../src/audit/index.js";
import { canonicalJson } from "../../src/utils/canonical.js";
import { FAKE } from "./fixtures.js";
import { event, loggerOptions, tempDir } from "./helpers.js";

const readEntries = async (path: string): Promise<AuditEntry[]> =>
  (await readFile(path, "utf8"))
    .split("\n")
    .filter((l) => l.length > 0)
    .map((l) => JSON.parse(l) as AuditEntry);

describe("AuditLogger + verifyAuditLog", () => {
  it("writes a valid multi-entry hash chain", async () => {
    const path = join(await tempDir(), "nested", "dir", "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    const written: AuditEntry[] = [];
    for (let i = 1; i <= 5; i++) written.push(await logger.log(event(i)));

    const entries = await readEntries(path);
    expect(entries.map((e) => e.seq)).toEqual([1, 2, 3, 4, 5]);
    expect(entries[0]?.prevHash).toBe(GENESIS_HASH);
    for (let i = 1; i < entries.length; i++) expect(entries[i]?.prevHash).toBe(entries[i - 1]?.entryHash);
    for (const e of entries) {
      const { entryHash, ...rest } = e;
      expect(computeEntryHash(rest)).toBe(entryHash);
    }
    expect(entries[0]?.timestamp).toBe("2026-12-07T12:00:01.000Z");
    expect(logger.seq).toBe(5);
    expect(logger.lastHash).toBe(written[4]?.entryHash);

    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, entryCount: 5, lastHash: written[4]?.entryHash });
  });

  it("writes each entry as one canonical JSON line", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    await logger.log(event(1));
    const text = await readFile(path, "utf8");
    expect(text.endsWith("\n")).toBe(true);
    const line = text.slice(0, -1);
    expect(line).toBe(canonicalJson(JSON.parse(line)));
  });

  it("omits optional fields that were not provided", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    const { agentId: _a, effect: _e, matchedRuleId: _m, evaluationMs: _ms, ...minimal } = event(1, {
      eventType: "gateway_error",
    });
    await logger.log(minimal);
    const [entry] = await readEntries(path);
    expect(entry).not.toHaveProperty("agentId");
    expect(entry).not.toHaveProperty("effect");
    expect((await verifyAuditLog(path)).valid).toBe(true);
  });

  it("records every event type", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    const types = [
      "decision",
      "approval_requested",
      "approval_granted",
      "approval_denied",
      "approval_expired",
      "execution_result",
      "gateway_error",
    ] as const;
    for (const [i, eventType] of types.entries()) await logger.log(event(i, { eventType }));
    expect((await readEntries(path)).map((e) => e.eventType)).toEqual(types);
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, entryCount: 7 });
  });

  it("redacts arguments and reason BEFORE hashing and writing", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    const entry = await logger.log(
      event(1, {
        reason: `downstream error for ${FAKE.email}`,
        arguments: { owner: "my-org", token: "plain-secret-value", body: `use ${FAKE.githubClassic}` },
      }),
    );

    const text = await readFile(path, "utf8");
    for (const secret of ["plain-secret-value", FAKE.githubClassic, FAKE.email]) expect(text).not.toContain(secret);
    expect(entry.arguments).toEqual({ owner: "my-org", token: "[REDACTED]", body: "use [REDACTED:github_token]" });
    expect(entry.reason).toBe("downstream error for [REDACTED:email]");
    // The stored hash covers the redacted content, so the chain verifies.
    const { entryHash, ...rest } = entry;
    expect(computeEntryHash(rest)).toBe(entryHash);
    expect((await verifyAuditLog(path)).valid).toBe(true);
  });

  it("does not mutate the caller's event", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    const e = event(1, { arguments: { token: "t", nested: { password: "p" } } });
    const snapshot = structuredClone(e);
    await logger.log(e);
    expect(e).toEqual(snapshot);
  });
});

describe("startup resume", () => {
  it("resumes seq and prevHash from an existing file; the chain stays valid", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const first = await AuditLogger.open(loggerOptions(path));
    for (let i = 1; i <= 3; i++) await first.log(event(i));

    const second = await AuditLogger.open(loggerOptions(path));
    expect(second.seq).toBe(3);
    expect(second.lastHash).toBe(first.lastHash);
    const next = await second.log(event(4));
    expect(next.seq).toBe(4);
    expect(next.prevHash).toBe(first.lastHash);
    await second.log(event(5));

    const third = await AuditLogger.open(loggerOptions(path, { verifyOnOpen: true }));
    expect(third.seq).toBe(5);
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, entryCount: 5 });
  });

  it("starts a fresh chain on an empty existing file", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    await writeFile(path, "");
    const logger = await AuditLogger.open(loggerOptions(path));
    expect((await logger.log(event(1))).prevHash).toBe(GENESIS_HASH);
  });

  it("resumes from a large file (last line found across read chunks)", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    const bulky = { content: "x".repeat(60_000) }; // ~60 KB lines, spanning the 64 KiB tail chunk
    for (let i = 1; i <= 4; i++) await logger.log(event(i, { arguments: bulky }));
    const resumed = await AuditLogger.open(loggerOptions(path));
    expect(resumed.seq).toBe(4);
    expect(resumed.lastHash).toBe(logger.lastHash);
  });

  it.each<[string, (path: string) => Promise<void>]>([
    ["garbage last line", (p) => appendFile(p, "not json\n")],
    ["truncated last line (no newline)", (p) => appendFile(p, '{"seq":4')],
    ["blank trailing line", (p) => appendFile(p, "\n")],
    [
      "tampered last entry",
      async (p) => {
        const text = await readFile(p, "utf8");
        await writeFile(p, text.replace("Read-only access #3", "Read-only access #9"));
      },
    ],
    [
      "invalid UTF-8 in last line",
      (p) => appendFile(p, Buffer.from([0x7b, 0xff, 0xfe, 0x7d, 0x0a])),
    ],
  ])("fails closed with AuditChainError on %s", async (_label, corrupt) => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    for (let i = 1; i <= 3; i++) await logger.log(event(i));
    await corrupt(path);
    await expect(AuditLogger.open(loggerOptions(path))).rejects.toBeInstanceOf(AuditChainError);
  });

  it("verifyOnOpen catches tampering in the middle of the file", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    for (let i = 1; i <= 3; i++) await logger.log(event(i));
    const text = await readFile(path, "utf8");
    await writeFile(path, text.replace("Read-only access #2", "Read-only access #7"));
    // Last-entry check alone does not see a middle edit...
    await expect(AuditLogger.open(loggerOptions(path))).resolves.toBeInstanceOf(AuditLogger);
    // ...a full verification does.
    await expect(AuditLogger.open(loggerOptions(path, { verifyOnOpen: true }))).rejects.toThrow(/line 2/);
  });
});

describe("concurrency", () => {
  it("50 parallel log() calls produce a valid chain with seq 1..50", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path, { fsync: true }));
    const results = await Promise.all(Array.from({ length: 50 }, (_, i) => logger.log(event(i + 1))));

    expect(results.map((r) => r.seq)).toEqual(Array.from({ length: 50 }, (_, i) => i + 1));
    const entries = await readEntries(path);
    expect(entries.map((e) => e.seq)).toEqual(Array.from({ length: 50 }, (_, i) => i + 1));
    expect(new Set(entries.map((e) => e.prevHash)).size).toBe(50);
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, entryCount: 50, lastHash: logger.lastHash });
  }, 15_000); // 50 sequential fsyncs: Windows disk load can exceed the 5 s default

  it("a rejected event in the middle of a burst does not break the chain", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    const results = await Promise.allSettled([
      logger.log(event(1)),
      logger.log(event(2, { requestId: "" })), // invalid -> rejected before writing
      logger.log(event(3)),
    ]);
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "rejected", "fulfilled"]);
    expect(await verifyAuditLog(path)).toMatchObject({ valid: true, entryCount: 2 });
  });
});

describe("fail-closed writes", () => {
  it("open() rejects with AuditWriteError when the directory cannot be created", async () => {
    const dir = await tempDir();
    const blocker = join(dir, "not-a-dir");
    await writeFile(blocker, "I am a file");
    await expect(AuditLogger.open(loggerOptions(join(blocker, "audit.jsonl")))).rejects.toBeInstanceOf(AuditWriteError);
  });

  it("open() rejects with AuditWriteError when the path is a directory", async () => {
    const dir = await tempDir();
    await expect(AuditLogger.open(loggerOptions(dir))).rejects.toBeInstanceOf(AuditWriteError);
  });

  it("log() rejects with AuditWriteError when the write fails, and stays failed", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    await logger.log(event(1));
    // Make the file path unwritable by replacing it with a directory.
    const { rm } = await import("node:fs/promises");
    await rm(path);
    await mkdir(path);

    await expect(logger.log(event(2))).rejects.toBeInstanceOf(AuditWriteError);
    expect(logger.seq).toBe(1);
    // Even after the path is repaired, this logger refuses (the file may hold a partial line).
    await rm(path, { recursive: true });
    await expect(logger.log(event(3))).rejects.toThrow(/failed state/);
  });

  it.each<[string, Record<string, unknown>]>([
    ["unknown eventType", { eventType: "decision_made" }],
    ["unknown field", { extra: 1 }],
    ["empty requestId", { requestId: "" }],
    ["negative evaluationMs", { evaluationMs: -1 }],
  ])("rejects an invalid event (%s) with AuditWriteError and writes nothing", async (_label, override) => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path));
    const bad = { ...event(1), ...override } as Parameters<AuditLogger["log"]>[0];
    await expect(logger.log(bad)).rejects.toBeInstanceOf(AuditWriteError);
    expect(logger.seq).toBe(0);
    await expect(readFile(path, "utf8")).rejects.toThrow(); // file never created
  });

  it("rejects with AuditWriteError when the clock is broken", async () => {
    const path = join(await tempDir(), "audit.jsonl");
    const logger = await AuditLogger.open(loggerOptions(path, { now: () => new Date(Number.NaN) }));
    await expect(logger.log(event(1))).rejects.toBeInstanceOf(AuditWriteError);
  });
});
