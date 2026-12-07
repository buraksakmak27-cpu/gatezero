import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach } from "vitest";
import { DETECTOR_NAMES, type AuditEvent, type AuditLoggerOptions } from "../../src/audit/index.js";

const dirs: string[] = [];

/** Fresh temp directory per test, removed afterwards. */
export async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "gatezero-audit-"));
  dirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

/** Deterministic clock: each call advances one second. */
export function fakeClock(start = Date.UTC(2026, 11, 7, 12, 0, 0)): () => Date {
  let t = start;
  return () => new Date((t += 1000));
}

export function loggerOptions(path: string, overrides: Partial<AuditLoggerOptions> = {}): AuditLoggerOptions {
  return {
    path,
    redaction: { keys: ["token", "authorization", "password", "secret", "api_key"], detectors: [...DETECTOR_NAMES] },
    now: fakeClock(),
    fsync: false,
    ...overrides,
  };
}

export function event(n: number, overrides: Partial<AuditEvent> = {}): AuditEvent {
  return {
    eventType: "decision",
    requestId: `req-${n}`,
    server: "github",
    tool: "get_issue",
    agentId: "agent-1",
    policyHash: "a".repeat(64),
    effect: "allow",
    matchedRuleId: "allow-reads",
    reason: `Read-only access #${n}`,
    arguments: { owner: "my-org", issue_number: n },
    evaluationMs: 0.042,
    ...overrides,
  };
}
