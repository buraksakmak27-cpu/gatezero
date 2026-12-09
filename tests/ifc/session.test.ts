import { describe, expect, it } from "vitest";
import { MAX_TAINT_SOURCES, SessionTaint, type TaintSource } from "../../src/ifc/index.js";

const source = (n: number, overrides: Partial<TaintSource> = {}): TaintSource => ({
  tool: `read_${n}`,
  server: "mail",
  requestId: `req-${n}`,
  labels: ["external-email"],
  timestamp: "2026-12-07T12:00:00.000Z",
  ...overrides,
});

describe("SessionTaint: deterministic integrity state machine", () => {
  it("starts trusted with no taint sources", () => {
    const session = new SessionTaint();
    expect(session.integrity).toBe("trusted");
    expect(session.snapshot()).toEqual({ integrity: "trusted", taintSources: [] });
  });

  it("trusted -> untrusted on the first taint, recording the provenance", () => {
    const session = new SessionTaint();
    session.taint(source(1));
    expect(session.integrity).toBe("untrusted");
    expect(session.snapshot().taintSources).toEqual([source(1)]);
  });

  it("is one-way: further taints only append provenance, the session never becomes trusted again", () => {
    const session = new SessionTaint();
    session.taint(source(1));
    session.taint(source(2, { labels: [] }));
    expect(session.integrity).toBe("untrusted");
    expect(session.snapshot().taintSources.map((s) => s.requestId)).toEqual(["req-1", "req-2"]);
  });

  it("snapshots are immutable and do not change when the session is tainted later", () => {
    const session = new SessionTaint();
    const before = session.snapshot();
    session.taint(source(1));
    expect(before.integrity).toBe("trusted");
    const after = session.snapshot();
    expect(Object.isFrozen(after)).toBe(true);
    expect(Object.isFrozen(after.taintSources)).toBe(true);
    expect(() => (after.taintSources as TaintSource[]).push(source(9))).toThrow();
  });

  it("dedupes and sorts labels", () => {
    const session = new SessionTaint();
    session.taint(source(1, { labels: ["web", "email", "web"] }));
    expect(session.snapshot().taintSources[0]?.labels).toEqual(["email", "web"]);
  });

  it("bounds provenance (first sources kept) but stays untrusted", () => {
    const session = new SessionTaint();
    for (let i = 0; i < MAX_TAINT_SOURCES + 5; i++) session.taint(source(i));
    expect(session.snapshot().taintSources).toHaveLength(MAX_TAINT_SOURCES);
    expect(session.snapshot().taintSources[0]?.requestId).toBe("req-0");
    expect(session.droppedSources).toBe(5);
    expect(session.integrity).toBe("untrusted");
  });

  it("fail-closed: an invalid provenance record still taints the session", () => {
    const session = new SessionTaint();
    session.taint(source(1, { timestamp: "not a time", labels: ["bad label!"] }));
    expect(session.integrity).toBe("untrusted");
    expect(session.snapshot().taintSources).toHaveLength(1);
    expect(session.droppedSources).toBe(1);
  });

  it("separate sessions are independent", () => {
    const a = new SessionTaint();
    const b = new SessionTaint();
    a.taint(source(1));
    expect(a.integrity).toBe("untrusted");
    expect(b.integrity).toBe("trusted");
  });
});
