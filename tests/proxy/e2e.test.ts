import { createHash } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { verifyAuditLog } from "../../src/audit/index.js";
import {
  APPROVAL_TOKEN,
  MOCK_SECRET,
  UNRELATED_SECRET,
  decideOverHttp,
  startGateway,
  textOf,
  waitForPending,
  type Gateway,
} from "./harness.js";

const E2E_TIMEOUT = 60_000;

/** Audit entries belonging to the request whose decision matched `predicate`. */
async function requestTrail(gw: Gateway, predicate: (args: Record<string, unknown>, tool: string) => boolean) {
  const entries = await gw.auditEntries();
  const decision = entries.find(
    (e) => e.eventType === "decision" && predicate((e.arguments ?? {}) as Record<string, unknown>, e.tool),
  );
  if (decision === undefined) throw new Error("decision entry not found");
  return entries.filter((e) => e.requestId === decision.requestId);
}

describe("GateZero end-to-end (real stdio child processes)", () => {
  let gw: Gateway;

  beforeAll(async () => {
    gw = await startGateway();
  }, E2E_TIMEOUT);

  afterAll(async () => {
    await gw?.close();
  });

  it("proxies tools/list from the downstream server", async () => {
    const { tools } = await gw.client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(["create_issue", "delete_repository", "echo_env", "get_repo"]);
  });

  it("1. allow: executes downstream and audits decision + execution_result", async () => {
    const result = await gw.call("get_repo", { owner: "my-org", repo: "allowed-repo" });
    expect(result.isError).not.toBe(true);
    expect(textOf(result)).toContain('"stars":42');

    const calls = (await gw.mockEvents()).filter((e) => e.event === "call" && e.arguments?.["repo"] === "allowed-repo");
    expect(calls).toHaveLength(1);

    const trail = await requestTrail(gw, (a) => a["repo"] === "allowed-repo");
    expect(trail.map((e) => e.eventType)).toEqual(["decision", "execution_result"]);
    expect(trail[0]).toMatchObject({ effect: "allow", matchedRuleId: "allow-reads", server: "mock", tool: "get_repo", agentId: "e2e-agent" });
  });

  it("2. deny: delete_repository is blocked before reaching the downstream server", async () => {
    const result = await gw.call("delete_repository", { owner: "my-org", repo: "precious" });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain("deny-destructive");
    expect(textOf(result)).toContain("Destructive operations are prohibited");
    expect((await gw.mockEvents()).some((e) => e.tool === "delete_repository")).toBe(false);

    const trail = await requestTrail(gw, (_a, tool) => tool === "delete_repository");
    expect(trail.map((e) => e.eventType)).toEqual(["decision"]);
    expect(trail[0]).toMatchObject({ effect: "deny", matchedRuleId: "deny-destructive" });
  });

  it("3. default deny: wrong owner and unknown tools are blocked", async () => {
    const wrongOwner = await gw.call("get_repo", { owner: "evil-org", repo: "secret-repo" });
    expect(wrongOwner.isError).toBe(true);
    expect(textOf(wrongOwner)).toContain("No matching rule (default deny)");

    const unknown = await gw.call("drop_database", { name: "prod" });
    expect(unknown.isError).toBe(true);
    expect(textOf(unknown)).toContain("default deny");

    const events = await gw.mockEvents();
    expect(events.some((e) => e.arguments?.["repo"] === "secret-repo")).toBe(false);
    expect(events.some((e) => e.tool === "drop_database")).toBe(false);
  });

  it(
    "4. require_approval -> approve via HTTP -> executes exactly once",
    async () => {
      const title = "Approved issue";
      const pendingCall = gw.call("create_issue", { owner: "my-org", repo: "app", title });
      const approvalId = await waitForPending(gw, title);

      // Not executed while pending.
      expect((await gw.mockEvents()).some((e) => e.arguments?.["title"] === title)).toBe(false);
      expect(await decideOverHttp(gw, approvalId, "approve")).toBe(200);

      const result = await pendingCall;
      expect(result.isError).not.toBe(true);
      expect(textOf(result)).toBe(`Created issue #1: ${title}`);
      expect((await gw.mockEvents()).filter((e) => e.arguments?.["title"] === title)).toHaveLength(1);

      const trail = await requestTrail(gw, (a) => a["title"] === title);
      expect(trail.map((e) => e.eventType)).toEqual(["decision", "approval_requested", "approval_granted", "execution_result"]);
      expect(trail[1]?.reason).toContain(approvalId);
      expect(trail[2]?.reason).toContain("e2e-operator");

      // A second decision on the same approval is refused.
      expect(await decideOverHttp(gw, approvalId, "approve")).toBe(409);
    },
    E2E_TIMEOUT,
  );

  it(
    "5. require_approval -> deny via HTTP -> never reaches downstream",
    async () => {
      const title = "Denied issue";
      const pendingCall = gw.call("create_issue", { owner: "my-org", repo: "app", title });
      const approvalId = await waitForPending(gw, title);
      expect(await decideOverHttp(gw, approvalId, "deny")).toBe(200);

      const result = await pendingCall;
      expect(result.isError).toBe(true);
      expect(textOf(result)).toContain("denied");
      expect((await gw.mockEvents()).some((e) => e.arguments?.["title"] === title)).toBe(false);

      const trail = await requestTrail(gw, (a) => a["title"] === title);
      expect(trail.map((e) => e.eventType)).toEqual(["decision", "approval_requested", "approval_denied"]);
    },
    E2E_TIMEOUT,
  );

  it(
    "6. require_approval -> expires (1s TTL) -> never reaches downstream",
    async () => {
      const title = "[short] Expiring issue";
      const started = Date.now();
      const result = await gw.call("create_issue", { owner: "my-org", repo: "app", title });
      expect(Date.now() - started).toBeGreaterThanOrEqual(900);
      expect(result.isError).toBe(true);
      expect(textOf(result)).toContain("not granted in time");
      expect((await gw.mockEvents()).some((e) => e.arguments?.["title"] === title)).toBe(false);

      const trail = await requestTrail(gw, (a) => a["title"] === title);
      expect(trail.map((e) => e.eventType)).toEqual(["decision", "approval_requested", "approval_expired"]);
      expect(trail[0]?.matchedRuleId).toBe("approve-short-ttl");
    },
    E2E_TIMEOUT,
  );

  describe("7. zero-bypass environment & response scrubbing", () => {
    it("downstream receives its credential but none of the parent's other secrets", async () => {
      const startup = (await gw.mockEvents()).find((e) => e.event === "startup");
      expect(startup?.credentialSha256).toBe(createHash("sha256").update(MOCK_SECRET).digest("hex"));
      const keys = startup?.envKeys ?? [];
      expect(keys).toContain("MOCK_API_TOKEN");
      for (const forbidden of ["GATEZERO_APPROVAL_TOKEN", "GZ_E2E_APPROVAL_TOKEN", "GZ_TEST_MOCK_TOKEN", "UNRELATED_PARENT_SECRET"]) {
        expect(keys).not.toContain(forbidden);
      }
    });

    it("unrelated parent env vars are unset downstream", async () => {
      for (const name of ["GATEZERO_APPROVAL_TOKEN", "UNRELATED_PARENT_SECRET", "GZ_TEST_MOCK_TOKEN"]) {
        expect(textOf(await gw.call("echo_env", { name }))).toBe(`${name}=(unset)`);
      }
    });

    it.each([
      ["plain", "MOCK_API_TOKEN=[REDACTED:credential]"],
      ["base64", "MOCK_API_TOKEN=[REDACTED:credential]"],
    ])("scrubs the credential when downstream echoes it (%s)", async (encoding, expected) => {
      const result = await gw.call("echo_env", { name: "MOCK_API_TOKEN", encoding });
      expect(textOf(result)).toBe(expected);
      expect(JSON.stringify(result)).not.toContain(MOCK_SECRET);
      expect(JSON.stringify(result)).not.toContain(Buffer.from(MOCK_SECRET).toString("base64").replace(/=+$/, ""));
    });

    it("scrubs the credential from structured content and downstream errors", async () => {
      const structured = await gw.call("echo_env", { name: "MOCK_API_TOKEN", encoding: "structured" });
      expect(JSON.stringify(structured)).not.toContain(MOCK_SECRET);
      expect(structured.structuredContent).toEqual({ nested: { leaked: "[REDACTED:credential]" } });

      const failed = await gw.call("echo_env", { name: "MOCK_API_TOKEN", encoding: "error" });
      expect(failed.isError).toBe(true);
      expect(JSON.stringify(failed)).not.toContain(MOCK_SECRET);
      expect(textOf(failed)).toContain("[REDACTED:credential]");
    });

    it("no secret ever appears in the audit log or on stderr", async () => {
      const audit = await readFile(gw.auditPath, "utf8");
      const stderr = gw.stderr();
      for (const secret of [MOCK_SECRET, UNRELATED_SECRET]) {
        expect(audit).not.toContain(secret);
        expect(stderr).not.toContain(secret);
      }
      expect(audit).not.toContain(APPROVAL_TOKEN);
    });
  });

  it("stdout stays pure JSON-RPC (no protocol errors on the agent side)", () => {
    expect(gw.protocolErrors).toEqual([]);
    expect(gw.stderr()).toContain("[gatezero] approval server:");
  });

  it("9. the generated audit log verifies as a valid hash chain", async () => {
    const result = await verifyAuditLog(gw.auditPath);
    expect(result).toMatchObject({ valid: true });
    if (result.valid) expect(result.entryCount).toBe((await gw.auditEntries()).length);
  });
});

describe("8. audit write failure is fail-closed", () => {
  let gw: Gateway;

  beforeAll(async () => {
    gw = await startGateway();
  }, E2E_TIMEOUT);

  afterAll(async () => {
    await gw?.close();
  });

  it("an allowed call is DENIED and never reaches downstream when the audit log cannot be written", async () => {
    // Nothing has been logged yet, so the file does not exist: put a directory in its place.
    await mkdir(gw.auditPath, { recursive: true });

    const result = await gw.call("get_repo", { owner: "my-org", repo: "audit-broken" });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain("audit log unavailable");
    expect((await gw.mockEvents()).some((e) => e.event === "call")).toBe(false);

    // The logger stays failed: later calls are denied too.
    const again = await gw.call("echo_env", { name: "PATH" });
    expect(again.isError).toBe(true);
    expect((await gw.mockEvents()).some((e) => e.event === "call")).toBe(false);
  });
});
