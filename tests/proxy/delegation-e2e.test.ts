import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createRootDelegation, delegateToken } from "../../src/delegation/index.js";
import { CODER, PLANNER, ROOT } from "../delegation/helpers.js";
import { startGateway, textOf, type Gateway } from "./harness.js";

describe("e2e: gatezero run --delegation-root-key", () => {
  let gw: Gateway;
  let keyDir: string;
  beforeAll(async () => {
    keyDir = await mkdtemp(join(tmpdir(), "gatezero-deleg-"));
    await writeFile(join(keyDir, "root.pub"), ROOT.publicKeyPem);
    gw = await startGateway({ extraArgs: ["--delegation-root-key", join(keyDir, "root.pub")] });
  }, 60_000);
  afterAll(async () => {
    await gw?.close();
    await rm(keyDir, { recursive: true, force: true });
  });

  const chain = () => {
    const root = createRootDelegation(ROOT, {
      rootPrincipal: "user:alice",
      subject: "planner-agent",
      subjectPublicKeyPem: PLANNER.publicKeyPem,
      scope: { servers: ["mock"], tools: ["*"] },
      maxDepth: 1,
      ttlSeconds: 600,
    });
    return [root, delegateToken(root, PLANNER, { subject: "coder-agent", subjectPublicKeyPem: CODER.publicKeyPem, scope: { servers: ["mock"], tools: ["get_*", "delete_*"] } })];
  };
  const call = (name: string, delegation: unknown) =>
    gw.client.request({ method: "tools/call", params: { name, arguments: { owner: "my-org", repo: "x" }, _meta: { gatezero: { delegation } } } }, CallToolResultSchema, {
      timeout: 30_000,
    });

  it("a delegated call over real stdio is allowed and the chain is audited", async () => {
    expect(textOf(await call("get_repo", chain()))).not.toMatch(/denied/i);
    const entries = await gw.auditEntries();
    expect(entries.at(-1)?.delegation).toEqual({ rootPrincipal: "user:alice", depth: 1, chainPath: ["user:alice", "planner-agent", "coder-agent"] });
  });

  it("policy deny still wins over a delegation that grants delete_*", async () => {
    expect(textOf(await call("delete_repository", chain()))).toMatch(/rule: deny-destructive/);
    expect((await gw.mockEvents()).filter((e) => e.event === "call" && e.tool === "delete_repository")).toEqual([]);
  });
});
