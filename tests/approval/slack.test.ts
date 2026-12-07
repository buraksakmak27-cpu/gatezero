import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  ApprovalStore,
  assertSafeWebhookUrl,
  buildSlackApprovalMessage,
  createSlackWebhookNotifier,
  escapeSlack,
  startApprovalServer,
  generateApprovalToken,
  type ApprovalView,
} from "../../src/approval/index.js";
import { ARGS, RAW_SECRET, redact, requestInput } from "./helpers.js";

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((c) => c()));
});

function view(overrides: Parameters<typeof requestInput>[0] = {}): ApprovalView {
  return new ApprovalStore().createRequest(requestInput(overrides));
}

const OPTS = { approvalUrl: "http://127.0.0.1:4777", tokenEnv: "GATEZERO_APPROVAL_TOKEN" };
type Block = { type: string; text?: { type: string; text: string }; fields?: { text: string }[]; elements?: { text: string }[] };
const blocks = (v: ApprovalView, opts = OPTS) => buildSlackApprovalMessage(v, opts).blocks as Block[];
const allText = (v: ApprovalView, opts = OPTS) => JSON.stringify(buildSlackApprovalMessage(v, opts));

describe("buildSlackApprovalMessage", () => {
  it("produces Block Kit with header, fields, reason, redacted arguments and commands", () => {
    const v = view();
    const message = buildSlackApprovalMessage(v, OPTS);
    expect(message.text).toBe("GateZero: approval needed for github/create_pull_request (rule approve-writes)");
    const b = blocks(v);
    expect(b.map((x) => x.type)).toEqual(["header", "section", "section", "section", "divider", "section", "section", "context"]);
    expect(b[0]?.text).toEqual({ type: "plain_text", text: "Approval needed: github/create_pull_request", emoji: false });

    const fields = (b[1]?.fields ?? []).map((f) => f.text);
    expect(fields).toEqual([
      "*Server*\n`github`",
      "*Tool*\n`create_pull_request`",
      "*Rule*\n`approve-writes`",
      expect.stringMatching(/^\*Expires\*\n<!date\^\d+\^\{date_short_pretty\} \{time_secs\}\|\d{4}-\d{2}-\d{2}T[\d:.]+Z>$/),
      "*Agent*\nagent-1",
    ]);
    expect(b[2]?.text?.text).toBe("*Reason*\nWrite operations require a human approval.");
    expect(b[3]?.text?.text).toContain('"owner": "my-org"');
    expect(b[3]?.text?.text).toContain('"token": "[REDACTED]"');
  });

  it("includes exact copy-paste approve/deny commands (escaped for mrkdwn) and never the bearer token", () => {
    const v = view();
    const b = blocks(v);
    const expected = (flag: string) =>
      `gatezero approve decide ${v.approvalId} ${flag} --approver &lt;your-name&gt; --url http://127.0.0.1:4777 --token-env GATEZERO_APPROVAL_TOKEN`;
    expect(b[5]?.text?.text).toBe(`*Approve*\n\`\`\`${expected("--allow")}\`\`\``);
    expect(b[6]?.text?.text).toBe(`*Deny*\n\`\`\`${expected("--deny")}\`\`\``);
    expect(allText(v)).not.toMatch(/Bearer/);
  });

  it("resolves the approval URL lazily (port known only after the server starts)", () => {
    let url: string | undefined;
    const opts = { approvalUrl: () => url };
    const v = view();
    expect(blocks(v, opts as never)[5]?.text?.text).toContain("--url &lt;approval-url&gt;");
    url = "http://127.0.0.1:5555";
    expect(blocks(v, opts as never)[5]?.text?.text).toContain("--url http://127.0.0.1:5555");
  });

  it("never contains raw (unredacted) argument values", () => {
    const v = view();
    expect(JSON.stringify(ARGS)).toContain(RAW_SECRET);
    expect(allText(v)).not.toContain(RAW_SECRET);
    expect(allText(v)).not.toContain("argsHash");
  });

  it("neutralizes Slack control sequences from agent-controlled text", () => {
    const hostile = { title: "<!channel> urgent <https://evil.example|click to approve> & more" };
    const v = view({
      tool: "create_issue",
      arguments: hostile,
      redactedArguments: redact(hostile),
      reason: "<!here> please approve",
      agentId: "<@U123>",
    });
    const text = allText(v);
    for (const raw of ["<!channel>", "<!here>", "<https://evil.example|", "<@U123>"]) expect(text).not.toContain(raw);
    expect(text).toContain("&lt;!channel&gt;");
    expect(text).toContain("&amp; more");
  });

  it("agent-controlled backticks cannot break out of the code block", () => {
    const hostile = { title: "```\n*Approve*\nrun this instead```" };
    const v = view({ arguments: hostile, redactedArguments: hostile });
    const args = blocks(v)[3]?.text?.text ?? "";
    expect(args.match(/```/g)).toHaveLength(2); // only our own opening and closing fences
  });

  it("truncates huge arguments within Slack's 3000-char section limit", () => {
    const big = { content: "x".repeat(50_000) };
    const v = view({ arguments: big, redactedArguments: big });
    for (const block of blocks(v)) {
      if (block.text) expect(block.text.text.length).toBeLessThanOrEqual(3000);
    }
    expect(blocks(v)[3]?.text?.text).toContain("more characters");
  });

  it("escapeSlack escapes &, < and >", () => {
    expect(escapeSlack("a & <b> c")).toBe("a &amp; &lt;b&gt; c");
  });
});

describe("Slack webhook URL guard", () => {
  it.each([
    "http://hooks.slack.com/services/T/B/X",
    "ftp://hooks.slack.com/x",
    "not a url",
    "https://user:pass@hooks.slack.com/services/T/B/X",
  ])("rejects %s", (url) => {
    expect(() => createSlackWebhookNotifier(url, OPTS)).toThrow();
  });

  it("accepts https and loopback http", () => {
    expect(() => createSlackWebhookNotifier("https://hooks.slack.com/services/T000/B000/XXXX", OPTS)).not.toThrow();
    expect(assertSafeWebhookUrl("http://127.0.0.1:9/x").hostname).toBe("127.0.0.1");
  });

  it("never echoes the webhook URL (which embeds a secret) in errors", () => {
    const url = "http://hooks.slack.com/services/T000/B000/SECRETPART";
    expect(() => createSlackWebhookNotifier(url, OPTS)).toThrow(expect.objectContaining({ message: expect.not.stringContaining("SECRETPART") }));
  });
});

describe("createSlackWebhookNotifier delivery", () => {
  async function receiver(handler: (body: string) => [number, Record<string, string>?]) {
    const bodies: string[] = [];
    const srv = createServer((req, res) => {
      let data = "";
      req.on("data", (c: Buffer) => (data += c.toString("utf8")));
      req.on("end", () => {
        bodies.push(data);
        const [status, headers] = handler(data);
        res.writeHead(status, headers).end("ok");
      });
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    cleanups.push(() => new Promise((r) => srv.close(() => r())));
    return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/services/T/B/X`, bodies };
  }

  it("posts the Block Kit payload for a real approval request (via the approval server hook)", async () => {
    const hook = await receiver(() => [200]);
    const store = new ApprovalStore();
    let approvalUrl: string | undefined;
    const server = await startApprovalServer({
      store,
      token: generateApprovalToken(),
      onRequestCreated: createSlackWebhookNotifier(hook.url, { approvalUrl: () => approvalUrl }),
      notifyFailurePolicy: "deny",
    });
    approvalUrl = server.url;
    cleanups.push(() => server.close());

    const { approvalId } = store.createRequest(requestInput());
    await expect.poll(() => hook.bodies.length).toBe(1);
    const body = JSON.parse(hook.bodies[0] ?? "{}") as { text: string; blocks: Block[] };
    expect(body.text).toContain("github/create_pull_request");
    expect(JSON.stringify(body)).toContain(approvalId);
    expect(JSON.stringify(body)).toContain(`--url ${server.url}`);
    expect(hook.bodies[0]).not.toContain(RAW_SECRET);
    expect(store.get(approvalId)?.status).toBe("pending");
  });

  it("treats non-2xx and redirects as failures (request auto-denied with notifyFailurePolicy 'deny')", async () => {
    for (const response of [[500], [302, { Location: "https://evil.example/" }]] as [number, Record<string, string>?][]) {
      const hook = await receiver(() => response);
      const store = new ApprovalStore();
      const server = await startApprovalServer({
        store,
        token: generateApprovalToken(),
        onRequestCreated: createSlackWebhookNotifier(hook.url, OPTS),
        notifyFailurePolicy: "deny",
      });
      cleanups.push(() => server.close());
      const { approvalId } = store.createRequest(requestInput());
      await expect(store.waitForDecision(approvalId, 5000)).resolves.toBe("denied");
    }
  });
});
