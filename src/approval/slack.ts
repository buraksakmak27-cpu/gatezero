/**
 * Slack Incoming Webhook notifier for approval requests (Block Kit, no SDK).
 *
 * The message shows server, tool, rule, reason, agent, expiry and the
 * REDACTED arguments, plus copy-paste `gatezero approve decide` commands.
 *
 * Security:
 * - Only `ApprovalView` data is used: raw arguments and argsHash never exist
 *   here. The approval bearer token is never included (commands reference the
 *   env var that holds it).
 * - Every piece of agent-controlled text is escaped for Slack mrkdwn
 *   (`&`, `<`, `>`), so an injected argument cannot ping `<!channel>` or
 *   render a disguised link; backtick runs are broken so content cannot
 *   escape its code block.
 * - Same URL guard as the JSON notifier: https only, no redirects, no
 *   credentials in the URL, URL never echoed in errors.
 *
 * Interactive buttons (v0.2): with `interactive: true` the message carries
 * Approve / Deny buttons. Clicks arrive at POST /webhooks/slack/interactions,
 * where `handleSlackInteraction` verifies Slack's HMAC-SHA256 request
 * signature over the exact raw body (±300 s replay window) BEFORE parsing
 * anything, and only then decides the approval.
 */
import { createHmac, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { APPROVAL_ID_PATTERN, type ApprovalStore, type ApprovalView } from "./store.js";
import { assertSafeWebhookUrl, postJsonWebhook } from "./webhook.js";

export interface SlackNotifierOptions {
  /**
   * Base URL of the GateZero approval API used in the copy-paste commands.
   * May be a getter, because the port is only known once the server listens.
   */
  readonly approvalUrl: string | (() => string | undefined);
  /** Env var holding the approval token, referenced in the commands (default GATEZERO_APPROVAL_TOKEN). */
  readonly tokenEnv?: string;
  /** CLI invocation used in the commands (default "gatezero"). */
  readonly command?: string;
  /** Add one-click Approve / Deny buttons (requires the signed interactions endpoint). */
  readonly interactive?: boolean;
}

export const SLACK_APPROVE_ACTION = "gatezero_approve";
export const SLACK_DENY_ACTION = "gatezero_deny";

export interface SlackMessage {
  readonly text: string;
  readonly blocks: readonly Record<string, unknown>[];
}

const SECTION_LIMIT = 3000;
const HEADER_LIMIT = 150;
const FIELD_LIMIT = 300;
const ARGS_LIMIT = 2400;

/** Escape the three characters Slack mrkdwn treats as control characters. */
export function escapeSlack(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

const clip = (text: string, limit: number): string => (text.length <= limit ? text : `${text.slice(0, limit - 1)}…`);

/** Text safe to place inside a ``` code block: escaped, and cannot close the block. */
const codeSafe = (text: string): string => escapeSlack(text).replace(/`/g, "`​");

const mrkdwn = (text: string): Record<string, unknown> => ({ type: "mrkdwn", text: clip(text, SECTION_LIMIT) });

function formatArguments(value: unknown): string {
  let json: string;
  try {
    json = JSON.stringify(value, null, 2) ?? "{}";
  } catch {
    json = '"[unprintable arguments]"';
  }
  if (json.length > ARGS_LIMIT) {
    json = `${json.slice(0, ARGS_LIMIT)}\n… (${json.length - ARGS_LIMIT} more characters; run \`approve list\` to see all)`;
  }
  return json;
}

/** IFC: where the session's untrusted data came from (names and ids only). */
function declassificationText(declassification: NonNullable<ApprovalView["declassification"]>): string {
  const sources = declassification.taintSources.slice(0, 10).map((s) => {
    const labels = s.labels.length > 0 ? ` [${escapeSlack(s.labels.join(", "))}]` : "";
    return `• \`${codeSafe(clip(`${s.server}/${s.tool}`, FIELD_LIMIT))}\`${labels} at ${escapeSlack(s.timestamp)}`;
  });
  return [
    "*:warning: One-shot declassification*: this agent session has ingested untrusted data from",
    ...sources,
    "Approving releases ONLY this exact call; the session stays untrusted.",
  ].join("\n");
}

export function buildSlackApprovalMessage(view: ApprovalView, options: SlackNotifierOptions): SlackMessage {
  const command = options.command ?? "gatezero";
  const tokenEnv = options.tokenEnv ?? "GATEZERO_APPROVAL_TOKEN";
  const url = (typeof options.approvalUrl === "function" ? options.approvalUrl() : options.approvalUrl) ?? "<approval-url>";
  const decide = (flag: "--allow" | "--deny"): string =>
    `${command} approve decide ${view.approvalId} ${flag} --approver <your-name> --url ${url} --token-env ${tokenEnv}`;

  const target = `${view.server}/${view.tool}`;
  const expiresIso = new Date(view.expiresAt).toISOString();
  const expiresEpoch = Math.floor(view.expiresAt / 1000);

  const fields = [
    `*Server*\n\`${codeSafe(clip(view.server, FIELD_LIMIT))}\``,
    `*Tool*\n\`${codeSafe(clip(view.tool, FIELD_LIMIT))}\``,
    `*Rule*\n\`${codeSafe(clip(view.ruleId, FIELD_LIMIT))}\``,
    `*Expires*\n<!date^${expiresEpoch}^{date_short_pretty} {time_secs}|${expiresIso}>`,
    ...(view.agentId !== undefined ? [`*Agent*\n${escapeSlack(clip(view.agentId, FIELD_LIMIT))}`] : []),
  ].map((text) => ({ type: "mrkdwn", text }));

  return {
    text: clip(`GateZero: approval needed for ${escapeSlack(target)} (rule ${escapeSlack(view.ruleId)})`, SECTION_LIMIT),
    blocks: [
      { type: "header", text: { type: "plain_text", text: clip(`Approval needed: ${target}`, HEADER_LIMIT), emoji: false } },
      { type: "section", fields },
      { type: "section", text: mrkdwn(`*Reason*\n${escapeSlack(clip(view.reason, 1000))}`) },
      ...(view.declassification !== undefined ? [{ type: "section", text: mrkdwn(declassificationText(view.declassification)) }] : []),
      { type: "section", text: mrkdwn(`*Arguments* (redacted by GateZero)\n\`\`\`${codeSafe(formatArguments(view.redactedArguments))}\`\`\``) },
      ...(options.interactive === true
        ? [
            {
              type: "actions",
              block_id: "gatezero_decision",
              elements: [
                {
                  type: "button",
                  action_id: SLACK_APPROVE_ACTION,
                  style: "primary",
                  text: { type: "plain_text", text: "Approve", emoji: false },
                  value: view.approvalId,
                },
                {
                  type: "button",
                  action_id: SLACK_DENY_ACTION,
                  style: "danger",
                  text: { type: "plain_text", text: "Deny", emoji: false },
                  value: view.approvalId,
                },
              ],
            },
          ]
        : []),
      { type: "divider" },
      { type: "section", text: mrkdwn(`*Approve*\n\`\`\`${codeSafe(decide("--allow"))}\`\`\``) },
      { type: "section", text: mrkdwn(`*Deny*\n\`\`\`${codeSafe(decide("--deny"))}\`\`\``) },
      {
        type: "context",
        elements: [
          mrkdwn(
            `approvalId \`${view.approvalId}\` · single use · bound to the exact arguments · raw argument values never leave the gateway`,
          ),
        ],
      },
    ],
  };
}

/**
 * `onRequestCreated` hook posting a Block Kit message to a Slack Incoming
 * Webhook. Throws at construction time for non-https URLs.
 */
export function createSlackWebhookNotifier(
  webhookUrl: string,
  options: SlackNotifierOptions,
): (approval: ApprovalView, signal: AbortSignal) => Promise<void> {
  const target = assertSafeWebhookUrl(webhookUrl);
  return (approval, signal) => postJsonWebhook(target, buildSlackApprovalMessage(approval, options), signal);
}

// ---------------------------------------------------------------------------
// Signed interactions
// ---------------------------------------------------------------------------

/** Slack's documented replay window. */
export const SLACK_MAX_SKEW_SECONDS = 300;

export interface SlackSignatureInput {
  readonly signingSecret: string;
  readonly timestampHeader: string | undefined;
  readonly signatureHeader: string | undefined;
  /** The exact bytes received (never a re-serialized body). */
  readonly rawBody: Buffer | string;
  /** Current time in epoch milliseconds. */
  readonly now: number;
}

export type SlackSignatureResult = { readonly ok: true } | { readonly ok: false; readonly reason: string };

/**
 * Verify `X-Slack-Signature` = "v0=" + hex(HMAC-SHA256(secret, "v0:{ts}:{rawBody}")),
 * with `X-Slack-Request-Timestamp` within ±300 s. Constant-time comparison.
 */
export function verifySlackSignature(input: SlackSignatureInput): SlackSignatureResult {
  const { timestampHeader, signatureHeader } = input;
  if (input.signingSecret.length === 0) return { ok: false, reason: "No signing secret configured" };
  if (timestampHeader === undefined || signatureHeader === undefined) return { ok: false, reason: "Missing Slack signature headers" };
  if (!/^\d{1,12}$/.test(timestampHeader)) return { ok: false, reason: "Malformed timestamp" };
  if (Math.abs(input.now / 1000 - Number(timestampHeader)) > SLACK_MAX_SKEW_SECONDS) {
    return { ok: false, reason: "Timestamp outside the 5 minute window (possible replay)" };
  }
  const match = /^v0=([0-9a-f]{64})$/.exec(signatureHeader);
  if (match === null) return { ok: false, reason: "Malformed signature" };
  const raw = typeof input.rawBody === "string" ? Buffer.from(input.rawBody, "utf8") : input.rawBody;
  const expected = createHmac("sha256", input.signingSecret)
    .update(Buffer.concat([Buffer.from(`v0:${timestampHeader}:`, "utf8"), raw]))
    .digest();
  const given = Buffer.from(match[1] ?? "", "hex");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return { ok: false, reason: "Invalid signature" };
  return { ok: true };
}

/** Compute a valid signature (for tests and local relays). */
export function signSlackRequest(signingSecret: string, timestamp: string, rawBody: Buffer | string): string {
  const raw = typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : rawBody;
  return `v0=${createHmac("sha256", signingSecret).update(Buffer.concat([Buffer.from(`v0:${timestamp}:`, "utf8"), raw])).digest("hex")}`;
}

/**
 * The fields GateZero uses from a Slack `block_actions` payload. Unknown
 * extra fields (Slack sends many) are ignored; the ones used are validated.
 */
export const SlackInteractionSchema = z.object({
  type: z.literal("block_actions"),
  user: z.object({
    id: z.string().regex(/^[A-Z0-9]{1,32}$/, "Slack user id"),
    username: z.string().max(128).optional(),
    name: z.string().max(128).optional(),
  }),
  actions: z
    .array(
      z.object({
        action_id: z.enum([SLACK_APPROVE_ACTION, SLACK_DENY_ACTION]),
        value: z.string().regex(APPROVAL_ID_PATTERN, "approvalId"),
      }),
    )
    .length(1),
  response_url: z.string().max(2048).optional(),
});

export interface SlackInteractionResult {
  readonly status: number;
  readonly body: Record<string, unknown>;
  /** Validated https://hooks.slack.com/... URL to update the original message, if any. */
  readonly responseUrl?: string;
}

const safeName = (value: string | undefined): string => (value ?? "").replace(/[^A-Za-z0-9._-]/g, "").slice(0, 64) || "unknown";

function slackResponseUrl(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.hostname === "hooks.slack.com" && url.username === "" && url.password === "" ? url.toString() : undefined;
  } catch {
    return undefined;
  }
}

const statusMessage = (text: string): Record<string, unknown> => ({
  replace_original: true,
  text,
  blocks: [{ type: "section", text: { type: "mrkdwn", text: clip(text, SECTION_LIMIT) } }],
});

/**
 * Handle one Slack interaction request. Order matters: signature over the
 * raw bytes first, then parse, then (only then) touch the store.
 */
export function handleSlackInteraction(input: {
  readonly signingSecret: string;
  readonly headers: { readonly timestamp: string | undefined; readonly signature: string | undefined; readonly contentType: string | undefined };
  readonly rawBody: Buffer;
  readonly now: number;
  readonly store: ApprovalStore;
}): SlackInteractionResult {
  const signature = verifySlackSignature({
    signingSecret: input.signingSecret,
    timestampHeader: input.headers.timestamp,
    signatureHeader: input.headers.signature,
    rawBody: input.rawBody,
    now: input.now,
  });
  if (!signature.ok) return { status: 401, body: { error: signature.reason } };

  if (!/^application\/x-www-form-urlencoded(\s*;.*)?$/i.test(input.headers.contentType ?? "")) {
    return { status: 400, body: { error: "Expected application/x-www-form-urlencoded" } };
  }
  let payload: unknown;
  try {
    const field = new URLSearchParams(input.rawBody.toString("utf8")).get("payload");
    if (field === null) return { status: 400, body: { error: "Missing payload field" } };
    payload = JSON.parse(field) as unknown;
  } catch {
    return { status: 400, body: { error: "payload is not valid JSON" } };
  }
  const parsed = SlackInteractionSchema.safeParse(payload);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return { status: 400, body: { error: `Unsupported interaction (${issue?.path.map(String).join(".") ?? ""}: ${issue?.message ?? "invalid"})` } };
  }

  const { user, actions } = parsed.data;
  const action = actions[0];
  if (action === undefined) return { status: 400, body: { error: "No action" } };
  const approverId = `slack:${user.id}:${safeName(user.username ?? user.name)}`;
  const decision = action.action_id === SLACK_APPROVE_ACTION ? "approve" : "deny";
  const result = input.store.decide(action.value, { decision, approverId, comment: "Decided via Slack" });
  const responseUrl = slackResponseUrl(parsed.data.response_url);
  const text = result.ok
    ? `${decision === "approve" ? "Approved" : "Denied"} by ${approverId}: ${escapeSlack(`${result.approval.server}/${result.approval.tool}`)} (approvalId \`${action.value}\`)`
    : `Not applied (${result.code === "EXPIRED" ? "expired" : result.code === "ALREADY_DECIDED" ? "already decided" : "unknown approval"}): approvalId \`${action.value}\``;
  return { status: 200, body: statusMessage(text), ...(responseUrl !== undefined ? { responseUrl } : {}) };
}
