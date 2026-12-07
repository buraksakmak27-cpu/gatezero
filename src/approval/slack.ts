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
 */
import type { ApprovalView } from "./store.js";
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
}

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
      { type: "section", text: mrkdwn(`*Arguments* (redacted by GateZero)\n\`\`\`${codeSafe(formatArguments(view.redactedArguments))}\`\`\``) },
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
