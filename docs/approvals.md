# Approving calls

[← GateZero README](../README.md) · [All docs](README.md)

Every `run` / `serve` process starts a local approval server on `127.0.0.1` (`--approval-port`, random by default). It requires the approval token (`--approval-token-env`, or an ephemeral token printed on stderr) and checks the `Host` header. Approvers see **redacted arguments only**.

**Web console.** Open `http://127.0.0.1:<approval-port>/` and paste the approval token. It lists pending approvals with a live TTL countdown, the redacted arguments, and Approve / Deny buttons, and shows the kill-switch state with Trip / Reset buttons. The page contains no secrets and loads nothing external. The token is kept in the browser tab's `sessionStorage` and sent only as an `Authorization` header. A strict CSP allows only the page's own script and style, by SHA-256 hash, and all data is rendered as text, never as HTML.

**CLI.**

```bash
export GATEZERO_APPROVAL_TOKEN=<same token>
node dist/cli.js approve list   --url http://127.0.0.1:4777
node dist/cli.js approve decide <approvalId> --allow --approver alice --url http://127.0.0.1:4777
node dist/cli.js approve decide <approvalId> --deny  --approver alice --url http://127.0.0.1:4777 --comment "not today"
```

**Slack.** Create a Slack [Incoming Webhook](https://api.slack.com/messaging/webhooks), put its URL in an environment variable and pass the *variable name* (`--slack-webhook-env GATEZERO_SLACK_WEBHOOK_URL`), so the URL never shows up in `ps`. Each approval request posts a Block Kit message with the server, tool, rule, reason, agent, expiry, redacted arguments and copy-paste `approve decide` commands. Agent-controlled text is escaped, so an injected argument can't trigger `@channel` or render a disguised link.

For **one-click Approve / Deny buttons**, also pass your Slack app's signing secret through `--slack-signing-secret-env <ENV>`. Then point the app's *Interactivity Request URL* at `POST /webhooks/slack/interactions` on the approval server. That server only listens on `127.0.0.1`, so Slack can reach it only through a tunnel or reverse proxy. Every request is verified before anything is parsed: HMAC-SHA256 over the exact raw body, a ±5-minute replay window, constant-time comparison. Decisions are recorded as `slack:<userId>:<username>`, and the original message is updated with the outcome.

For any other system, `--webhook-url https://…` POSTs the redacted request as JSON. With any notifier configured, a notification that can't be delivered (non-2xx, redirect, timeout) **denies** the request.

**Long approvals.** While a call waits for a human, GateZero sends an MCP `notifications/progress` every 10 seconds if the client sent a `progressToken`. Clients that reset their request timeout on progress stay connected for the full approval TTL. Other clients time out after their own limit; the approval is then cancelled and the call never runs.
