/**
 * Shared outbound-webhook plumbing for approval notifiers.
 *
 * - Only https URLs are accepted (plain http only for loopback, for local
 *   relays and tests).
 * - Redirects are refused, so a webhook cannot be bounced to another host.
 * - Non-2xx responses are failures (the caller decides: ignore or deny).
 * - Error messages never include the URL: webhook URLs (e.g. Slack's) embed
 *   their own secret.
 */
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

/** Parse and validate a webhook URL. Throws on anything but https / loopback http. */
export function assertSafeWebhookUrl(url: string): URL {
  let target: URL;
  try {
    target = new URL(url);
  } catch {
    throw new Error("Webhook URL is not a valid URL");
  }
  if (target.username !== "" || target.password !== "") {
    throw new Error("Webhook URL must not contain credentials");
  }
  if (target.protocol === "https:") return target;
  if (target.protocol === "http:" && LOOPBACK_HOSTS.has(target.hostname)) return target;
  throw new Error("Webhook URL must use https (plain http is only allowed for loopback)");
}

/** POST a JSON payload with the guards above. */
export async function postJsonWebhook(
  target: URL,
  payload: unknown,
  signal: AbortSignal,
  headers: Readonly<Record<string, string>> = {},
): Promise<void> {
  const response = await fetch(target, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(payload),
    signal,
    redirect: "error",
  });
  await response.body?.cancel();
  if (!response.ok) throw new Error(`Webhook responded with HTTP ${response.status}`);
}
