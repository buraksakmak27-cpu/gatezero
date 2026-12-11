/**
 * In-process mock OAuth 2.1 authorization server (node:http) for broker tests.
 *
 *   POST /token   client_credentials | RFC 8693 token exchange
 *   POST /revoke  RFC 7009
 *
 * Records every request (form fields + Authorization header) so tests can
 * prove what was (not) sent. Behaviour is adjustable per test via `behavior`.
 */
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

export interface OAuthRequest {
  readonly path: string;
  readonly form: Record<string, string>;
  readonly authorization: string | undefined;
}

export interface MockOAuthBehavior {
  /** expires_in to return (undefined = omit the field). */
  expiresIn?: number | undefined;
  /** `scope` to return; undefined echoes the requested scope; null omits the field. */
  grantScope?: string | null | undefined;
  /** HTTP status + OAuth error to fail with. */
  fail?: { status: number; error?: string } | undefined;
  /** Delay before answering (ms). */
  delayMs?: number;
  tokenType?: string;
  /** Return a non-JSON body. */
  garbage?: boolean;
}

export interface MockOAuthServer {
  readonly url: string;
  readonly tokenUrl: string;
  readonly revokeUrl: string;
  readonly requests: OAuthRequest[];
  /** Every access token issued, in order. */
  readonly issued: string[];
  readonly revoked: string[];
  behavior: MockOAuthBehavior;
  close(): Promise<void>;
}

export async function startMockOAuthServer(): Promise<MockOAuthServer> {
  const requests: OAuthRequest[] = [];
  const issued: string[] = [];
  const revoked: string[] = [];
  const state: { behavior: MockOAuthBehavior } = { behavior: { expiresIn: 3600 } };

  const http = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const form = Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString("utf8")));
      const path = req.url ?? "/";
      requests.push({ path, form, authorization: req.headers.authorization });
      const b = state.behavior;
      const reply = (): void => {
        if (path === "/revoke") {
          if (form["token"] !== undefined) revoked.push(form["token"]);
          res.writeHead(200).end();
          return;
        }
        if (path !== "/token" || req.method !== "POST") {
          res.writeHead(404).end();
          return;
        }
        if (b.garbage === true) {
          res.writeHead(200, { "Content-Type": "application/json" }).end("<html>not json</html>");
          return;
        }
        if (b.fail !== undefined) {
          res.writeHead(b.fail.status, { "Content-Type": "application/json" }).end(JSON.stringify({ error: b.fail.error ?? "server_error", error_description: "details that must not be relayed" }));
          return;
        }
        const token = `mock-at-${issued.length + 1}-${randomBytes(12).toString("hex")}`;
        issued.push(token);
        const scope = b.grantScope === undefined ? form["scope"] : b.grantScope;
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end(
          JSON.stringify({
            access_token: token,
            token_type: b.tokenType ?? "Bearer",
            ...(b.expiresIn !== undefined ? { expires_in: b.expiresIn } : {}),
            ...(scope !== null && scope !== undefined ? { scope } : {}),
            ...(form["grant_type"]?.includes("token-exchange") === true ? { issued_token_type: "urn:ietf:params:oauth:token-type:access_token" } : {}),
          }),
        );
      };
      if (b.delayMs !== undefined && b.delayMs > 0) setTimeout(reply, b.delayMs);
      else reply();
    });
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  const { port } = http.address() as AddressInfo;
  const url = `http://127.0.0.1:${port}`;
  return {
    url,
    tokenUrl: `${url}/token`,
    revokeUrl: `${url}/revoke`,
    requests,
    issued,
    revoked,
    get behavior() {
      return state.behavior;
    },
    set behavior(value: MockOAuthBehavior) {
      state.behavior = value;
    },
    close: async () => {
      http.closeAllConnections();
      await new Promise<void>((resolve) => http.close(() => resolve()));
    },
  };
}
