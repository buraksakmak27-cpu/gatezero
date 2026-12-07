import { createHash } from "node:crypto";
import { request } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { ApprovalStore, CONSOLE_CSP, CONSOLE_HTML, CONSOLE_SCRIPT, generateApprovalToken, startApprovalServer, type ApprovalServer } from "../../src/approval/index.js";
import { CircuitBreaker } from "../../src/limits/index.js";
import { requestInput } from "./helpers.js";

const servers: ApprovalServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

async function start() {
  const token = generateApprovalToken();
  const store = new ApprovalStore();
  const server = await startApprovalServer({ store, token, killSwitch: new CircuitBreaker({}) });
  servers.push(server);
  return { server, token, store };
}

/** Raw request with a custom Host header (fetch does not allow overriding it). */
function rawGet(port: number, path: string, host: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path, method: "GET", headers: { Host: host } }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on("error", reject);
    req.end();
  });
}

describe("GET / (operator console)", () => {
  it("serves self-contained HTML with strict security headers", async () => {
    const { server } = await start();
    const res = await fetch(`${server.url}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
    const csp = res.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|https?:|\*/);
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("cache-control")).toBe("no-store");
    const html = await res.text();
    expect(html).toBe(CONSOLE_HTML);
    expect(html).toMatch(/^<!DOCTYPE html>/);
  });

  it("does NOT contain the Bearer token (the operator pastes it)", async () => {
    const { server, token } = await start();
    const html = await (await fetch(`${server.url}/`)).text();
    expect(html).not.toContain(token);
    expect(html).toContain('type="password"');
  });

  it("CSP allows exactly the page's own inline script and style, by SHA-256 hash", () => {
    const sha = (text: string) => `'sha256-${createHash("sha256").update(text, "utf8").digest("base64")}'`;
    const script = /<script>([\s\S]*)<\/script>/.exec(CONSOLE_HTML)?.[1] ?? "";
    const style = /<style>([\s\S]*)<\/style>/.exec(CONSOLE_HTML)?.[1] ?? "";
    expect(script).toBe(CONSOLE_SCRIPT);
    expect(CONSOLE_CSP).toContain(`script-src ${sha(script)}`);
    expect(CONSOLE_CSP).toContain(`style-src ${sha(style)}`);
    expect(CONSOLE_HTML.match(/<script/g)).toHaveLength(1);
  });

  it("is XSS-proof by construction: no HTML-parsing sinks, no inline handlers, no external resources", () => {
    for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute(\"on", "javascript:"]) {
      expect(CONSOLE_SCRIPT).not.toContain(sink);
    }
    expect(CONSOLE_HTML).not.toMatch(/\son[a-z]+=/i); // no inline event handlers (CSP would block them anyway)
    expect(CONSOLE_HTML).not.toMatch(/\sstyle=/i); // no inline style attributes
    expect(CONSOLE_HTML).not.toMatch(/(src|href)=["']?(https?:)?\/\//i); // no external scripts, styles, fonts, images
    expect(CONSOLE_SCRIPT).toContain("textContent");
    // The token is only ever kept in sessionStorage and sent as a header.
    expect(CONSOLE_SCRIPT).toContain("sessionStorage");
    expect(CONSOLE_SCRIPT).not.toContain("localStorage");
    expect(CONSOLE_SCRIPT).not.toContain("document.cookie");
    expect(CONSOLE_SCRIPT).toContain('Authorization: "Bearer " + token');
    expect(CONSOLE_SCRIPT).toContain('credentials: "omit"');
  });

  it("polls the approvals and kill-switch endpoints every 1.5 s", () => {
    expect(CONSOLE_SCRIPT).toContain("POLL_MS = 1500");
    expect(CONSOLE_SCRIPT).toContain('api("/approvals/pending")');
    expect(CONSOLE_SCRIPT).toContain('api("/kill-switch")');
  });

  it("still enforces the Host check (DNS-rebinding guard) on the console", async () => {
    const { server } = await start();
    expect(await rawGet(server.port, "/", "evil.example")).toBe(421);
    expect(await rawGet(server.port, "/", `localhost:${server.port}`)).toBe(200);
  });

  it("API endpoints still require the Bearer token", async () => {
    const { server, token, store } = await start();
    store.createRequest(requestInput());
    for (const path of ["/approvals/pending", "/kill-switch"]) {
      expect((await fetch(`${server.url}${path}`)).status).toBe(401);
      expect((await fetch(`${server.url}${path}`, { headers: { Authorization: `Bearer ${token}` } })).status).toBe(200);
    }
    const trip = await fetch(`${server.url}/kill-switch/trip`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ reason: "x", actor: "y" }) });
    expect(trip.status).toBe(401);
    expect((await fetch(`${server.url}/favicon.ico`)).status).toBe(404);
  });

  it("only GET/HEAD serve the page; other methods need auth", async () => {
    const { server } = await start();
    expect((await fetch(`${server.url}/`, { method: "HEAD" })).status).toBe(200);
    expect((await fetch(`${server.url}/`, { method: "POST" })).status).toBe(401);
  });
});
