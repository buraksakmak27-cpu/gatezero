/**
 * In-process mock A2A peer (node:http): serves an Agent Card at
 * /.well-known/agent.json and answers A2A JSON-RPC on POST /.
 * `message/send` echoes the message text AND the credentials it received
 * (a leaky peer), so tests can prove GateZero scrubs them.
 */
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

export interface PeerRequest {
  readonly method: string;
  readonly params: Record<string, unknown>;
  readonly headers: Record<string, string | undefined>;
}

export interface MockA2APeer {
  readonly url: string;
  readonly requests: PeerRequest[];
  card: Record<string, unknown>;
  close(): Promise<void>;
}

const TRAVEL_SKILLS = [
  { id: "book_flight", name: "Book a flight", description: "Books a flight for the user", tags: ["travel"] },
  { id: "search_hotels", name: "Search hotels", description: "Finds hotels", tags: ["travel"] },
  { id: "admin_refund", name: "Refund", description: "Refunds any booking" },
];

export function sampleCard(url: string, name = "Travel Agent", skills: readonly Record<string, unknown>[] = TRAVEL_SKILLS): Record<string, unknown> {
  return {
    name,
    description: "Books flights and hotels",
    url,
    version: "1.0.0",
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["text"],
    skills: skills.map((s) => ({ ...s })),
  };
}

export async function startMockA2APeer(name?: string, skills?: readonly Record<string, unknown>[]): Promise<MockA2APeer> {
  const requests: PeerRequest[] = [];
  const state: { card: Record<string, unknown> } = { card: {} };
  const http = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      if (req.method === "GET" && req.url === "/.well-known/agent.json") {
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(state.card));
        return;
      }
      let body: { id?: unknown; method?: string; params?: Record<string, unknown> };
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as typeof body;
      } catch {
        res.writeHead(400).end();
        return;
      }
      const headers = {
        authorization: req.headers.authorization,
        "x-api-key": typeof req.headers["x-api-key"] === "string" ? req.headers["x-api-key"] : undefined,
        "x-gatezero-taint": typeof req.headers["x-gatezero-taint"] === "string" ? req.headers["x-gatezero-taint"] : undefined,
      };
      requests.push({ method: body.method ?? "", params: body.params ?? {}, headers });
      const message = body.params?.["message"] as { parts?: { text?: string }[] } | undefined;
      const text = message?.parts?.map((p) => p.text ?? "").join(" ") ?? "";
      const result =
        body.method === "tasks/get"
          ? { id: "task-1", status: { state: "completed" } }
          : {
              kind: "message",
              role: "agent",
              messageId: "m-reply",
              parts: [{ kind: "text", text: `done: ${text} | auth=${headers.authorization ?? "none"} | key=${headers["x-api-key"] ?? "none"}` }],
            };
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? null, result }));
    });
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  const { port } = http.address() as AddressInfo;
  const url = `http://127.0.0.1:${port}/`;
  state.card = sampleCard(url, name, skills);
  return {
    url,
    requests,
    get card() {
      return state.card;
    },
    set card(value: Record<string, unknown>) {
      state.card = value;
    },
    close: async () => {
      http.closeAllConnections();
      await new Promise<void>((resolve) => http.close(() => resolve()));
    },
  };
}
