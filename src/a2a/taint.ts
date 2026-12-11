/**
 * Cross-hop taint propagation: `X-GateZero-Taint`.
 *
 * Outbound A2A requests carry a compact Ed25519-signed statement of the
 * calling session's integrity, so a GateZero-aware peer can keep enforcing
 * IFC across agents (a task from a tainted session stays tainted on the next
 * hop). Format: `v1.<base64url(canonical JSON)>.<base64url(signature)>`,
 * signed over a domain-separated message. Contains labels and counts only:
 * never data, arguments or tool results.
 */
import { sign, verify } from "node:crypto";
import { z } from "zod";
import { KEY_ID_PATTERN, loadPublicKey, type PublicVerificationKey, type SigningKey } from "../audit/signing.js";
import { SessionIntegritySchema, TaintLabelSchema, type IntegritySnapshot } from "../ifc/session.js";
import { canonicalJson } from "../utils/canonical.js";

export const TAINT_HEADER = "X-GateZero-Taint";
export const RECEIPT_HEADER = "X-GateZero-Receipt";
const DOMAIN = "gatezero-a2a-taint-v1\n";
const MAX_HEADER_LENGTH = 4096;

export const TaintStatementSchema = z.strictObject({
  v: z.literal(1),
  integrity: SessionIntegritySchema,
  labels: z.array(TaintLabelSchema).max(16),
  sources: z.number().int().min(0).max(1000),
  peer: z.string().min(1).max(64),
  requestId: z.string().min(1).max(64),
  iat: z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/),
  keyId: z.string().regex(KEY_ID_PATTERN),
});
export type TaintStatement = z.infer<typeof TaintStatementSchema>;

const message = (payloadB64: string): Buffer => Buffer.from(`${DOMAIN}${payloadB64}`, "utf8");

/** Build a signed taint header for one outbound task. */
export function createTaintHeader(snapshot: IntegritySnapshot, input: { peer: string; requestId: string; now: Date }, signer: SigningKey): string {
  const labels = [...new Set(snapshot.taintSources.flatMap((s) => s.labels))].sort().slice(0, 16);
  const statement = TaintStatementSchema.parse({
    v: 1,
    integrity: snapshot.integrity,
    labels,
    sources: snapshot.taintSources.length,
    peer: input.peer,
    requestId: input.requestId,
    iat: input.now.toISOString(),
    keyId: signer.keyId,
  });
  const payload = Buffer.from(canonicalJson(statement), "utf8").toString("base64url");
  return `v1.${payload}.${sign(null, message(payload), signer.privateKey).toString("base64url")}`;
}

export type TaintHeaderResult = { readonly ok: true; readonly statement: TaintStatement } | { readonly ok: false; readonly reason: string };

/**
 * Verify an inbound taint header against a trusted key. Never throws.
 * A receiver should treat a missing or invalid header from a GateZero-aware
 * peer as UNTRUSTED (fail-closed).
 */
export function verifyTaintHeader(header: unknown, key: string | PublicVerificationKey, options: { readonly now?: Date; readonly maxAgeMs?: number } = {}): TaintHeaderResult {
  try {
    if (typeof header !== "string" || header.length > MAX_HEADER_LENGTH) return { ok: false, reason: "missing or oversized header" };
    const [version, payload, signature, ...rest] = header.split(".");
    if (version !== "v1" || payload === undefined || signature === undefined || rest.length > 0) return { ok: false, reason: "malformed header" };
    const pub = typeof key === "string" ? loadPublicKey(key) : key;
    const sig = Buffer.from(signature, "base64url");
    if (sig.length !== 64 || sig.toString("base64url") !== signature || !verify(null, message(payload), pub.publicKey, sig)) return { ok: false, reason: "invalid signature" };
    const parsed = TaintStatementSchema.safeParse(JSON.parse(Buffer.from(payload, "base64url").toString("utf8")));
    if (!parsed.success) return { ok: false, reason: "invalid statement" };
    if (parsed.data.keyId !== pub.keyId) return { ok: false, reason: "signed by another key" };
    const age = (options.now ?? new Date()).getTime() - Date.parse(parsed.data.iat);
    if (age > (options.maxAgeMs ?? 5 * 60_000) || age < -60_000) return { ok: false, reason: "statement expired or from the future" };
    return { ok: true, statement: parsed.data };
  } catch {
    return { ok: false, reason: "header could not be verified" };
  }
}
