/**
 * Control catalog for the compliance & cyber-insurance evidence pack.
 *
 * GateZero evidences TECHNICAL RUNTIME controls only: what its policy
 * enforces and what its cryptographic artifacts (hash-chained audit log,
 * signed receipts, reversals and claims) prove. It never claims a framework
 * certification, and it does not replace organizational, HR, physical or
 * vendor-management audits. Every control id below is GateZero's own mapping
 * of a framework requirement to runtime evidence; the mapping is a reading
 * aid for auditors, not an official crosswalk.
 */

export const COMPLIANCE_FRAMEWORK_IDS = ["aiuc-1", "dora", "soc2"] as const;
export type ComplianceFrameworkId = (typeof COMPLIANCE_FRAMEWORK_IDS)[number];

export const OUT_OF_SCOPE_NOTE =
  "GateZero evidences technical runtime controls of AI agent tool calls only (policy enforcement, credential handling, " +
  "tamper-evident logging, signed receipts). It is not a certification and does not replace organizational, HR, physical, " +
  "vendor-management or legal audits; controls outside the agent-to-tool boundary are out of scope.";

export interface ControlDefinition {
  readonly id: string;
  readonly title: string;
  /** What the control requires, in one sentence. */
  readonly objective: string;
}

export interface FrameworkDefinition {
  readonly id: ComplianceFrameworkId;
  readonly title: string;
  readonly controls: readonly ControlDefinition[];
}

export const COMPLIANCE_FRAMEWORKS: Readonly<Record<ComplianceFrameworkId, FrameworkDefinition>> = Object.freeze({
  "aiuc-1": {
    id: "aiuc-1",
    title: "AIUC-1 (AI Underwriting & Agent Risk Controls)",
    controls: [
      { id: "AIUC-1.1", title: "Prompt-Injection / Data-Flow Isolation", objective: "Untrusted content cannot steer privileged or egress tool calls (IFC taint tracking)." },
      { id: "AIUC-1.2", title: "Financial Exposure & Spend Envelopes", objective: "Agent spend is capped per call and per window in exact integer minor units, with liability caps." },
      { id: "AIUC-1.3", title: "Human-in-the-Loop Oversight", objective: "High-risk calls need a human approval bound to the tool and the SHA-256 of its canonical arguments." },
      { id: "AIUC-1.4", title: "Supply-Chain & Tool Integrity", objective: "Downstream tool definitions are pinned by SHA-256 and screened for hidden instructions." },
      { id: "AIUC-1.5", title: "Zero Standing Secrets & Credential Hygiene", objective: "Agents never hold long-lived secrets: scoped ephemeral tokens, an encrypted vault and redaction." },
      { id: "AIUC-1.6", title: "Reversible Accountability & Incident Remediation", objective: "Actions carry signed receipts, sealed rollback plans and verifiable remediation records." },
    ],
  },
  dora: {
    id: "dora",
    title: "EU DORA (Digital Operational Resilience Act, technical ICT controls)",
    controls: [
      { id: "DORA-Art6", title: "ICT Risk Management & Fail-Closed Access Control", objective: "Access is denied by default and every decision is bound to the hash of the policy in force." },
      { id: "DORA-Art9", title: "Protection & Prevention", objective: "Data-flow isolation, secret redaction, scoped ephemeral credentials and tool schema pinning." },
      { id: "DORA-Art10", title: "Detection", objective: "Tamper-evident, signed logging with drift, poisoning and taint anomaly events." },
      { id: "DORA-Art11", title: "Response & Recovery", objective: "Compensable rollback plans, exactly-once reversal and circuit breakers / kill-switch." },
      { id: "DORA-Art17", title: "ICT-Related Incident Classification & Reporting", objective: "Incidents are classified from verified logs and reported with offline-verifiable signed records." },
      { id: "DORA-Art28", title: "Third-Party ICT / Supply-Chain Risk", objective: "Third-party MCP servers are pinned by tool schema digest and screened for tool poisoning." },
    ],
  },
  soc2: {
    id: "soc2",
    title: "SOC 2 Trust Services Criteria (Security & Processing Integrity)",
    controls: [
      { id: "SOC2-CC6.1", title: "Logical Access Security", objective: "Fail-closed authorization, least-privilege rules and no standing secrets." },
      { id: "SOC2-CC6.6", title: "Boundary Protection", objective: "Untrusted-data boundary (IFC) and secret scrubbing before results reach the model." },
      { id: "SOC2-CC6.7", title: "Credential & Transmission Protection", objective: "Scoped OAuth 2.1 tokens, an AES-256-GCM vault and dynamic redaction of credentials." },
      { id: "SOC2-CC7.2", title: "System Monitoring & Tamper-Evident Logging", objective: "A verified SHA-256 hash-chained audit log with Ed25519 signatures." },
      { id: "SOC2-CC7.3", title: "Anomaly / Incident Evaluation", objective: "Blocked attacks and anomalies are recorded by code and incidents are evidenced by signed claims." },
      { id: "SOC2-CC8.1", title: "Change Management", objective: "The policy is bound by its SHA-256 digest and tool definitions by SHA-256 pins." },
    ],
  },
});

/** Parse `all` or a comma-separated list (`aiuc-1,dora,soc2`). Throws on an unknown id. */
export function parseFrameworkList(spec: string): ComplianceFrameworkId[] {
  const parts = spec
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
  if (parts.length === 0) throw new Error("no framework given (use all or aiuc-1,dora,soc2)");
  if (parts.includes("all")) return [...COMPLIANCE_FRAMEWORK_IDS];
  const out: ComplianceFrameworkId[] = [];
  for (const p of parts) {
    const id = COMPLIANCE_FRAMEWORK_IDS.find((f) => f === p);
    if (id === undefined) throw new Error(`unknown framework "${p.slice(0, 32)}" (expected all, ${COMPLIANCE_FRAMEWORK_IDS.join(", ")})`);
    if (!out.includes(id)) out.push(id);
  }
  // Catalog order, so the bundle does not depend on how the list was typed.
  return COMPLIANCE_FRAMEWORK_IDS.filter((f) => out.includes(f));
}
