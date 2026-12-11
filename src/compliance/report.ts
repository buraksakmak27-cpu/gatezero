/**
 * Auditor-ready Markdown rendering of a compliance bundle. Derived entirely
 * from the (signed) bundle, so it never contains more than the bundle does:
 * counts, hashes and policy identifiers, never arguments or secrets.
 */
import type { ComplianceBundle } from "./bundle.js";
import type { EvidenceValue } from "./evaluator.js";

const STATUS_LABEL = { evidenced: "✅ evidenced", partial: "⚠️ partial", not_configured: "❌ not configured" } as const;

/** Escape text for a Markdown table cell (no injection of pipes, HTML tags, code spans or line breaks). */
function cell(text: string): string {
  return text
    .replace(/[\r\n]+/g, " ")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'");
}

function formatValue(v: EvidenceValue): string {
  if (v === null) return "n/a";
  if (Array.isArray(v)) return v.length === 0 ? "none" : v.join(", ");
  if (typeof v === "object") {
    const entries = Object.entries(v);
    return entries.length === 0 ? "none" : entries.map(([k, n]) => `${k}=${n}`).join(", ");
  }
  return String(v);
}

export function formatComplianceMarkdown(bundle: ComplianceBundle): string {
  const out: string[] = [];
  const line = (s = ""): number => out.push(s);
  const signed = bundle.signature !== null;

  line(`# GateZero Compliance & Cyber-Insurance Evidence Pack`);
  line();
  line(`Policy **${cell(bundle.policyName)}**, generated ${bundle.generatedAt} by gatezero-core ${cell(bundle.generator.version)} (\`${bundle.schema}\`).`);
  line();
  line(`> **Scope.** ${bundle.out_of_scope_note}`);
  line();
  line(`## Executive summary`);
  line();
  line(`| Framework | Evidenced | Partial | Not configured | Total |`);
  line(`|---|---:|---:|---:|---:|`);
  for (const r of bundle.results) {
    const t = bundle.readiness.perFramework[r.framework];
    if (t !== undefined) line(`| ${cell(r.title)} | ${t.evidenced} | ${t.partial} | ${t.not_configured} | ${t.total} |`);
  }
  const o = bundle.readiness.overall;
  line(`| **All selected** | **${o.evidenced}** | **${o.partial}** | **${o.not_configured}** | **${o.total}** |`);
  line();
  const auditLine = !bundle.audit.provided
    ? "❌ no audit log supplied"
    : bundle.audit.chainValid
      ? `✅ hash chain verified (${bundle.audit.entryCount} entries, signatures: ${bundle.audit.signatureStatus ?? "n/a"})`
      : `❌ FAILED verification at line ${bundle.audit.failedLine ?? "?"} (${bundle.audit.entryCount} entries before the failure; ${bundle.audit.signatureStatus === "invalid" ? "signature" : "hash chain"} broken)`;
  line(`- **Audit log:** ${auditLine}`);
  line(`- **Time range:** ${bundle.timeRange !== null ? `${bundle.timeRange.from} – ${bundle.timeRange.to}` : "n/a"}`);
  const rec = bundle.records;
  line(
    `- **Signed records:** ${
      rec.provided
        ? `${rec.signedReceiptsCount} action receipt(s), ${rec.reversalsCount} reversal(s), ${rec.claimsCount} remediation claim(s) verified; ${rec.unverifiedRecords} unverified, ${rec.invalidRecords} invalid of ${rec.filesScanned} file(s)`
        : "none supplied"
    }`,
  );
  line(`- **Bundle:** ${signed ? `Ed25519-signed by key \`${bundle.keyId ?? "?"}\`` : "⚠️ UNSIGNED (integrity digest only; pass --key to sign)"}`);
  line();
  line(`Status meaning: **evidenced** = configured and backed by the policy hash and, for runtime controls, a verified audit log; **partial** = configured with gaps; **not configured** = no technical control in place. No status is a certification.`);
  line();
  line(`## Cryptographic integrity`);
  line();
  line(`| Item | Value |`);
  line(`|---|---|`);
  line(`| policyHash (SHA-256 of policy bytes) | \`${bundle.policyHash}\` |`);
  line(`| auditHeadHash (last verified entry) | ${bundle.auditHeadHash !== null ? `\`${bundle.auditHeadHash}\`` : "n/a"} |`);
  line(`| auditKeyId | ${bundle.audit.keyId !== null ? `\`${bundle.audit.keyId}\`` : "n/a"} |`);
  line(`| bundleDigest (SHA-256 of canonical payload) | \`${bundle.bundleDigest}\` |`);
  line(`| bundle signing keyId | ${bundle.keyId !== null ? `\`${bundle.keyId}\`` : "unsigned"} |`);
  line();
  line(`Verify offline: \`gatezero compliance verify <bundle.json> --public-key <pub.pem>\`.`);

  for (const r of bundle.results) {
    line();
    line(`## ${cell(r.title)}`);
    line();
    line(`| Control | Status | Key evidence | Gaps |`);
    line(`|---|---|---|---|`);
    for (const c of r.controls) {
      const evidence = Object.entries(c.evidence)
        .map(([k, v]) => `${k}: ${formatValue(v)}`)
        .join("; ");
      const gaps = c.gaps.length === 0 ? "—" : c.gaps.map((g) => `• ${g}`).join("<br>");
      line(`| **${cell(c.id)}** ${cell(c.title)} | ${STATUS_LABEL[c.status]} | ${cell(evidence)} | ${gaps === "—" ? gaps : cell(gaps).replace(/&lt;br&gt;/g, "<br>")} |`);
    }
  }

  const gaps = bundle.results.flatMap((r) => r.controls.flatMap((c) => c.gaps.map((g) => `- **${cell(c.id)}**: ${cell(g)}`)));
  line();
  line(`## Remediation plan`);
  line();
  if (gaps.length === 0) line(`No technical gaps found for the selected frameworks.`);
  else for (const g of gaps) line(g);
  line();
  line(`## Out of scope`);
  line();
  line(bundle.out_of_scope_note);
  line();
  return out.join("\n");
}
