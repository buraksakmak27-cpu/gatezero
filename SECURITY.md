# Security Policy

GateZero is a security control: a flaw in it can let an AI agent do something a policy forbids. We take reports seriously and are grateful for them.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x | ✅ security fixes |
| < 0.3 | ❌ please upgrade |

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a security problem.**

Report it privately through GitHub Security Advisories:

**https://github.com/gatezero-hq/gatezero/security/advisories/new**

Please include:
- the GateZero version (`gatezero --version`), Node.js version and OS;
- the policy (minimised, with secrets removed) and the exact steps or a proof-of-concept;
- what you expected and what happened, e.g. a call that should be denied was forwarded, a secret reached the agent or a log, an approval was reused, or a tampered audit log verified;
- whether you want to be credited, and under what name.

Never include real credentials, tokens or personal data in a report.

## What happens next

| Step | Target |
|---|---|
| Acknowledgement of your report | within 3 business days |
| Initial assessment (validity, severity) | within 7 days |
| Fix or mitigation for critical / high severity issues | within 30 days |
| Fix for medium / low severity issues | next scheduled release, within 90 days |

We will keep you informed while we work on it. We coordinate the disclosure date with you, publish a GitHub Security Advisory (with a CVE where appropriate) together with the fixed release, and credit you unless you prefer otherwise. Please give us a reasonable chance to ship a fix before disclosing publicly.

## Scope

In scope is anything that breaks one of GateZero's security invariants:
- **Fail-open behaviour:** a call forwarded after an error, an invalid policy, an unwritable audit log or a missing decision.
- **Non-deterministic or bypassable policy evaluation.**
- **Credential exposure:** a secret reaching the agent, a tool result, an error message, a log or an approval prompt.
- **Approval binding flaws:** reuse, tool or argument substitution, or TTL bypass.
- **Audit-chain, signature, receipt, proof-bundle or compliance-bundle forgery** that the verifiers accept.
- **Bypasses** of taint isolation, schema / Agent Card pinning, budget reservation, delegation scope, process isolation or `gatezero-core/verify` (Proof-of-Possession, replay, revocation, SSRF guard).

Out of scope:
- Vulnerabilities in downstream MCP servers or peer agents themselves.
- Prompt injection that GateZero does not claim to detect. GateZero limits the *actions* that follow it.
- The documented limitations in [docs/security-model.md](docs/security-model.md).
- Issues that require an attacker who already controls the gateway host or its signing keys.
