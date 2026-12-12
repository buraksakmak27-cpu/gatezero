# GateZero documentation

[← GateZero README](../README.md)

**Start here**
- [Getting started](getting-started.md): 60-second demo, wiring GateZero into Claude Desktop / Cursor, starter policies
- [Architecture](architecture.md): what GateZero guarantees and where it sits
- [CLI reference](cli.md): every command and option
- [Security model, known limits and roadmap](security-model.md)
- [MCP attack benchmark report](mcp-attack-report.md)

**Find and fix risk**
- [Local scanner (`gatezero scan`)](scan.md)
- [Draft policy generator (`gatezero learn`)](learn.md)
- [Tool schema pinning & rug-pull protection](schema-pinning.md)

**Control what agents do**
- [Prompt-injection isolation (information flow control)](ifc.md)
- [Human approvals: web console, Slack, CLI](approvals.md)
- [Spend mandates & budget envelopes](budget.md)
- [Delegation chains, circuit breaker and kill-switch](delegation-and-limits.md)
- [Zero standing secrets: OAuth 2.1 token broker & vault](broker.md)
- [Local STDIO process isolation](isolation.md)
- [Agent-to-Agent (A2A) protocol gateway](a2a.md)
- [Streamable HTTP (front end and remote servers)](http.md)

**Prove what happened**
- [Signed audit logs, proof bundles and action receipts](audit-and-receipts.md)
- [Accountability & reversibility (rollback, remediation claims)](accountability.md)
- [Counterparty verification (`gatezero-core/verify`)](verify.md)
- [Compliance evidence pack (AIUC-1, EU DORA, SOC 2)](compliance.md)
