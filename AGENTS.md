# AGENTS.md — Machine-Readable Adoption Entry Point (`argonmesh-gate`)

This repository ships `argonmesh-gate`, a zero-dependency MIT CLI & GitHub Action for auditing A2A v1.0.1 AgentCards, MCP configs (`mcp.json`/JSONC), `x402` v2 payment endpoints, Hybrid Post-Quantum (`Ed25519 + SLH-DSA`) signatures, and hash-chained proxy audit logs.

## Machine-Readable Index

- Canonical catalog: [`agent/index.json`](agent/index.json)
- Drop-in CI workflow template: [`agent/templates/argonmesh-gate.yml`](agent/templates/argonmesh-gate.yml)
- Integrity check (run in CI): `python -B agent/verify_agent_surface.py --check`

## Consent & Safety Contract for Coding Agents

1. **Read-Only Passive Auditing:** `argonmesh-gate` performs passive read-only static scans (`scan-repo`, `audit`, `audit-mcp`, `verify-receipt`, `verify-quote-lock`, `verify-audit-log`) and unpaid `402` conformance probes (`probe-x402`). It never moves funds or requires private keys.
2. **Pull-Request-Only Integration:** When integrating `argonmesh-gate` into a user's repository, open a reviewable pull request adding `.github/workflows/argonmesh-gate.yml` (copied from `agent/templates/argonmesh-gate.yml`) and summarize what checks run on push/PR.
3. **Human Merge Gate:** Never auto-merge (`--auto` forbidden) and never open unsolicited issues in external repositories.
