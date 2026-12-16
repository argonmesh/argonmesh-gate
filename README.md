# ArgonMesh Gate (`argonmesh-gate` · `v1.4.0`)

[![ArgonMesh Gate](https://img.shields.io/badge/ArgonMesh_Gate-v1.4.0_IQ_150%2F150_Hybrid_PQC-10b981?style=flat-square)](https://argonmesh.com/?scan=https%3A%2F%2Fargonmesh.com%2F.well-known%2Fagent-card.json)
[![PyPI](https://img.shields.io/pypi/v/argonmesh-gate?style=flat-square&color=0ea5e9)](https://pypi.org/project/argonmesh-gate/)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8?style=flat-square)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B_Zero--Deps-0ea5e9?style=flat-square)](pyproject.toml)

**ArgonMesh Gate (`v1.4.0`)** is a zero-dependency Python 3.10+ CLI, library, `pre-commit` hook, and composite GitHub Action that audits **Agent-to-Agent (`A2A v1.0.1`)** `/.well-known/agent-card.json` discovery documents, **`mcp.json` / VS Code JSONC** configurations, and **B2A2A2C signed fulfillment receipts & quote locks** (`argonmesh.fulfillment-receipt/1`, `argonmesh.quote-lock/1`) in clean-room CI (`0` third-party packages, `0` telemetry) or over DNS-pinned, SSRF-confined public HTTPS.

## Quick Drop-In: `pre-commit` (5 Lines) & GitHub Action PR Summary

**1. Local `pre-commit` Hook (`.pre-commit-config.yaml` — zero dependencies):**

```yaml
repos:
  - repo: https://github.com/argonmesh/argonmesh-gate
    rev: v1.4.0
    hooks:
      - id: argonmesh-gate-auto # or `argonmesh-gate-mcp` for staged *mcp*.json files
```

**2. GitHub Action Auto-Scan + `$GITHUB_STEP_SUMMARY` PR Security Table (`.github/workflows/argonmesh-gate.yml`):**

```yaml
on: [push, pull_request]
jobs:
  argonmesh-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: argonmesh/argonmesh-gate@v1
```

Auto-discovers `.well-known/agent-card.json`, `agent-card.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and `mcp.json`, blocks leaked secrets / unpinned packages / SSRF / forged JWS signatures, and renders a Markdown Security Summary table (`Verified A+` .. `Advisory` + remediation steps) directly into `$GITHUB_STEP_SUMMARY` on every PR.

- **Web Console & Live Edge Scanner:** https://argonmesh.com/#workbench
- **5-Second Browser `mcp.json` Auditor (Zero Server Upload):** https://argonmesh.com/index/#mcp-auditor
- **Global MCP & A2A Security Index (Open Rubric v2.0.0):** https://argonmesh.com/index/
- **Verified A2A & MCP Exchange:** https://argonmesh.com/exchange/
- **Open Deterministic Scoring Rubric (`0` Pay-to-Score):** [RUBRIC.md](RUBRIC.md)
- **Standalone CWE-347 Adversarial JWS Test Vector Pack:** [`vectors/cwe347_adversarial_jws_vectors.json`](vectors/cwe347_adversarial_jws_vectors.json)
- **Companion Full MCP Tool & Config Guard (`pip install argonmesh-mcp-guard` · `v1.0.0` live on PyPI):** https://github.com/khoap1220-hue/mcp-tool-guard

---

## What It Verifies (8 Dimensions · `IQ 0..150`)

1. **`D1` Discovery & Schema Completeness:** Required A2A discovery fields (`name`, `description`, `skills[*].id/name`).
2. **`D2` Public-HTTPS, DNS-Pinning & SSRF Confinement:** Rejects `http://`, `localhost`, RFC1918 private networks, CGNAT (`100.64.0.0/10`), obfuscated hex/octal/integer IPv4 (`0xa9.0xfe.0xa9.0xfe`, `0177.0.0.1`), IPv4-mapped IPv6, cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), unsafe redirect hops, and `strict_v1` `provider.url` issuer mismatches while supporting authoritative multi-origin AgentCard deployments.
3. **`D3` Tool-Poisoning & Trojan-Source Defense:** Linear `O(N)` prose scan across all AgentCard fields (including unprotected JWS headers) for prompt-override directives, injected `<system>` / `<important>` / `<tool_call>` tags, and Unicode bidi control characters (`U+202A..U+202E`, `U+2066..U+2069`).
4. **`D4` Secret Leak DLP:** Blocks accidentally embedded API tokens (`sk-...`, `ghp_...`, `AKIA...`, PEM private keys) in AgentCard prose and unprotected JWS headers without false-positiving on base64url post-quantum signature blobs.
5. **`D5` Classical RFC 8785 JCS Signature Verification (`RFC 8032`):** Performs full pure-Python cryptographic verification of detached RFC 8785 JSON Canonicalization Scheme (`JCS`) `EdDSA` (`Ed25519` 64-byte) signatures against JWKS (fail-closed `CWE-347` protection; rejects forged bytes, `alg: none`, `b64: false`, signature floods `>16`, and protected/unprotected `jwk`/`jku`/`x5u`/`x5c` header injection).
6. **`D6` Hybrid Post-Quantum Attestation (`NIST FIPS 205`):** Performs full pure-Python cryptographic verification of `SLH-DSA-SHA2-128f` (`17,088`-byte signature, ~`21.8 ms` stdlib verification) hybrid JWS envelopes against JWKS `AKP` keys (`0` third-party dependencies, `0` byte-length-only bypasses).
7. **`D7` Protocol Capabilities & Input Modes:** Checks explicit `capabilities`, `defaultInputModes`, and `supportedInterfaces`.
8. **`D8` JWKS Key-ID (`kid`) & Algorithm Cross-Binding:** Verifies every detached signature `kid` and `alg` against `/.well-known/jwks.json` (bounded to `<= 32` keys).

---

## Advanced GitHub Action Usage (`uses: argonmesh/argonmesh-gate@v1`)

Explicitly target an AgentCard or probe a live production domain post-deploy and upload **SARIF 2.1.0** findings straight to the **GitHub Security → Code Scanning** tab (while also emitting `$GITHUB_STEP_SUMMARY`):

```yaml
      - uses: argonmesh/argonmesh-gate@v1
        continue-on-error: true
        with:
          target: https://argonmesh.com/.well-known/agent-card.json
          strict-v1: "true"
          min-iq: "120"
          sarif-file: argonmesh-gate.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: argonmesh-gate.sarif
```

---

## Local CLI Usage

```bash
# 0. Install v1.4.0 from PyPI (0 external dependencies)
pip install argonmesh-gate

# 1. Zero-config repository auto-scan (discovers agent-card.json + .cursor/.vscode/mcp.json)
argonmesh-gate scan-repo
# or shorthand:
argonmesh-gate --auto --step-summary security-summary.md

# 2. Offline clean-room A2A AgentCard audit (0 network calls, 1 MiB bounded)
argonmesh-gate audit .well-known/agent-card.json --jwks .well-known/jwks.json --strict-v1

# 3. Offline MCP config audit (JSON & VS Code JSONC, SARIF 2.1.0 + auto-hardened output)
argonmesh-gate audit-mcp .cursor/mcp.json --sarif-file mcp-audit.sarif --harden-out mcp.hardened.json

# 4. Live DNS-pinned SSRF-confined HTTPS probe + JSON or Markdown badge output
argonmesh-gate probe argonmesh.com --strict-v1 --format markdown

# 5. B2A2A2C Signed Fulfillment Receipts & Quote Locks (RFC 8785 JCS + RFC 8032 Ed25519, 0 deps)
argonmesh-gate keygen --kid seller-2026-ed25519 --private-out seller.key.json --jwks-out seller.jwks.json
argonmesh-gate sign-quote --key seller.key.json --out quote.json \
  --quote-id qt-001 --seller-id did:web:seller.example --buyer-id did:web:buyer.example \
  --sku api-audit-v1 --quantity 1 --unit-price-minor 20000 --currency USDC --network eip155:8453 --ttl-seconds 60
argonmesh-gate verify-quote quote.json --jwks seller.jwks.json --max-total-minor 50000

argonmesh-gate sign-receipt --key seller.key.json --out receipt.json \
  --receipt-id rc-001 --seller-id did:web:seller.example --buyer-id did:web:buyer.example \
  --payment-ref 0xabc123 --network eip155:8453 --asset USDC --amount-minor 20000 \
  --payload-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 --status fulfilled
argonmesh-gate verify-receipt receipt.json --jwks seller.jwks.json \
  --expected-payload-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

# 6. Run unit test suite (CWE-347 JWS pack, 45+ MCP corpus, receipts/quote-lock & scan-repo tests)
python -B -m pytest -q
```

### Signed Commerce Artifacts (`v1.4.0` · Non-Custodial)

- **`argonmesh.fulfillment-receipt/1`**: Detached RFC 8785 JCS + RFC 8032 Ed25519 proof binding seller, buyer, `payment_ref`, integer minor-unit amount (`SPEC_CLASS_09`, no floats), and `payload_sha256` delivery digest. Rejects `jwk`/`jku`/`x5u`/`x5c` header injection and `alg != EdDSA`.
- **`argonmesh.quote-lock/1`**: Signed integer price lock with `expires_at` TTL enforcement and optional `--max-total-minor` buyer budget verification.
- Designed to compose independently with [`argonmesh-proxy`](https://github.com/argonmesh/argonmesh-proxy) (runtime mandate firewall) and [`a2a-live-node`](https://github.com/khoap1220-hue/a2a-live-node) (behavioral trust notary).

---

## License

MIT © [ArgonMesh](https://argonmesh.com) · Principal Architect: [Khoa Phan](https://khoaphan.dev)
