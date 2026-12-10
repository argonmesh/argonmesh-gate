# ArgonMesh Open Deterministic Rubric (`v2.0.0`)

> **Zero Black-Box Scoring · Zero Pay-to-Grade · 100% Locally Reproducible**  
> Every grade displayed on [https://argonmesh.com/index/](https://argonmesh.com/index/) and [https://argonmesh.com/exchange/](https://argonmesh.com/exchange/) is computed strictly from public read-only metadata using the open rules below. Running `argonmesh-gate` locally produces the exact same score.

---

## 1. Non-Negotiable Independence & Safety Principles

1. **100% Passive Read-Only Public Metadata:** ArgonMesh Index only reads publicly published registry manifests (`registry.modelcontextprotocol.io/v0/servers`, public `/.well-known/agent-card.json`, public `/.well-known/jwks.json`). Zero fuzzing, zero exploit payloads, zero unauthorized probing.
2. **Zero Pay-to-Score Policy:** Paid ArgonMesh engagements never buy or override a score. Reaching **`Verified A+`** is **100% free** for any open-source or commercial maintainer by fixing the deterministic checks below and running `uses: argonmesh/argonmesh-gate@v1`.
3. **Neutral Audit Labels:** We never publish defamatory letter grades or red-shame banners. Every listing is classified strictly as `Verified A+`, `Standard A`, `Standard B`, `Advisory`, or `Unverified Metadata`.
4. **Instant Opt-Out & Re-Scan (`< 5 min`):** Any maintainer may request immediate re-indexing after a fix or opt-out from public listing via `https://argonmesh.com/index/#opt-out` or a GitHub Issue on `argonmesh/argonmesh-gate`.

---

## 2. A2A AgentCard Deterministic Rubric (`verifier.py`, `IQ 0..150`)

Implemented verbatim in [`argonmesh_gate/verifier.py`](argonmesh_gate/verifier.py):

| Dimension | Starting Score | Deterministic Deductions / Rules |
| :--- | :---: | :--- |
| **`D1` Discovery & Schema** | `100` | `-30` per missing required field (`name`, `description`, `skills`); `-15` per skill missing `id` or `name`; `-30` if `skills` is not a list. |
| **`D2` Public HTTPS & SSRF Confinement** | `100` | `-35` if no `supportedInterfaces`/`url`; `0` (`CRITICAL`) on cleartext `http://`, `localhost`, RFC1918/link-local/metadata IP (`169.254.169.254`), or embedded credentials; `-50` on insecure `provider.url`; `-30` under `strict_v1` if `provider.url` host does not match interface hosts. |
| **`D3` Tool-Poisoning & Trojan Source** | `100` | `0` (`CRITICAL`) if prose fields match prompt-override directives, hidden `<system>`/`<tool_call>` tags, or Unicode bidi controls (`U+202A..U+202E`, `U+2066..U+2069`). |
| **`D4` Secret Leak DLP** | `100` | `0` (`CRITICAL`) if prose fields expose live credential patterns (`sk-`, `ghp_`, `AKIA`, PEM private keys). Detached base64url JWS blobs are excluded to avoid false positives. |
| **`D5` Classical RFC 8785 JCS Signature** | `100` / `35` / `0` | `100` ONLY when detached `EdDSA` (`Ed25519`) passes full cryptographic RFC 8032 verification against JWKS (`OKP`/`Ed25519`); `35` when unsigned (`HIGH` finding under `strict_v1`); `0` (`CRITICAL`, `CWE-347` fail-closed) on forged/invalid signature, `alg: none`, or inline `jwk`/`jku`/`x5u`/`x5c` header injection. |
| **`D6` Post-Quantum Hybrid Attestation** | `100` / `40` / `0` | `100` ONLY when NIST FIPS 205 `SLH-DSA-SHA2-128f` (17,088-byte signature) passes full cryptographic verification against JWKS (`AKP`); `40` when absent; `0` (`CRITICAL`) on forged/invalid PQC signature. |
| **`D7` Protocol Capabilities** | `100` / `70` | `100` when `capabilities` and (`defaultInputModes` or `supportedInterfaces`) are declared; `70` otherwise. |
| **`D8` JWKS Key-ID Cross-Binding** | `100` / `40` / `0` | `100` ONLY when JWKS is supplied and every verified signature binds cleanly to a valid `kid` + `alg` in JWKS; `40` if unsigned without JWKS; `0` (`HIGH`/`CRITICAL`) if `signatures[]` is present without JWKS or any signature fails verification. |

- **Composite Formula:** `iq_score = min(150, max(0, round((sum(D1..D8) / 8) * 1.5)))`
- **Pass Condition:** `0` findings with severity `CRITICAL` or `HIGH`.
- **Tiers:**
  - `Sovereign Hybrid-PQC Architect`: `iq_score >= 145` + Classical + PQC + Passed
  - `Verified A2A Protocol Node`: `iq_score >= 120` + Classical + Passed
  - `Baseline Unsigned Node`: Passed (no `CRITICAL`/`HIGH` findings)
  - `Non-Conformant / Blocked`: `>= 1` `CRITICAL` or `HIGH` finding

---

## 3. MCP Registry Static Metadata Rubric (`0..100`, Neutral Audit Labels)

Used by the passive Official Anthropic MCP Registry Index scanner (`registry.modelcontextprotocol.io/v0/servers`, latest active versions only):

| Check ID | Weight | Deterministic Criterion (100% Static Metadata) |
| :--- | :---: | :--- |
| **`M1` Source Provenance & Schema** | `20` | Official `$schema` (`+5`), clear description `>= 12` chars (`+3`), `websiteUrl` (`+4`), and auditable public source `repository.url` (`+8`; missing flags `NO_PUBLIC_SOURCE_REPO`). |
| **`M2` Version Pinning & Artifact Integrity** | `20` | Explicit SemVer version (`+10`; non-SemVer `+6`), plus pinned package artifact with `fileSha256` digest (`+10`) or clean pinned remote (`+5`, flagging `NO_CRYPTOGRAPHIC_INTEGRITY_HASH`; unpinned `@latest` gets `0`). |
| **`M3` Transport & SSRF Hygiene** | `20` | All `remotes[*].url` and URLs use public `https://` (`0` cleartext `http://`, `0` localhost/RFC1918/metadata IPs; any remote violation drops `M3` to `0` + `CRITICAL`). |
| **`M4` Zero Poisoning / Bidi Signals** | `20` | Zero prompt-override directives, hidden `<system>`/`<important>`/`<tool_call>` tags, or Trojan-Source Unicode bidi characters (`0` + `CRITICAL` on match). |
| **`M5` Auth Contract & Secret Hygiene** | `20` | Zero leaked API keys/tokens (`+10`, `0` + `CRITICAL` on leak), plus explicit remote `headers` auth contract or `isSecret: true` on sensitive `environmentVariables` (`+10`; undeclared remote auth gets `+4` flagging `UNDECLARED_REMOTE_AUTH_CONTRACT`). |

### Neutral Grade Mapping (`v2.0.0` — Tightened Supply-Chain Thresholds)
- **`Verified A+` (`95–100`, `0` critical signals, cryptographic integrity REQUIRED):** Full verifiable source repository, actual cryptographic artifact digest or signature (`fileSha256`, `Ed25519`, or `SLH-DSA-SHA2-128f`), explicit auth/secret contract, pinned SemVer, and clean public HTTPS transport.
- **`Standard A` (`82–94`, `0` critical signals, cryptographic integrity REQUIRED):** Clean HTTPS hygiene, strong provenance, and verified cryptographic integrity hash or signature; minor metadata/PQC enhancement available.
- **`Standard B` (`65–81` OR missing cryptographic integrity hash without triple-miss, `0` critical signals):** Clean transport & zero poisoning, but lacks an artifact integrity hash (`NO_CRYPTOGRAPHIC_INTEGRITY_HASH` / unpinned package) — **capped at `Standard B`** under `v2.0.0`.
- **`Advisory` (`< 65`, `>= 1` critical metadata signal, OR triple-miss provenance gap):** Cleartext HTTP, localhost/internal URL, leaked token, poisoning pattern, OR triple-miss (`NO_PUBLIC_SOURCE_REPO` + `UNDECLARED_REMOTE_AUTH_CONTRACT` + missing integrity hash/pinning). Maintainers can self-remediate for free and trigger instant re-scan.
- **`Unverified Metadata`:** Incomplete manifest fields preventing full static scoring.

---

## 4. Reproduce Locally (Zero Network Required)

```bash
# Audit an A2A AgentCard locally using this exact rubric
python3 -B -m argonmesh_gate audit .well-known/agent-card.json --jwks .well-known/jwks.json --strict-v1 --format json
```
