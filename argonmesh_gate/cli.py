"""CLI entrypoint for ArgonMesh Gate (`python -m argonmesh_gate`)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import pathlib
import sys
from typing import Any

from . import __version__
from .mcp_auditor import McpAuditReport, audit_mcp_config_text, strip_jsonc_comments_and_trailing_commas
from .receipts import (
    build_ed25519_jwk,
    compute_payload_sha256,
    create_fulfillment_receipt,
    create_quote_lock,
    verify_fulfillment_receipt,
    verify_quote_lock,
)
from .verifier import AuditFinding, AuditReport, audit_agent_card_dict, probe_live_agent_card
from .x402_prober import probe_x402_endpoint, verify_proxy_audit_log

MAX_LOCAL_FILE_BYTES = 1_048_576  # 1 MiB

AGENT_CARD_CANDIDATES: tuple[str, ...] = (
    ".well-known/agent-card.json",
    "agent-card.json",
)

MCP_CONFIG_CANDIDATES: tuple[str, ...] = (
    ".cursor/mcp.json",
    ".cursor/mcp.jsonc",
    ".vscode/mcp.json",
    ".vscode/mcp.jsonc",
    ".mcp.json",
    "mcp.json",
    "mcp.jsonc",
    "claude_desktop_config.json",
)

_REMEDIATION_BY_CODE: dict[str, str] = {
    "SECRET_LITERAL_IN_ENV": (
        "Replace hardcoded secrets with `${ENV_VAR}` placeholders or `op://` secret refs "
        "(or auto-fix via `argonmesh-gate audit-mcp <file> --harden-out mcp.hardened.json`)."
    ),
    "SECRET_LITERAL_IN_HEADERS": (
        "Move hardcoded auth headers to environment placeholders such as `Bearer ${API_TOKEN}`."
    ),
    "SECRET_LITERAL_IN_ARGS": (
        "Never pass API keys in CLI `args` (visible in process tables); inject via environment variables instead."
    ),
    "EMBEDDED_URL_CREDENTIALS": (
        "Strip `user:password@` credentials from remote MCP URLs and use an env-backed `Authorization` header."
    ),
    "UNPINNED_RUNTIME_RUNNER": (
        "Pin dynamic package runners (`npx`, `uvx`, `bunx`, `pnpm dlx`) to an exact SemVer or 40-char commit SHA "
        "(e.g. `pkg@1.2.3`, `pkg==1.2.3`, or `git+https://...#<40-hex-sha>`)."
    ),
    "SHELL_INTERPRETER_EXECUTION": (
        "Invoke the MCP runtime directly (`node`, `python`, `npx`, `uvx`, `docker`) without `sh -c` / `cmd /c` wrappers."
    ),
    "OVERPRIVILEGED_MOUNT_SCOPE": (
        "Scope filesystem/Docker mounts to a dedicated workspace folder (e.g. `./workspace-sandbox:/workspace:ro`); "
        "never mount `/`, `~/.ssh`, `~/.aws`, or `docker.sock`."
    ),
    "DANGEROUS_RUNTIME_FLAG": (
        "Remove host-privilege / sandbox-bypass flags (`--privileged`, `--network=host`, `--cap-add=SYS_ADMIN`, `--no-sandbox`)."
    ),
    "REMOTE_SSRF_CLOUD_METADATA": (
        "Block link-local / cloud IMDS (`169.254.169.254`, `fd00:ec2::254`); use a verified public `https://` MCP endpoint."
    ),
    "REMOTE_SSRF_PRIVATE_NETWORK": (
        "Replace RFC1918 / internal private-network MCP URLs with an authenticated public `https://` endpoint."
    ),
    "REMOTE_CLEARTEXT_HTTP": (
        "Upgrade remote MCP URL from cleartext `http://` to TLS-encrypted `https://`."
    ),
    "LOCAL_CLEARTEXT_HTTP": (
        "Prefer `stdio` transport or local TLS if crossing trust boundaries; cleartext `http://localhost` lacks encryption."
    ),
    "TOOL_POISONING_OR_BIDI_TROJAN": (
        "Remove hidden prompt-override instructions, `<system>`/`<important>` tags, and Unicode bidi control characters."
    ),
    "UNICODE_CONFUSABLE_HOMOGLYPH": (
        "Replace mixed-script Cyrillic/Greek homoglyph characters with pure ASCII identifiers."
    ),
    "SCORE_BELOW_MIN_THRESHOLD": (
        "Resolve the findings above or adjust `--min-score` after hardening."
    ),
    "IQ_BELOW_MIN_THRESHOLD": (
        "Add RFC 8785 JCS `EdDSA` / `SLH-DSA-SHA2-128f` signatures and resolve AgentCard findings to raise IQ score."
    ),
    "JWKS_REQUIRED_FOR_SIGNATURE_VERIFICATION": (
        "Supply `.well-known/jwks.json` (or `--jwks <path>`) matching every `kid` in `signatures[]`."
    ),
    "JWKS_KID_NOT_FOUND": (
        "Publish the signing public key (`kid` + matching `alg`) in `.well-known/jwks.json`."
    ),
    "JWS_ED25519_SIGNATURE_INVALID": (
        "Re-compute the detached RFC 8785 JCS canonical payload and re-sign with the matching Ed25519 key."
    ),
    "JWS_SLH_DSA_SIGNATURE_INVALID": (
        "Re-sign the canonical RFC 8785 JCS payload with the NIST FIPS 205 `SLH-DSA-SHA2-128f` key in JWKS."
    ),
    "JWS_FORBIDDEN_HEADER_PARAMETER": (
        "Remove inline `jwk`/`jku`/`x5u`/`x5c` parameters from JWS headers; bind keys strictly via `kid` + JWKS."
    ),
    "JWS_FORBIDDEN_ALG": (
        "Use `EdDSA` (Ed25519) and/or `SLH-DSA-SHA2-128f`; `alg: none` and unverified algorithms are rejected."
    ),
    "A2A_ISSUER_DOMAIN_MISMATCH": (
        "Align `provider.url` origin with `supportedInterfaces[*].url` or host the card at the authoritative origin."
    ),
    "CONFIG_PARSE_ERROR": (
        "Fix JSON/JSONC syntax and ensure MCP configs declare a top-level `mcpServers` or `servers` object."
    ),
}


@dataclass(frozen=True)
class _SummaryEntry:
    target: str
    kind: str  # "A2A AgentCard" | "MCP Config"
    passed: bool
    score_display: str
    rubric_grade: str  # "Verified A+" | "Standard A" | "Standard B" | "Advisory"
    detail_tier: str
    findings: tuple[AuditFinding, ...]


def _read_local_text_bounded(path: pathlib.Path, max_bytes: int = MAX_LOCAL_FILE_BYTES) -> str:
    st = path.stat()
    if st.st_size > max_bytes:
        raise ValueError(f"File '{path}' ({st.st_size} bytes) exceeds {max_bytes}-byte (1 MiB) safety limit")
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"File '{path}' exceeds {max_bytes}-byte (1 MiB) safety limit")
    return raw.decode("utf-8")


def _md_cell(value: str) -> str:
    """Sanitize untrusted text for safe inline rendering inside a GitHub Markdown table cell."""
    cleaned = value.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    cleaned = "".join(ch for ch in cleaned if ch >= " " or ch == "\t")
    return cleaned.replace("|", "\\|").strip()


def remediation_hint_for_code(code: str) -> str:
    if code in _REMEDIATION_BY_CODE:
        return _REMEDIATION_BY_CODE[code]
    if code.startswith("DLP_SECRET_"):
        return "Remove leaked credential literal from AgentCard prose/headers and rotate the exposed key immediately."
    if code.startswith("DLP_"):
        return "Strip prompt-override directives, hidden system tags, and Trojan-Source bidi characters from prose."
    if code.startswith(("A2A_", "SSRF_")) or "HTTPS" in code:
        return "Ensure all AgentCard `provider.url` and `supportedInterfaces[*].url` endpoints use public `https://`."
    if code.startswith(("JWS_", "JWKS_")):
        return "Verify detached RFC 8785 JCS signatures and JWKS `kid`/`alg` bindings (`EdDSA` + `SLH-DSA-SHA2-128f`)."
    return "Review finding against the open deterministic rubric (`RUBRIC.md`) and re-run `argonmesh-gate scan-repo`."


def _classify_a2a_rubric_grade(report: AuditReport) -> str:
    crit_n = sum(1 for f in report.findings if f.severity == "CRITICAL")
    if report.passed and report.iq_score >= 145 and report.classical_alg and report.pqc_alg:
        return "Verified A+"
    if report.passed and report.iq_score >= 120 and report.classical_alg:
        return "Standard A"
    if report.passed and crit_n == 0:
        return "Standard B"
    return "Advisory"


def _classify_mcp_rubric_grade(report: McpAuditReport) -> str:
    crit_n = sum(1 for f in report.findings if f.severity == "CRITICAL")
    high_n = sum(1 for f in report.findings if f.severity == "HIGH")
    med_n = sum(1 for f in report.findings if f.severity == "MEDIUM")
    if report.passed and report.score >= 95 and crit_n == 0 and high_n == 0 and med_n == 0:
        return "Verified A+"
    if report.passed and report.score >= 85 and crit_n == 0 and high_n == 0:
        return "Standard A"
    if crit_n == 0 and report.score >= 65:
        return "Standard B"
    return "Advisory"


def _summary_entry_from_a2a(report: AuditReport) -> _SummaryEntry:
    return _SummaryEntry(
        target=report.target,
        kind="A2A AgentCard",
        passed=report.passed,
        score_display=f"IQ {report.iq_score}/150",
        rubric_grade=_classify_a2a_rubric_grade(report),
        detail_tier=report.tier,
        findings=tuple(report.findings),
    )


def _summary_entry_from_mcp(report: McpAuditReport) -> _SummaryEntry:
    return _SummaryEntry(
        target=report.target,
        kind="MCP Config",
        passed=report.passed,
        score_display=f"{report.score}/100",
        rubric_grade=_classify_mcp_rubric_grade(report),
        detail_tier=report.grade,
        findings=tuple(report.findings),
    )


def render_step_summary_markdown(
    entries: list[_SummaryEntry],
    *,
    overall_passed: bool | None = None,
    empty_note: str = "",
) -> str:
    """Render concise GitHub Actions `$GITHUB_STEP_SUMMARY` Markdown security table with remediation guidance."""
    passed = (all(e.passed for e in entries) if overall_passed is None else overall_passed)
    verdict_label = "PASS" if passed else "BLOCKED"

    lines: list[str] = [
        f"### ArgonMesh Gate Security Summary (`v{__version__}`) — **{verdict_label}**",
        "",
    ]

    if not entries:
        note = empty_note or (
            "No A2A AgentCard (`.well-known/agent-card.json`, `agent-card.json`) or MCP configuration "
            "(`.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`) files discovered in workspace."
        )
        lines.append(f"> {_md_cell(note)}")
        return "\n".join(lines)

    lines.extend(
        [
            "| Target | Type | Verdict | Score | Grade | Blocked Issues |",
            "| :--- | :--- | :---: | :---: | :--- | :---: |",
        ]
    )

    total_blocked = 0
    all_findings: list[tuple[str, AuditFinding]] = []
    for entry in entries:
        crit_n = sum(1 for f in entry.findings if f.severity == "CRITICAL")
        high_n = sum(1 for f in entry.findings if f.severity == "HIGH")
        blocked_n = crit_n + high_n
        total_blocked += blocked_n
        row_verdict = "**PASS**" if entry.passed else "**BLOCKED**"
        if blocked_n > 0:
            parts = []
            if crit_n:
                parts.append(f"{crit_n} CRITICAL")
            if high_n:
                parts.append(f"{high_n} HIGH")
            blocked_cell = f"`{blocked_n}` ({', '.join(parts)})"
        elif not entry.passed:
            blocked_cell = "`1` (threshold)"
        else:
            blocked_cell = "`0`"

        grade_cell = f"**{_md_cell(entry.rubric_grade)}**"
        if entry.detail_tier and entry.detail_tier != entry.rubric_grade:
            grade_cell += f" (`{_md_cell(entry.detail_tier)}`)"

        lines.append(
            f"| `{_md_cell(entry.target)}` | {_md_cell(entry.kind)} | {row_verdict} "
            f"| `{_md_cell(entry.score_display)}` | {grade_cell} | {blocked_cell} |"
        )
        for f in entry.findings:
            all_findings.append((entry.target, f))

    lines.append("")
    if not all_findings:
        lines.append(
            f"> **0 security findings** across `{len(entries)}` audited target(s). "
            "Open deterministic rubric: [RUBRIC.md](https://github.com/argonmesh/argonmesh-gate/blob/main/RUBRIC.md)."
        )
    else:
        lines.extend(
            [
                f"#### Findings & Remediation (`{total_blocked}` blocking · `{len(all_findings)}` total)",
                "",
                "| Target | Severity | Rule | Field | Issue & How to Fix |",
                "| :--- | :---: | :--- | :--- | :--- |",
            ]
        )
        for target, f in all_findings:
            fix = remediation_hint_for_code(f.code)
            detail = f"{_md_cell(f.message)} **Fix:** {_md_cell(fix)}"
            lines.append(
                f"| `{_md_cell(target)}` | `{_md_cell(f.severity)}` | `{_md_cell(f.code)}` "
                f"| `{_md_cell(f.field)}` | {detail} |"
            )

    return "\n".join(lines)


def _emit_step_summary(
    entries: list[_SummaryEntry],
    *,
    explicit_path: str = "",
    overall_passed: bool | None = None,
    empty_note: str = "",
) -> None:
    env_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not explicit_path and not env_path:
        return

    md = render_step_summary_markdown(entries, overall_passed=overall_passed, empty_note=empty_note)
    written_resolved: set[pathlib.Path] = set()

    if explicit_path:
        out_p = pathlib.Path(explicit_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md + "\n", encoding="utf-8")
        try:
            written_resolved.add(out_p.resolve())
        except OSError:
            pass

    if env_path:
        env_p = pathlib.Path(env_path)
        try:
            if env_p.resolve() in written_resolved:
                return
        except OSError:
            pass
        try:
            env_p.parent.mkdir(parents=True, exist_ok=True)
            needs_sep = env_p.exists() and env_p.stat().st_size > 0
            with env_p.open("a", encoding="utf-8") as fh:
                if needs_sep:
                    fh.write("\n")
                fh.write(md + "\n")
        except OSError as exc:
            print(f"[ArgonMesh Gate] WARNING: Could not append GITHUB_STEP_SUMMARY ('{env_p}'): {exc}", file=sys.stderr)


def _render_multi_sarif(items: list[tuple[str, list[AuditFinding], str]]) -> str:
    """Render combined valid SARIF 2.1.0 JSON across one or more audited targets."""
    sev_to_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "INFO": "note"}
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for target_uri, findings, help_uri in items:
        uri = target_uri.replace("\\", "/")
        for f in findings:
            level = sev_to_level.get(f.severity.upper(), "warning")
            if f.code not in rules_by_id:
                rules_by_id[f.code] = {
                    "id": f.code,
                    "name": f.code,
                    "shortDescription": {"text": f"{f.severity}: {f.code}"},
                    "helpUri": help_uri,
                    "defaultConfiguration": {"level": level},
                }
            results.append(
                {
                    "ruleId": f.code,
                    "level": level,
                    "message": {"text": f"[{f.severity}] ({f.field}) {f.message}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ArgonMesh Gate",
                        "version": __version__,
                        "informationUri": "https://argonmesh.com",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def _render_sarif(report: AuditReport) -> str:
    """Render valid SARIF 2.1.0 JSON for GitHub Code Scanning / Security Tab."""
    return _render_multi_sarif(
        [(report.target, report.findings, "https://github.com/argonmesh/argonmesh-gate/blob/main/RUBRIC.md")]
    )


def _render_report(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2)
    if fmt == "sarif":
        return _render_sarif(report)
    if fmt == "markdown":
        lines = [
            report.to_markdown_badge(),
            "",
            f"- **Target:** `{report.target}`",
            f"- **Verdict:** `{'PASS' if report.passed else 'FAIL'}` (`IQ {report.iq_score}/150` — {report.tier})",
            f"- **RFC 8785 JCS SHA-256:** `{report.jcs_sha256}`",
            f"- **Signatures:** Classical=`{report.classical_alg or 'NONE'}` · Post-Quantum=`{report.pqc_alg or 'NONE'}`",
        ]
        if report.findings:
            lines.append("- **Findings:**")
            for f in report.findings:
                lines.append(f"  - `[{f.severity}]` `{f.code}` (`{f.field}`): {f.message}")
        return "\n".join(lines)

    status_tag = "PASS" if report.passed else "FAIL"
    lines = [
        f"[ArgonMesh Gate v{__version__}] {status_tag} | IQ {report.iq_score}/150 | {report.tier}",
        f"  Target     : {report.target}",
        f"  JCS SHA256 : {report.jcs_sha256}",
        f"  Signatures : classical={report.classical_alg or 'none'} | pqc={report.pqc_alg or 'none'} | jwks_kids={report.jwks_kids_matched}",
    ]
    if report.findings:
        lines.append("  Findings   :")
        for f in report.findings:
            lines.append(f"    - [{f.severity}] {f.code} @ {f.field}: {f.message}")
    else:
        lines.append("  Findings   : 0")
    return "\n".join(lines)


def _render_mcp_report(report: McpAuditReport, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2)
    if fmt == "sarif":
        return report.to_sarif(version=__version__)
    if fmt == "markdown":
        color = "10b981" if report.score >= 95 else ("0ea5e9" if report.score >= 80 else "f59e0b")
        badge = (
            f"[![ArgonMesh MCP Audit](https://img.shields.io/badge/ArgonMesh_MCP_Audit-"
            f"{report.score}%2F100-{color}?style=flat-square)](https://argonmesh.com/index/#mcp-auditor)"
        )
        lines = [
            badge,
            "",
            f"- **Target:** `{report.target}` (`{report.server_count}` MCP server(s))",
            f"- **Verdict:** `{'PASS' if report.passed else 'FAIL'}` (`{report.score}/100` — {report.grade})",
        ]
        if report.findings:
            lines.append("- **Findings:**")
            for f in report.findings:
                lines.append(f"  - `[{f.severity}]` `{f.code}` (`{f.field}`): {f.message}")
        return "\n".join(lines)

    status_tag = "PASS" if report.passed else "FAIL"
    lines = [
        f"[ArgonMesh Gate v{__version__} · MCP] {status_tag} | {report.score}/100 | {report.grade}",
        f"  Target  : {report.target} ({report.server_count} server(s))",
    ]
    if report.findings:
        lines.append("  Findings:")
        for f in report.findings:
            lines.append(f"    - [{f.severity}] {f.code} @ {f.field}: {f.message}")
    else:
        lines.append("  Findings: 0")
    return "\n".join(lines)


def discover_repo_targets(
    root: pathlib.Path,
) -> tuple[list[tuple[pathlib.Path, str]], list[tuple[pathlib.Path, str]]]:
    """Auto-discover canonical A2A AgentCard and MCP config files confined within `root`."""
    root_resolved = root.resolve()
    seen_resolved: set[pathlib.Path] = set()
    agent_cards: list[tuple[pathlib.Path, str]] = []
    mcp_configs: list[tuple[pathlib.Path, str]] = []

    for rel in AGENT_CARD_CANDIDATES:
        cand = root / rel
        try:
            if not cand.is_file():
                continue
            resolved = cand.resolve()
            if not resolved.is_relative_to(root_resolved) or resolved in seen_resolved:
                continue
        except OSError:
            continue
        seen_resolved.add(resolved)
        agent_cards.append((cand, rel))

    for rel in MCP_CONFIG_CANDIDATES:
        cand = root / rel
        try:
            if not cand.is_file():
                continue
            resolved = cand.resolve()
            if not resolved.is_relative_to(root_resolved) or resolved in seen_resolved:
                continue
        except OSError:
            continue
        seen_resolved.add(resolved)
        mcp_configs.append((cand, rel))

    return agent_cards, mcp_configs


def _discover_local_jwks(root: pathlib.Path, card_path: pathlib.Path) -> pathlib.Path | None:
    """Auto-discover local `jwks.json` confined within `root` when `--jwks` is not explicitly specified."""
    root_resolved = root.resolve()
    for cand in (card_path.parent / "jwks.json", root / ".well-known" / "jwks.json", root / "jwks.json"):
        try:
            if cand.is_file() and cand.resolve().is_relative_to(root_resolved):
                return cand
        except OSError:
            continue
    return None


def _is_mcp_single_file(file_path: pathlib.Path, raw_text: str) -> bool:
    name_low = file_path.name.lower()
    if "mcp" in name_low or name_low in ("claude_desktop_config.json", ".claude.json"):
        return True
    try:
        parsed = json.loads(strip_jsonc_comments_and_trailing_commas(raw_text))
        if isinstance(parsed, dict) and ("mcpServers" in parsed or "servers" in parsed):
            return True
    except Exception:
        pass
    return False


def _apply_min_score_mcp(mcp_report: McpAuditReport, min_score_arg: int) -> None:
    min_score = max(0, min(100, int(min_score_arg)))
    if min_score > 0 and mcp_report.score < min_score:
        mcp_report.findings.append(
            AuditFinding(
                "SCORE_BELOW_MIN_THRESHOLD",
                "HIGH",
                "score",
                f"Score {mcp_report.score}/100 is below required --min-score {min_score}",
            )
        )
        mcp_report.passed = False
        mcp_report.grade = f"{mcp_report.grade} (Blocked < {min_score_arg})"


def _apply_min_iq_a2a(report: AuditReport, min_iq_arg: int) -> None:
    min_iq = max(0, min(150, int(min_iq_arg)))
    if min_iq > 0 and report.iq_score < min_iq:
        report.findings.append(
            AuditFinding(
                "IQ_BELOW_MIN_THRESHOLD",
                "HIGH",
                "iq_score",
                f"IQ {report.iq_score}/150 is below required --min-iq {min_iq}",
            )
        )
        report.passed = False
        report.tier = "Non-Conformant / Blocked"


def _run_scan_repo(args: argparse.Namespace) -> int:
    root_path = pathlib.Path(args.root)
    if not root_path.exists():
        print(f"[ArgonMesh Gate] ERROR: Path '{root_path}' does not exist", file=sys.stderr)
        return 2

    explicit_jwks_doc: dict[str, Any] | None = None
    if args.jwks:
        try:
            explicit_jwks_doc = json.loads(_read_local_text_bounded(pathlib.Path(args.jwks)))
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2

    if root_path.is_file():
        try:
            raw_single = _read_local_text_bounded(root_path)
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2
        if _is_mcp_single_file(root_path, raw_single):
            agent_targets: list[tuple[pathlib.Path, str]] = []
            mcp_targets: list[tuple[pathlib.Path, str]] = [(root_path, root_path.as_posix())]
            base_root = root_path.parent
        else:
            agent_targets = [(root_path, root_path.as_posix())]
            mcp_targets = []
            base_root = root_path.parent
    else:
        base_root = root_path
        agent_targets, mcp_targets = discover_repo_targets(root_path)

    total_targets = len(agent_targets) + len(mcp_targets)
    if total_targets == 0:
        passed_empty = not bool(args.require_targets)
        empty_msg = (
            f"No A2A AgentCard or MCP config discovered in '{root_path.as_posix()}' (blocked by --require-targets)."
            if args.require_targets
            else f"0 A2A/MCP targets discovered in '{root_path.as_posix()}'."
        )
        _emit_step_summary([], explicit_path=args.step_summary, overall_passed=passed_empty, empty_note=empty_msg)
        if args.sarif_file:
            sp = pathlib.Path(args.sarif_file)
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(_render_multi_sarif([]) + "\n", encoding="utf-8")

        if args.format == "json":
            print(
                json.dumps(
                    {
                        "version": __version__,
                        "root": root_path.as_posix(),
                        "passed": passed_empty,
                        "target_count": 0,
                        "blocked_findings": 0,
                        "total_findings": 0,
                        "targets": [],
                    },
                    indent=2,
                )
            )
        elif args.format == "sarif":
            print(_render_multi_sarif([]))
        elif args.format == "markdown":
            print(render_step_summary_markdown([], overall_passed=passed_empty, empty_note=empty_msg))
        else:
            tag = "PASS" if passed_empty else "FAIL"
            print(f"[ArgonMesh Gate v{__version__} · Auto-Scan] {tag} | {empty_msg}")
        return 0 if passed_empty else 1

    summary_entries: list[_SummaryEntry] = []
    sarif_items: list[tuple[str, list[AuditFinding], str]] = []
    text_blocks: list[str] = []
    json_targets: list[dict[str, Any]] = []

    for card_path, rel_label in agent_targets:
        try:
            card_doc = json.loads(_read_local_text_bounded(card_path))
            if not isinstance(card_doc, dict):
                raise ValueError("AgentCard root must be a JSON object")
            jwks_doc = explicit_jwks_doc
            if jwks_doc is None:
                auto_jwks = _discover_local_jwks(base_root, card_path)
                if auto_jwks is not None:
                    jwks_doc = json.loads(_read_local_text_bounded(auto_jwks))
            a2a_rep = audit_agent_card_dict(
                card_doc,
                target=rel_label,
                strict_v1=bool(args.strict_v1),
                jwks=jwks_doc,
            )
            _apply_min_iq_a2a(a2a_rep, args.min_iq)
        except Exception as exc:
            err_f = AuditFinding("CONFIG_PARSE_ERROR", "CRITICAL", "root", str(exc))
            a2a_rep = AuditReport(
                target=rel_label,
                passed=False,
                iq_score=0,
                tier="Non-Conformant / Blocked",
                jcs_sha256="",
                classical_alg=None,
                pqc_alg=None,
                findings=[err_f],
            )

        entry = _summary_entry_from_a2a(a2a_rep)
        summary_entries.append(entry)
        sarif_items.append(
            (rel_label, list(a2a_rep.findings), "https://github.com/argonmesh/argonmesh-gate/blob/main/RUBRIC.md")
        )
        text_blocks.append(_render_report(a2a_rep, "text"))
        payload = a2a_rep.to_dict()
        payload["kind"] = "a2a_agent_card"
        payload["rubric_grade"] = entry.rubric_grade
        json_targets.append(payload)

    for mcp_path, rel_label in mcp_targets:
        try:
            mcp_rep = audit_mcp_config_text(_read_local_text_bounded(mcp_path), target=rel_label)
            _apply_min_score_mcp(mcp_rep, args.min_score)
        except Exception as exc:
            err_f = AuditFinding("CONFIG_PARSE_ERROR", "CRITICAL", "root", str(exc))
            mcp_rep = McpAuditReport(
                target=rel_label,
                passed=False,
                score=0,
                grade="Advisory · Hardening Required",
                server_count=0,
                findings=[err_f],
                hardened_config={},
            )

        entry = _summary_entry_from_mcp(mcp_rep)
        summary_entries.append(entry)
        sarif_items.append((rel_label, list(mcp_rep.findings), "https://argonmesh.com/index/#mcp-auditor"))
        text_blocks.append(_render_mcp_report(mcp_rep, "text"))
        payload = mcp_rep.to_dict()
        payload["kind"] = "mcp_config"
        payload["rubric_grade"] = entry.rubric_grade
        json_targets.append(payload)

    overall_passed = all(e.passed for e in summary_entries)
    sarif_json = _render_multi_sarif(sarif_items)

    if args.sarif_file:
        sp = pathlib.Path(args.sarif_file)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(sarif_json + "\n", encoding="utf-8")

    _emit_step_summary(summary_entries, explicit_path=args.step_summary, overall_passed=overall_passed)

    if args.format == "json":
        blocked_count = sum(
            1 for e in summary_entries for f in e.findings if f.severity in ("CRITICAL", "HIGH")
        )
        total_findings = sum(len(e.findings) for e in summary_entries)
        print(
            json.dumps(
                {
                    "version": __version__,
                    "root": root_path.as_posix(),
                    "passed": overall_passed,
                    "target_count": len(summary_entries),
                    "blocked_findings": blocked_count,
                    "total_findings": total_findings,
                    "targets": json_targets,
                },
                indent=2,
            )
        )
    elif args.format == "sarif":
        print(sarif_json)
    elif args.format == "markdown":
        print(render_step_summary_markdown(summary_entries, overall_passed=overall_passed))
    else:
        verdict = "PASS" if overall_passed else "FAIL"
        header = f"[ArgonMesh Gate v{__version__} · Auto-Scan] {verdict} | {len(summary_entries)} target(s) audited"
        print(header + "\n" + "\n".join(text_blocks))

    return 0 if overall_passed else 1


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    known_subcommands = {
        "audit",
        "audit-mcp",
        "probe",
        "probe-x402",
        "scan-repo",
        "verify-audit-log",
        "verify-receipt",
        "verify-quote",
        "keygen",
        "sign-receipt",
        "sign-quote",
    }
    if "--auto" in raw_argv:
        first_positional = next((tok for tok in raw_argv if not tok.startswith("-")), None)
        if first_positional not in known_subcommands and "-h" not in raw_argv and "--help" not in raw_argv:
            idx = raw_argv.index("--auto")
            raw_argv = ["scan-repo"] + raw_argv[:idx] + raw_argv[idx + 1 :]

    parser = argparse.ArgumentParser(
        prog="argonmesh-gate",
        description="Zero-dependency A2A v1.0.1, MCP Config & Hybrid Post-Quantum conformance gate.",
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Auto-discover and audit A2A agent-card.json & MCP mcp.json configs in project (alias for `scan-repo`)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Offline clean-room audit of a local agent-card.json file")
    p_audit.add_argument("path", help="Path to local agent-card.json")
    p_audit.add_argument("--jwks", help="Optional path to local jwks.json for cryptographic signature verification")
    p_audit.add_argument("--strict-v1", action="store_true", help="Enforce signed A2A v1.0.1 provider/domain parity")
    p_audit.add_argument("--min-iq", type=int, default=0, help="Minimum required IQ score (0..150) to exit 0")
    p_audit.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    p_audit.add_argument("--sarif-file", default="", help="Optional path to write SARIF 2.1.0 output for GitHub Code Scanning")
    p_audit.add_argument("--step-summary", default="", help="Optional path to write Markdown Security Summary (auto-uses $GITHUB_STEP_SUMMARY)")

    p_mcp = sub.add_parser("audit-mcp", help="Offline clean-room audit of mcp.json / claude_desktop_config.json (JSON & JSONC)")
    p_mcp.add_argument(
        "path",
        nargs="+",
        help="Path(s) to local mcp.json, .cursor/mcp.json, .vscode/mcp.json, or claude_desktop_config.json",
    )
    p_mcp.add_argument("--min-score", type=int, default=0, help="Minimum required score (0..100) to exit 0")
    p_mcp.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    p_mcp.add_argument("--sarif-file", default="", help="Optional path to write SARIF 2.1.0 output for GitHub Code Scanning")
    p_mcp.add_argument("--harden-out", default="", help="Optional path to write auto-hardened MCP config JSON")
    p_mcp.add_argument("--step-summary", default="", help="Optional path to write Markdown Security Summary (auto-uses $GITHUB_STEP_SUMMARY)")

    p_probe = sub.add_parser("probe", help="Live public-HTTPS SSRF-confined probe of a deployed AgentCard")
    p_probe.add_argument("target", help="Domain or HTTPS URL (e.g. argonmesh.com)")
    p_probe.add_argument("--strict-v1", action="store_true", default=True)
    p_probe.add_argument("--no-strict-v1", dest="strict_v1", action="store_false")
    p_probe.add_argument("--min-iq", type=int, default=0, help="Minimum required IQ score (0..150) to exit 0")
    p_probe.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    p_probe.add_argument("--sarif-file", default="", help="Optional path to write SARIF 2.1.0 output for GitHub Code Scanning")
    p_probe.add_argument("--step-summary", default="", help="Optional path to write Markdown Security Summary (auto-uses $GITHUB_STEP_SUMMARY)")

    p_scan = sub.add_parser(
        "scan-repo",
        help="Zero-config repository auto-discovery & audit of agent-card.json and mcp.json/JSONC files",
    )
    p_scan.add_argument("root", nargs="?", default=".", help="Project root directory (or file) to auto-scan (default: .)")
    p_scan.add_argument("--auto", action="store_true", help=argparse.SUPPRESS)
    p_scan.add_argument("--jwks", default="", help="Optional explicit jwks.json path (otherwise auto-discovers .well-known/jwks.json)")
    p_scan.add_argument("--strict-v1", action="store_true", default=False, help="Enforce signed A2A v1.0.1 provider/domain parity on discovered AgentCards")
    p_scan.add_argument("--no-strict-v1", dest="strict_v1", action="store_false")
    p_scan.add_argument("--min-iq", type=int, default=0, help="Minimum required A2A IQ score (0..150)")
    p_scan.add_argument("--min-score", type=int, default=0, help="Minimum required MCP security score (0..100)")
    p_scan.add_argument("--require-targets", action="store_true", help="Fail (exit 1) if 0 A2A/MCP files are found in root")
    p_scan.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    p_scan.add_argument("--sarif-file", default="", help="Optional path to write combined SARIF 2.1.0 output")
    p_scan.add_argument("--step-summary", default="", help="Optional path to write Markdown Security Summary (auto-uses $GITHUB_STEP_SUMMARY)")

    p_rcpt = sub.add_parser("verify-receipt", help="Verify a signed B2A2A2C Proof-of-Fulfillment receipt (RFC 8785 + Ed25519)")
    p_rcpt.add_argument("path", help="Path to signed fulfillment-receipt JSON file")
    p_rcpt.add_argument("--jwks", required=True, help="Path to issuer jwks.json containing the Ed25519 public key")
    p_rcpt.add_argument("--expect-request-sha256", default="", help="Optional expected sha256:<hex> of request payload")
    p_rcpt.add_argument("--expect-response-sha256", default="", help="Optional expected sha256:<hex> of response payload")
    p_rcpt.add_argument("--max-sla-ms", type=int, default=None, help="Optional maximum allowed SLA latency in milliseconds")
    p_rcpt.add_argument("--format", choices=("text", "json"), default="text")

    p_quote = sub.add_parser("verify-quote", help="Verify a signed B2A2A2C Quote-Lock TTL artifact (RFC 8785 + Ed25519)")
    p_quote.add_argument("path", help="Path to signed quote-lock JSON file")
    p_quote.add_argument("--jwks", required=True, help="Path to seller jwks.json containing the Ed25519 public key")
    p_quote.add_argument("--max-budget-minor", type=int, default=None, help="Optional max allowed total_price_minor ceiling")
    p_quote.add_argument("--format", choices=("text", "json"), default="text")

    p_kg = sub.add_parser("keygen", help="Generate a new RFC 8032 Ed25519 signing seed & public JWKS file")
    p_kg.add_argument("--kid", default="argonmesh-ed25519-1", help="Key ID (kid) for JWKS")
    p_kg.add_argument("--seed-out", required=True, help="Output path for 32-byte hex private seed (keep secret)")
    p_kg.add_argument("--jwks-out", required=True, help="Output path for public jwks.json")

    p_sr = sub.add_parser("sign-receipt", help="Sign a B2A2A2C Proof-of-Fulfillment receipt JSON using an Ed25519 seed")
    p_sr.add_argument("input", help="Path to unsigned receipt JSON fields")
    p_sr.add_argument("--seed-file", required=True, help="Path to 64-hex-char Ed25519 private seed file")
    p_sr.add_argument("--kid", required=True, help="Key ID (kid) matching jwks.json")
    p_sr.add_argument("--out", required=True, help="Output path for signed receipt JSON")

    p_sq = sub.add_parser("sign-quote", help="Sign a B2A2A2C Quote-Lock TTL JSON using an Ed25519 seed")
    p_sq.add_argument("input", help="Path to unsigned quote-lock JSON fields")
    p_sq.add_argument("--seed-file", required=True, help="Path to 64-hex-char Ed25519 private seed file")
    p_sq.add_argument("--kid", required=True, help="Key ID (kid) matching jwks.json")
    p_sq.add_argument("--out", required=True, help="Output path for signed quote-lock JSON")

    p_x402 = sub.add_parser(
        "probe-x402",
        help="Live zero-spend x402 v2 conformance & security probe (402 challenge, HSTS, <=8KiB header, SPEC_CLASS_09, /.well-known/x402, malformed resilience)",
    )
    p_x402.add_argument("url", help="Target x402 v2 endpoint URL (https://... or local http://... with --allow-private)")
    p_x402.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout in seconds (default: 10)")
    p_x402.add_argument("--allow-private", action="store_true", help="Allow private/loopback/HTTP endpoints (for local testing)")
    p_x402.add_argument("--verify-notary", action="store_true", help="Also verify <origin>/notary/chain returns HTTP 200 with chain_valid=true")
    p_x402.add_argument("--format", choices=("text", "json", "markdown"), default="text")

    p_alog = sub.add_parser(
        "verify-audit-log",
        help="Verify SHA-256 RFC 8785 JCS hash-chained JSONL audit log emitted by argonmesh-proxy v1.2.0+",
    )
    p_alog.add_argument("jsonl_path", help="Path to JSONL proxy audit log file")
    p_alog.add_argument("--format", choices=("text", "json"), default="text")

    args = parser.parse_args(raw_argv)

    if args.command == "probe-x402":
        try:
            x402_report = probe_x402_endpoint(
                args.url,
                timeout=args.timeout,
                allow_private=bool(args.allow_private),
                verify_notary=bool(args.verify_notary),
            )
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps(x402_report.to_dict(), indent=2))
        elif args.format == "markdown":
            print(x402_report.to_markdown())
        else:
            print(x402_report.to_text())
        return 0 if x402_report.passed else 1

    if args.command == "verify-audit-log":
        try:
            chain_res = verify_proxy_audit_log(args.jsonl_path)
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps(chain_res.to_dict(), indent=2))
        else:
            print(chain_res.to_text())
        return 0 if chain_res.valid else 1

    if args.command == "keygen":
        import secrets

        seed32 = secrets.token_bytes(32)
        jwks_doc = {"keys": [build_ed25519_jwk(seed32, kid=args.kid)]}
        sp = pathlib.Path(args.seed_out)
        jp = pathlib.Path(args.jwks_out)
        sp.parent.mkdir(parents=True, exist_ok=True)
        jp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(seed32.hex() + "\n", encoding="utf-8")
        jp.write_text(json.dumps(jwks_doc, indent=2) + "\n", encoding="utf-8")
        print(f"[ArgonMesh Gate] keygen OK | kid={args.kid} | jwks={jp.as_posix()}")
        return 0

    if args.command == "sign-receipt":
        try:
            src = json.loads(_read_local_text_bounded(pathlib.Path(args.input)))
            seed32 = bytes.fromhex(_read_local_text_bounded(pathlib.Path(args.seed_file)).strip())
            req_h = src.get("request_sha256") or compute_payload_sha256(src.get("request", {}))
            resp_h = src.get("response_sha256") or compute_payload_sha256(src.get("response", {}))
            signed = create_fulfillment_receipt(
                receipt_id=str(src["receipt_id"]),
                seller_agent=str(src["seller_agent"]),
                buyer_agent=str(src["buyer_agent"]),
                resource_url=str(src["resource_url"]),
                payment_ref=str(src["payment_ref"]),
                amount_minor=src["amount_minor"],
                currency=str(src.get("currency", "USDC")),
                request_sha256=str(req_h),
                response_sha256=str(resp_h),
                sla_latency_ms=src["sla_latency_ms"],
                verdict=str(src["verdict"]),
                seed32=seed32,
                kid=args.kid,
                quote_id=src.get("quote_id"),
                issued_at_utc=src.get("issued_at_utc"),
            )
            op = pathlib.Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")
            print(f"[ArgonMesh Gate] sign-receipt OK | id={signed['receipt_id']} | out={op.as_posix()}")
            return 0
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2

    if args.command == "sign-quote":
        try:
            src = json.loads(_read_local_text_bounded(pathlib.Path(args.input)))
            seed32 = bytes.fromhex(_read_local_text_bounded(pathlib.Path(args.seed_file)).strip())
            signed = create_quote_lock(
                quote_id=str(src["quote_id"]),
                seller_agent=str(src["seller_agent"]),
                sku_or_skill=str(src["sku_or_skill"]),
                quantity=src["quantity"],
                unit_price_minor=src["unit_price_minor"],
                currency=str(src.get("currency", "USDC")),
                inventory_hold_id=str(src["inventory_hold_id"]),
                ttl_seconds=src["ttl_seconds"],
                seed32=seed32,
                kid=args.kid,
                buyer_cohort_hash=src.get("buyer_cohort_hash"),
                issued_at_utc=src.get("issued_at_utc"),
            )
            op = pathlib.Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")
            print(f"[ArgonMesh Gate] sign-quote OK | id={signed['quote_id']} | out={op.as_posix()}")
            return 0
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2

    if args.command == "verify-receipt":
        try:
            doc = json.loads(_read_local_text_bounded(pathlib.Path(args.path)))
            jwks_doc = json.loads(_read_local_text_bounded(pathlib.Path(args.jwks)))
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2
        res = verify_fulfillment_receipt(
            doc,
            jwks=jwks_doc,
            expected_request_sha256=args.expect_request_sha256 or None,
            expected_response_sha256=args.expect_response_sha256 or None,
            max_sla_ms=args.max_sla_ms,
        )
        if args.format == "json":
            print(json.dumps(res.to_dict(), indent=2))
        else:
            status_lbl = "PASS" if res.valid else "FAIL"
            print(f"[ArgonMesh Gate] verify-receipt {status_lbl} | id={res.artifact_id} | kid={res.kid} | digest={res.digest_sha256}")
            for err in res.errors:
                print(f"  - {err}")
        return 0 if res.valid else 1

    if args.command == "verify-quote":
        try:
            doc = json.loads(_read_local_text_bounded(pathlib.Path(args.path)))
            jwks_doc = json.loads(_read_local_text_bounded(pathlib.Path(args.jwks)))
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2
        res = verify_quote_lock(
            doc,
            jwks=jwks_doc,
            max_allowed_total_minor=args.max_budget_minor,
        )
        if args.format == "json":
            print(json.dumps(res.to_dict(), indent=2))
        else:
            status_lbl = "PASS" if res.valid else "FAIL"
            print(f"[ArgonMesh Gate] verify-quote {status_lbl} | id={res.artifact_id} | kid={res.kid} | digest={res.digest_sha256}")
            for err in res.errors:
                print(f"  - {err}")
        return 0 if res.valid else 1

    if args.command == "scan-repo":
        return _run_scan_repo(args)

    if args.command == "audit-mcp":
        mcp_paths = [pathlib.Path(p) for p in args.path]
        mcp_reports: list[McpAuditReport] = []
        for mcp_path in mcp_paths:
            try:
                rep = audit_mcp_config_text(_read_local_text_bounded(mcp_path), target=mcp_path.as_posix())
            except Exception as exc:
                print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
                return 2
            _apply_min_score_mcp(rep, args.min_score)
            mcp_reports.append(rep)

        entries = [_summary_entry_from_mcp(r) for r in mcp_reports]
        _emit_step_summary(entries, explicit_path=args.step_summary)

        if len(mcp_reports) == 1:
            mcp_report = mcp_reports[0]
            if args.sarif_file:
                sp = pathlib.Path(args.sarif_file)
                sp.parent.mkdir(parents=True, exist_ok=True)
                sp.write_text(mcp_report.to_sarif(version=__version__) + "\n", encoding="utf-8")

            if args.harden_out:
                hp = pathlib.Path(args.harden_out)
                hp.parent.mkdir(parents=True, exist_ok=True)
                hp.write_text(json.dumps(mcp_report.hardened_config, indent=2) + "\n", encoding="utf-8")

            print(_render_mcp_report(mcp_report, args.format))
            return 0 if mcp_report.passed else 1

        combined_sarif = _render_multi_sarif(
            [(r.target, r.findings, "https://argonmesh.com/index/#mcp-auditor") for r in mcp_reports]
        )
        if args.sarif_file:
            sp = pathlib.Path(args.sarif_file)
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(combined_sarif + "\n", encoding="utf-8")

        if args.harden_out and len(mcp_reports) == 1:
            hp = pathlib.Path(args.harden_out)
            hp.parent.mkdir(parents=True, exist_ok=True)
            hp.write_text(json.dumps(mcp_reports[0].hardened_config, indent=2) + "\n", encoding="utf-8")

        if args.format == "json":
            print(json.dumps([r.to_dict() for r in mcp_reports], indent=2))
        elif args.format == "sarif":
            print(combined_sarif)
        else:
            print("\n\n".join(_render_mcp_report(r, args.format) for r in mcp_reports))
        return 0 if all(r.passed for r in mcp_reports) else 1

    try:
        if args.command == "audit":
            card_path = pathlib.Path(args.path)
            card_doc = json.loads(_read_local_text_bounded(card_path))
            jwks_doc = json.loads(_read_local_text_bounded(pathlib.Path(args.jwks))) if args.jwks else None
            report = audit_agent_card_dict(
                card_doc,
                target=card_path.as_posix(),
                strict_v1=args.strict_v1,
                jwks=jwks_doc,
            )
        else:
            report = probe_live_agent_card(args.target, strict_v1=args.strict_v1)
    except Exception as exc:
        print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
        return 2

    _apply_min_iq_a2a(report, args.min_iq)

    if getattr(args, "sarif_file", ""):
        sarif_path = pathlib.Path(args.sarif_file)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(_render_sarif(report) + "\n", encoding="utf-8")

    _emit_step_summary([_summary_entry_from_a2a(report)], explicit_path=args.step_summary)

    print(_render_report(report, args.format))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
