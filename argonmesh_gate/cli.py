"""CLI entrypoint for ArgonMesh Gate (`python -m argonmesh_gate`)."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from . import __version__
from .mcp_auditor import McpAuditReport, audit_mcp_config_text
from .verifier import AuditFinding, AuditReport, audit_agent_card_dict, probe_live_agent_card

MAX_LOCAL_FILE_BYTES = 1_048_576  # 1 MiB


def _read_local_text_bounded(path: pathlib.Path, max_bytes: int = MAX_LOCAL_FILE_BYTES) -> str:
    st = path.stat()
    if st.st_size > max_bytes:
        raise ValueError(f"File '{path}' ({st.st_size} bytes) exceeds {max_bytes}-byte (1 MiB) safety limit")
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"File '{path}' exceeds {max_bytes}-byte (1 MiB) safety limit")
    return raw.decode("utf-8")


def _render_sarif(report: AuditReport) -> str:
    """Render valid SARIF 2.1.0 JSON for GitHub Code Scanning / Security Tab."""
    sev_to_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "INFO": "note"}
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    uri = report.target.replace("\\", "/")

    for f in report.findings:
        level = sev_to_level.get(f.severity.upper(), "warning")
        if f.code not in rules_by_id:
            rules_by_id[f.code] = {
                "id": f.code,
                "name": f.code,
                "shortDescription": {"text": f"{f.severity}: {f.code}"},
                "helpUri": "https://github.com/argonmesh/argonmesh-gate/blob/main/RUBRIC.md",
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="argonmesh-gate",
        description="Zero-dependency A2A v1.0.1, MCP Config & Hybrid Post-Quantum conformance gate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Offline clean-room audit of a local agent-card.json file")
    p_audit.add_argument("path", help="Path to local agent-card.json")
    p_audit.add_argument("--jwks", help="Optional path to local jwks.json for cryptographic signature verification")
    p_audit.add_argument("--strict-v1", action="store_true", help="Enforce signed A2A v1.0.1 provider/domain parity")
    p_audit.add_argument("--min-iq", type=int, default=0, help="Minimum required IQ score (0..150) to exit 0")
    p_audit.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    p_audit.add_argument("--sarif-file", default="", help="Optional path to write SARIF 2.1.0 output for GitHub Code Scanning")

    p_mcp = sub.add_parser("audit-mcp", help="Offline clean-room audit of mcp.json / claude_desktop_config.json (JSON & JSONC)")
    p_mcp.add_argument("path", help="Path to local mcp.json, .cursor/mcp.json, .vscode/mcp.json, or claude_desktop_config.json")
    p_mcp.add_argument("--min-score", type=int, default=0, help="Minimum required score (0..100) to exit 0")
    p_mcp.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    p_mcp.add_argument("--sarif-file", default="", help="Optional path to write SARIF 2.1.0 output for GitHub Code Scanning")
    p_mcp.add_argument("--harden-out", default="", help="Optional path to write auto-hardened MCP config JSON")

    p_probe = sub.add_parser("probe", help="Live public-HTTPS SSRF-confined probe of a deployed AgentCard")
    p_probe.add_argument("target", help="Domain or HTTPS URL (e.g. argonmesh.com)")
    p_probe.add_argument("--strict-v1", action="store_true", default=True)
    p_probe.add_argument("--no-strict-v1", dest="strict_v1", action="store_false")
    p_probe.add_argument("--min-iq", type=int, default=0, help="Minimum required IQ score (0..150) to exit 0")
    p_probe.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    p_probe.add_argument("--sarif-file", default="", help="Optional path to write SARIF 2.1.0 output for GitHub Code Scanning")

    args = parser.parse_args(argv)

    if args.command == "audit-mcp":
        try:
            mcp_path = pathlib.Path(args.path)
            mcp_report = audit_mcp_config_text(_read_local_text_bounded(mcp_path), target=mcp_path.as_posix())
        except Exception as exc:
            print(f"[ArgonMesh Gate] ERROR: {exc}", file=sys.stderr)
            return 2

        min_score = max(0, min(100, int(args.min_score)))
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
            mcp_report.grade = f"{mcp_report.grade} (Blocked < {args.min_score})"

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

    min_iq = max(0, min(150, int(args.min_iq)))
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

    if getattr(args, "sarif_file", ""):
        sarif_path = pathlib.Path(args.sarif_file)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(_render_sarif(report) + "\n", encoding="utf-8")

    print(_render_report(report, args.format))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
