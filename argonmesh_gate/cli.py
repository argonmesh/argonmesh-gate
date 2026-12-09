"""CLI entrypoint for ArgonMesh Gate (`python -m argonmesh_gate`)."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from . import __version__
from .verifier import AuditReport, audit_agent_card_dict, probe_live_agent_card


def _render_report(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2)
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="argonmesh-gate",
        description="Zero-dependency A2A v1.0.1 & Hybrid Post-Quantum AgentCard conformance gate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Offline clean-room audit of a local agent-card.json file")
    p_audit.add_argument("path", help="Path to local agent-card.json")
    p_audit.add_argument("--jwks", help="Optional path to local jwks.json for cryptographic signature verification")
    p_audit.add_argument("--strict-v1", action="store_true", help="Enforce signed A2A v1.0.1 provider/domain parity")
    p_audit.add_argument("--min-iq", type=int, default=0, help="Minimum required IQ score (0..150) to exit 0")
    p_audit.add_argument("--format", choices=("text", "json", "markdown"), default="text")

    p_probe = sub.add_parser("probe", help="Live public-HTTPS SSRF-confined probe of a deployed AgentCard")
    p_probe.add_argument("target", help="Domain or HTTPS URL (e.g. argonmesh.com)")
    p_probe.add_argument("--strict-v1", action="store_true", default=True)
    p_probe.add_argument("--no-strict-v1", dest="strict_v1", action="store_false")
    p_probe.add_argument("--min-iq", type=int, default=0, help="Minimum required IQ score (0..150) to exit 0")
    p_probe.add_argument("--format", choices=("text", "json", "markdown"), default="text")

    args = parser.parse_args(argv)

    try:
        if args.command == "audit":
            card_path = pathlib.Path(args.path)
            card_doc = json.loads(card_path.read_text(encoding="utf-8"))
            jwks_doc = json.loads(pathlib.Path(args.jwks).read_text(encoding="utf-8")) if args.jwks else None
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
        from .verifier import AuditFinding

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

    print(_render_report(report, args.format))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
