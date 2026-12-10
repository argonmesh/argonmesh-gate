"""Unit tests for `.pre-commit-hooks.yaml`, `scan-repo` / `--auto`, and `$GITHUB_STEP_SUMMARY` (`RD-2026-11`)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import sys

import pytest

HERE = Path(__file__).resolve().parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from argonmesh_gate import __version__, discover_repo_targets, jcs_canonicalize  # noqa: E402
from argonmesh_gate.cli import main as cli_main  # noqa: E402
from argonmesh_gate.crypto import ed25519_public_key_from_seed, ed25519_sign  # noqa: E402

PRE_COMMIT_HOOKS_PATH = HERE / ".pre-commit-hooks.yaml"
ACTION_YML_PATH = HERE / "action.yml"
TEST_ED_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _build_signed_card_and_jwks() -> tuple[dict, dict]:
    unsigned_card = {
        "name": "ArgonMesh Repo Auto-Scan Node",
        "description": "Signed A2A v1.0.1 AgentCard fixture for zero-config scan-repo verification.",
        "provider": {"organization": "ArgonMesh", "url": "https://argonmesh.com"},
        "capabilities": {"streaming": True, "pushNotifications": False},
        "defaultInputModes": ["application/json"],
        "supportedInterfaces": [{"protocolBinding": "JSONRPC", "url": "https://argonmesh.com/a2a"}],
        "skills": [{"id": "security-gate", "name": "Security Gate", "description": "Audits A2A & MCP."}],
    }
    ed_pub = ed25519_public_key_from_seed(TEST_ED_SEED)
    ed_hdr = _b64url(json.dumps({"alg": "EdDSA", "kid": "ed-v1"}, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url(jcs_canonicalize(unsigned_card))
    ed_sig = _b64url(ed25519_sign(TEST_ED_SEED, f"{ed_hdr}.{payload_b64}".encode("ascii")))
    card = dict(unsigned_card, signatures=[{"protected": ed_hdr, "signature": ed_sig}])
    jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "ed-v1", "x": _b64url(ed_pub)}]}
    return card, jwks


def _parse_simple_hooks_yaml(raw_yaml: str) -> list[dict[str, object]]:
    """Zero-dependency parser for flat list-of-mappings `.pre-commit-hooks.yaml` manifests."""
    hooks: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    for raw_line in raw_yaml.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw_line.startswith("- "):
            if current is not None:
                hooks.append(current)
            current = {}
            kv_part = raw_line[2:].strip()
        elif raw_line.startswith("  ") and current is not None:
            kv_part = stripped
        else:
            raise ValueError(f"Unexpected YAML indentation in .pre-commit-hooks.yaml: {raw_line!r}")

        key, sep, raw_val = kv_part.partition(":")
        if not sep:
            raise ValueError(f"Missing ':' in .pre-commit-hooks.yaml line: {raw_line!r}")
        val_str = raw_val.strip()
        if val_str.lower() == "true":
            val: object = True
        elif val_str.lower() == "false":
            val = False
        elif len(val_str) >= 2 and val_str[0] == val_str[-1] and val_str[0] in ("'", '"'):
            val = val_str[1:-1]
        else:
            val = val_str
        current[key.strip()] = val
    if current is not None:
        hooks.append(current)
    return hooks


def test_pre_commit_hooks_yaml_valid_and_regex_precise() -> None:
    assert PRE_COMMIT_HOOKS_PATH.is_file(), "Missing .pre-commit-hooks.yaml at repository root"
    raw = PRE_COMMIT_HOOKS_PATH.read_text(encoding="utf-8")
    hooks = _parse_simple_hooks_yaml(raw)

    try:
        import yaml  # type: ignore[import-not-found]

        assert yaml.safe_load(raw) == hooks
    except ImportError:
        pass

    by_id = {str(h["id"]): h for h in hooks}
    assert set(by_id.keys()) == {"argonmesh-gate-auto", "argonmesh-gate-mcp"}

    auto_hook = by_id["argonmesh-gate-auto"]
    assert auto_hook["language"] == "python"
    assert auto_hook["entry"] == "argonmesh-gate scan-repo"
    assert auto_hook["pass_filenames"] is False
    assert auto_hook["always_run"] is True

    mcp_hook = by_id["argonmesh-gate-mcp"]
    assert mcp_hook["language"] == "python"
    assert mcp_hook["entry"] == "argonmesh-gate audit-mcp"
    files_re = re.compile(str(mcp_hook["files"]))

    for should_match in (
        "mcp.json",
        "mcp.jsonc",
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        "configs/prod-mcp-servers.json",
        "claude_desktop_config.json",
        ".claude.json",
    ):
        assert files_re.search(should_match), f"Expected files regex to match {should_match}"

    for should_skip in (
        "package.json",
        "tsconfig.json",
        "services/mcp-gateway/package.json",
        "services/mcp-gateway/tsconfig.json",
        "README.md",
    ):
        assert not files_re.search(should_skip), f"Expected files regex NOT to match {should_skip}"


def test_action_yml_supports_zero_config_default_target_and_step_summary() -> None:
    raw_action = ACTION_YML_PATH.read_text(encoding="utf-8")
    assert 'default: "."' in raw_action
    assert 'MODE="scan-repo"' in raw_action
    assert "GITHUB_STEP_SUMMARY" in raw_action


def test_scan_repo_and_auto_flag_clean_pass_with_github_step_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    card, jwks = _build_signed_card_and_jwks()
    well_known = tmp_path / ".well-known"
    well_known.mkdir()
    (well_known / "agent-card.json").write_text(json.dumps(card), encoding="utf-8")
    (well_known / "jwks.json").write_text(json.dumps(jwks), encoding="utf-8")

    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    (cursor_dir / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "memory": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    vscode_dir = tmp_path / ".vscode"
    vscode_dir.mkdir()
    (vscode_dir / "mcp.json").write_text(
        '// VS Code JSONC\n{\n  "servers": {\n    "remote": {\n      "url": "https://argonmesh.com/mcp",\n    },\n  },\n}\n',
        encoding="utf-8",
    )

    cards, mcps = discover_repo_targets(tmp_path)
    assert [rel for _, rel in cards] == [".well-known/agent-card.json"]
    assert [rel for _, rel in mcps] == [".cursor/mcp.json", ".vscode/mcp.json"]

    summary_file = tmp_path / "gh_step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    rc = cli_main(["--auto", str(tmp_path), "--strict-v1", "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["passed"] is True
    assert out["version"] == __version__
    assert out["target_count"] == 3
    assert out["blocked_findings"] == 0

    summary_md = summary_file.read_text(encoding="utf-8")
    assert f"ArgonMesh Gate Security Summary (`v{__version__}`) — **PASS**" in summary_md
    assert "`.well-known/agent-card.json`" in summary_md
    assert "`.cursor/mcp.json`" in summary_md
    assert "`.vscode/mcp.json`" in summary_md
    assert "**Standard A**" in summary_md
    assert "**Verified A+**" in summary_md
    assert "0 security findings" in summary_md


def test_scan_repo_blocks_vulnerabilities_writes_sarif_and_remediation_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    (tmp_path / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "leaky|pipe": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                        "env": {"GITHUB_TOKEN": "ghp_" + ("TestKey9" * 4)},
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    sarif_path = tmp_path / "scan.sarif"
    step_summary_path = tmp_path / "custom_summary.md"

    rc = cli_main(
        [
            "scan-repo",
            str(tmp_path),
            "--sarif-file",
            str(sarif_path),
            "--step-summary",
            str(step_summary_path),
            "--format",
            "text",
        ]
    )
    text_out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL" in text_out

    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "SECRET_LITERAL_IN_ENV" in rule_ids
    assert "UNPINNED_RUNTIME_RUNNER" in rule_ids

    md = step_summary_path.read_text(encoding="utf-8")
    assert "— **BLOCKED**" in md
    assert "**Advisory**" in md
    assert "`2` (1 CRITICAL, 1 HIGH)" in md
    assert "Findings & Remediation (`2` blocking" in md
    assert "**Fix:**" in md
    assert "--harden-out" in md
    # Verify pipe character in server field name was escaped so Markdown table columns stay intact
    assert r"leaky\|pipe" in md


def test_audit_mcp_multi_file_precommit_invocation_and_env_summary_append(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    clean_cfg = tmp_path / ".cursor.mcp.json"
    bad_cfg = tmp_path / ".vscode.mcp.json"
    clean_cfg.write_text(
        json.dumps({"mcpServers": {"ok": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}}}),
        encoding="utf-8",
    )
    bad_cfg.write_text(
        json.dumps({"mcpServers": {"unpinned": {"command": "npx", "args": ["-y", "pkg@latest"]}}}),
        encoding="utf-8",
    )

    summary_file = tmp_path / "step_summary.md"
    summary_file.write_text("## Existing Job Step Header\n", encoding="utf-8")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    rc = cli_main(["audit-mcp", str(clean_cfg), str(bad_cfg), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert isinstance(payload, list) and len(payload) == 2
    assert payload[0]["passed"] is True
    assert payload[1]["passed"] is False

    combined_md = summary_file.read_text(encoding="utf-8")
    assert "## Existing Job Step Header" in combined_md
    assert "**Verified A+**" in combined_md
    assert "**Standard B**" in combined_md
    assert "UNPINNED_RUNTIME_RUNNER" in combined_md


def test_scan_repo_empty_directory_and_require_targets_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    summary_file = tmp_path / "empty_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    rc_ok = cli_main(["scan-repo", str(tmp_path), "--format", "json"])
    out_ok = json.loads(capsys.readouterr().out)
    assert rc_ok == 0
    assert out_ok["passed"] is True
    assert out_ok["target_count"] == 0
    assert "0 A2A/MCP targets discovered" in summary_file.read_text(encoding="utf-8")

    rc_req = cli_main(["scan-repo", str(tmp_path), "--require-targets", "--format", "json"])
    out_req = json.loads(capsys.readouterr().out)
    assert rc_req == 1
    assert out_req["passed"] is False
