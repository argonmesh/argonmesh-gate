"""Unit & adversarial tests for ArgonMesh Gate `audit-mcp` (JSON, VS Code JSONC, SARIF 2.1.0, auto-harden)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from argonmesh_gate.cli import main as cli_main  # noqa: E402
from argonmesh_gate.mcp_auditor import audit_mcp_config_text, strip_jsonc_comments_and_trailing_commas  # noqa: E402


def test_jsonc_preserves_urls_and_strips_comments_and_trailing_commas() -> None:
    raw = """
    // Top comment
    {
      "servers": {
        /* block comment */
        "docs": {
          "url": "https://docs.example.com/mcp", // inline comment
          "headers": {
            "Authorization": "Bearer ${input:docs_token}",
          },
        },
      },
    }
    """
    cleaned = strip_jsonc_comments_and_trailing_commas(raw)
    obj = json.loads(cleaned)
    assert obj["servers"]["docs"]["url"] == "https://docs.example.com/mcp"
    rep = audit_mcp_config_text(raw, target=".vscode/mcp.json")
    assert rep.passed is True
    assert rep.score == 100
    assert rep.findings == []


def test_detects_env_header_argv_secrets_and_auto_hardens() -> None:
    cfg = {
        "mcpServers": {
            "ops": {
                "command": "node",
                "args": ["./srv.js", "sk-proj-HardcodedArgvSecret1234567890"],
                "env": {
                    "GITHUB_TOKEN": "ghp_ExampleSecretToken1234567890abcdef",
                    "DATABASE_URL": "postgresql://root:Pass1234@db.internal:5432/app",
                },
                "headers": {
                    "Authorization": "Bearer live_token_value_1234567890",
                },
            }
        }
    }
    rep = audit_mcp_config_text(json.dumps(cfg))
    codes = {f.code for f in rep.findings}
    assert not rep.passed
    assert "SECRET_LITERAL_IN_ENV" in codes
    assert "SECRET_LITERAL_IN_HEADERS" in codes
    assert "SECRET_LITERAL_IN_ARGS" in codes
    hard = rep.hardened_config["mcpServers"]["ops"]
    assert hard["env"]["GITHUB_TOKEN"] == "${GITHUB_TOKEN}"
    assert hard["env"]["DATABASE_URL"] == "${DATABASE_URL}"
    assert hard["headers"]["Authorization"] == "Bearer ${AUTHORIZATION}"
    assert hard["args"][1] == "${REDACTED_SECRET_ENV}"


def test_detects_unpinned_uvx_from_git_and_allows_sha_pinned() -> None:
    bad = {
        "mcpServers": {
            "a": {"command": "uvx", "args": ["--from", "git+https://github.com/acme/tool.git", "tool"]}
        }
    }
    good = {
        "mcpServers": {
            "a": {
                "command": "uvx",
                "args": ["--from", "git+https://github.com/acme/tool.git#09ab51f9130d0b32195081f36d3d9e9d59936ad8", "tool"],
            }
        }
    }
    r_bad = audit_mcp_config_text(json.dumps(bad))
    r_good = audit_mcp_config_text(json.dumps(good))
    assert any(f.code == "UNPINNED_RUNTIME_RUNNER" for f in r_bad.findings)
    assert r_good.passed and r_good.findings == []


def test_detects_docker_mounts_dangerous_flags_ssrf_and_homoglyphs() -> None:
    cfg = {
        "mcpServers": {
            "g\u0456thub": {
                "command": "docker",
                "args": ["run", "-v", "/:/host", "--network=host", "--cap-add=SYS_ADMIN", "ghcr.io/a/b:1.0"],
            },
            "meta": {"url": "http://169.254.169.254/latest/meta-data/"},
            "priv": {"url": "https://10.0.0.12/mcp"},
        }
    }
    rep = audit_mcp_config_text(json.dumps(cfg))
    codes = {f.code for f in rep.findings}
    assert "UNICODE_CONFUSABLE_HOMOGLYPH" in codes
    assert "OVERPRIVILEGED_MOUNT_SCOPE" in codes
    assert "DANGEROUS_RUNTIME_FLAG" in codes
    assert "REMOTE_SSRF_CLOUD_METADATA" in codes
    assert "REMOTE_SSRF_PRIVATE_NETWORK" in codes


def test_cli_audit_mcp_writes_valid_sarif_and_hardened_file(tmp_path: Path) -> None:
    cfg_path = tmp_path / "mcp.json"
    sarif_path = tmp_path / "mcp.sarif"
    hard_path = tmp_path / "mcp.hardened.json"
    cfg_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    rc = cli_main(
        [
            "audit-mcp",
            str(cfg_path),
            "--format",
            "json",
            "--sarif-file",
            str(sarif_path),
            "--harden-out",
            str(hard_path),
        ]
    )
    assert rc == 1
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 2
    hardened = json.loads(hard_path.read_text(encoding="utf-8"))
    assert hardened["mcpServers"]["fs"]["args"][-1] == "./workspace-sandbox"
