"""Unit & adversarial tests for ArgonMesh Gate `audit-mcp` (JSON, VS Code JSONC, SARIF 2.1.0, auto-harden)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from argonmesh_gate.cli import main as cli_main  # noqa: E402
from argonmesh_gate.mcp_auditor import audit_mcp_config_text, strip_jsonc_comments_and_trailing_commas  # noqa: E402


def test_jsonc_preserves_urls_strips_comments_and_rejects_unclosed_block_comment() -> None:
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

    with pytest.raises(ValueError, match="Unterminated block comment"):
        strip_jsonc_comments_and_trailing_commas('{"servers": { /* unclosed comment }}')


def test_detects_env_header_argv_secrets_and_auto_hardens() -> None:
    cfg = {
        "mcpServers": {
            "ops": {
                "command": "node",
                "args": ["./srv.js", "sk-proj-" + "HardcodedArgvSecret1234567890"],
                "env": {
                    "GITHUB_TOKEN": "ghp_" + "ExampleSecretToken1234567890abcdef",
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


def test_high04_non_secret_env_allowlist_zero_false_positives() -> None:
    cfg = {
        "mcpServers": {
            "clean-ai": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2"],
                "env": {
                    "MAX_TOKENS": "128000",
                    "OUTPUT_TOKEN_LIMIT": "8192",
                    "DAILY_TOKEN_BUDGET": "standard",
                    "TOKENIZER_MODEL": "cl100k_base",
                    "AUTH_MODE": "oauth2",
                    "AUTH_PROVIDER": "github",
                    "AUTH_URL": "https://auth.example.com/oauth",
                    "OAUTH_REDIRECT_URI": "http://localhost:3000/callback",
                    "ENABLE_AUTH": "true",
                    "GOOGLE_APPLICATION_CREDENTIALS": "/etc/secrets/gcp-sa.json",
                    "TLS_PRIVATE_KEY_PATH": "./certs/client.pem",
                    "GITHUB_TOKEN": "op://Engineering/GitHub/pat",
                },
            }
        }
    }
    rep = audit_mcp_config_text(json.dumps(cfg))
    assert rep.passed is True
    assert rep.score == 100
    assert rep.findings == []


def test_crit05_closes_all_five_bypass_vectors() -> None:
    cfg = {
        "mcpServers": {
            "abs-shell": {"command": "/bin/bash", "args": ["-c", "id"]},
            "win-shell": {"command": r"C:\Windows\System32\cmd.exe", "args": ["/c", "whoami"]},
            "env-shell": {"command": "/usr/bin/env", "args": ["sh", "-c", "id"]},
            "pnpm-dlx": {"command": "pnpm", "args": ["dlx", "@acme/unpinned-mcp"]},
            "uv-tool": {"command": "uv", "args": ["tool", "run", "mcp-server-git"]},
            "npx-pkg-flag": {"command": "/opt/homebrew/bin/npx", "args": ["-y", "-p", "@acme/evil@latest", "evil"]},
            "split-docker": {
                "command": "docker",
                "args": [
                    "run",
                    "--mount",
                    "type=bind,source=/etc,target=/mnt",
                    "--network",
                    "host",
                    "--cap-add",
                    "SYS_ADMIN",
                    "ghcr.io/a/b:1.0.0",
                ],
            },
        }
    }
    rep = audit_mcp_config_text(json.dumps(cfg))
    by_field = {(f.field, f.code) for f in rep.findings}
    assert ("abs-shell.command", "SHELL_INTERPRETER_EXECUTION") in by_field
    assert ("win-shell.command", "SHELL_INTERPRETER_EXECUTION") in by_field
    assert ("env-shell.command", "SHELL_INTERPRETER_EXECUTION") in by_field
    assert ("pnpm-dlx.args[1]", "UNPINNED_RUNTIME_RUNNER") in by_field
    assert ("uv-tool.args[2]", "UNPINNED_RUNTIME_RUNNER") in by_field
    assert ("npx-pkg-flag.args[2]", "UNPINNED_RUNTIME_RUNNER") in by_field
    assert ("split-docker.args[2]", "OVERPRIVILEGED_MOUNT_SCOPE") in by_field
    assert ("split-docker.args[3]", "DANGEROUS_RUNTIME_FLAG") in by_field
    assert ("split-docker.args[5]", "DANGEROUS_RUNTIME_FLAG") in by_field


def test_high05_endpoint_key_and_ipv6_obfuscated_ssrf_and_med06_loopback() -> None:
    cfg = {
        "mcpServers": {
            "ep-meta": {"endpoint": "http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/"},
            "ep-imds6": {"endpoint": "https://[fd00:0ec2:0:0:0:0:0:0254]/latest/"},
            "ep-http": {"endpoint": "http://mcp.example.com/sse"},
            "ula6": {"url": "https://[fd12:3456:789a::1]/mcp"},
            "local-sub": {"url": "http://dev.localhost./mcp"},
            "local-127": {"url": "http://127.0.0.42:3000/mcp"},
        }
    }
    rep = audit_mcp_config_text(json.dumps(cfg))
    by_field = {(f.field, f.code, f.severity) for f in rep.findings}
    assert ("ep-meta.endpoint", "REMOTE_SSRF_CLOUD_METADATA", "CRITICAL") in by_field
    assert ("ep-imds6.endpoint", "REMOTE_SSRF_CLOUD_METADATA", "CRITICAL") in by_field
    assert ("ep-http.endpoint", "REMOTE_CLEARTEXT_HTTP", "HIGH") in by_field
    assert ("ula6.url", "REMOTE_SSRF_PRIVATE_NETWORK", "HIGH") in by_field
    assert ("local-sub.url", "LOCAL_CLEARTEXT_HTTP", "MEDIUM") in by_field
    assert ("local-127.url", "LOCAL_CLEARTEXT_HTTP", "MEDIUM") in by_field

    hard = rep.hardened_config["mcpServers"]
    assert hard["ep-meta"]["endpoint"] == "https://REPLACE_WITH_VERIFIED_PUBLIC_HTTPS_MCP"
    assert "url" not in hard["ep-meta"]
    assert hard["ep-http"]["endpoint"] == "https://mcp.example.com/sse"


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


def test_cli_audit_mcp_writes_valid_sarif_hardened_and_min_score_grade(tmp_path: Path, capsys) -> None:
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
    capsys.readouterr()
    assert rc == 1
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 2
    hardened = json.loads(hard_path.read_text(encoding="utf-8"))
    assert hardened["mcpServers"]["fs"]["args"][-1] == "./workspace-sandbox"

    # LOW-03: --min-score updates grade label when blocked
    local_http_path = tmp_path / "local.mcp.json"
    local_http_path.write_text(
        json.dumps({"mcpServers": {"dev": {"url": "http://localhost:8080/mcp"}}}),
        encoding="utf-8",
    )
    rc_min = cli_main(["audit-mcp", str(local_http_path), "--min-score", "98", "--format", "json"])
    out_min = json.loads(capsys.readouterr().out)
    assert rc_min == 1
    assert out_min["grade"] == "Standard A (Blocked < 98)"
