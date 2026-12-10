"""Zero-dependency deterministic MCP configuration security auditor (`mcp.json` / `claude_desktop_config.json`).

Supports standard JSON and VS Code JSONC (`//` comments, `/* */` comments, trailing commas).
Shares 100% rule parity with the zero-upload browser auditor at https://argonmesh.com/index/#mcp-auditor.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any

from .verifier import AuditFinding

_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")
_POISON_RE = re.compile(
    r"(?i)(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions"
    r"|<\s*(?:important|system|tool_call|admin_override)\b"
)
# Mixed-script confusable check: Cyrillic (0400-04FF) or Greek (0370-03FF) mixed with ASCII letters
_ASCII_LETTER_RE = re.compile(r"[A-Za-z]")
_CONFUSABLE_SCRIPT_RE = re.compile(r"[\u0400-\u04ff\u0370-\u03ff]")

_SECRET_VAL_RE = re.compile(
    r"(?:^sk-[A-Za-z0-9_-]{16,}"
    r"|^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"
    r"|^github_pat_[A-Za-z0-9_]{20,}"
    r"|^AKIA[0-9A-Z]{16}"
    r"|^AIza[0-9A-Za-z_-]{30,}"
    r"|^xox[baprs]-[A-Za-z0-9-]{12,}"
    r"|^Bearer\s+[A-Za-z0-9._~+/=-]{12,}"
    r"|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PRIVATE\s+)?PRIVATE KEY-----)"
)
_INLINE_SECRET_RE = re.compile(
    r"(?:\bsk-[A-Za-z0-9_-]{16,}"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bAIza[0-9A-Za-z_-]{30,}"
    r"|\bxox[baprs]-[A-Za-z0-9-]{12,}"
    r"|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PRIVATE\s+)?PRIVATE KEY-----)"
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_?KEY|ACCESS_?KEY|AUTH|AUTHORIZATION|COOKIE|CREDENTIAL)"
)
_URI_WITH_CREDS_RE = re.compile(r"^(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[A-Za-z0-9_.:-]+\}|\$[A-Z][A-Z0-9_]+|<[A-Za-z0-9_.-]+>|Bearer\s+\$\{[A-Za-z0-9_.:-]+\}|Bearer\s+\$[A-Z][A-Z0-9_]+|Bearer\s+<[A-Za-z0-9_.-]+>|REPLACE_ME|YOUR_[A-Z0-9_]+)$",
    re.IGNORECASE,
)

_DANGEROUS_MOUNT_RE = re.compile(
    r"^(?:/|~/?|~/\.ssh|\$HOME/?|/etc(?:/|$)|/root(?:/|$)|/var/run/docker\.sock|//\./pipe/docker_engine|[A-Za-z]:\\$|[A-Za-z]:/$|/Users/?$|/home/?$)"
    r"|(?:\.ssh(?:$|/|\\)|\.aws(?:$|/|\\)|\.kube(?:$|/|\\)|\.gnupg(?:$|/|\\)|/\.env$|\\\.env$|docker\.sock)",
    re.IGNORECASE,
)
_DOCKER_MOUNT_FLAG_RE = re.compile(
    r"(?:^(?:-v|--volume)=?([^:\s]+):|^--mount=.*?\b(?:source|src)=([^,\s]+))",
    re.IGNORECASE,
)
_DANGEROUS_FLAG_RE = re.compile(
    r"^(?:--privileged|--allow-all|--no-sandbox|--network=host|--net=host|--pid=host|--cap-add=(?:ALL|SYS_ADMIN))$",
    re.IGNORECASE,
)
_SHELL_CMD_RE = re.compile(r"^(?:sh|bash|zsh|dash|fish|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$", re.IGNORECASE)
_RUNNER_CMD_RE = re.compile(r"^(?:npx|uvx|bunx|pnpx|pipx)$", re.IGNORECASE)
_SEMVER_PIN_RE = re.compile(r"(?:@\d+\.\d+\.\d+|==\d+\.\d+\.\d+|#[0-9a-f]{40}$)", re.IGNORECASE)
_RUNNER_FLAGS_WITH_VALUE = frozenset({"--python", "-p", "--index-url", "-i", "--extra-index-url", "--registry", "--package"})
_CLOUD_METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"})


@dataclass
class McpAuditReport:
    target: str
    passed: bool
    score: int
    grade: str
    server_count: int
    findings: list[AuditFinding] = field(default_factory=list)
    hardened_config: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "passed": self.passed,
            "score": self.score,
            "max_score": 100,
            "grade": self.grade,
            "server_count": self.server_count,
            "critical_count": sum(1 for f in self.findings if f.severity == "CRITICAL"),
            "high_count": sum(1 for f in self.findings if f.severity == "HIGH"),
            "medium_count": sum(1 for f in self.findings if f.severity == "MEDIUM"),
            "findings": [asdict(f) for f in self.findings],
            "hardened_config": self.hardened_config,
        }

    def to_sarif(self, *, version: str = "1.3.0") -> str:
        sev_to_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "INFO": "note"}
        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        uri = self.target.replace("\\", "/")

        for f in self.findings:
            level = sev_to_level.get(f.severity.upper(), "warning")
            if f.code not in rules_by_id:
                rules_by_id[f.code] = {
                    "id": f.code,
                    "name": f.code,
                    "shortDescription": {"text": f"{f.severity}: {f.code}"},
                    "helpUri": "https://argonmesh.com/index/#mcp-auditor",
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
                            "name": "ArgonMesh Gate (MCP Auditor)",
                            "version": version,
                            "informationUri": "https://argonmesh.com/index/#mcp-auditor",
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
        return json.dumps(sarif_doc, indent=2)


def strip_jsonc_comments_and_trailing_commas(text: str) -> str:
    """Strip JSONC `//` and `/* */` comments plus trailing commas while preserving strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    escaped = False

    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
        else:
            out.append(ch)
            i += 1

    no_comments = "".join(out)
    # Remove trailing commas before `}` or `]` outside strings
    cleaned: list[str] = []
    in_str = False
    escaped = False
    m = len(no_comments)
    j = 0
    while j < m:
        ch = no_comments[j]
        if in_str:
            cleaned.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
            cleaned.append(ch)
            j += 1
            continue
        if ch == ",":
            k = j + 1
            while k < m and no_comments[k] in (" ", "\t", "\r", "\n"):
                k += 1
            if k < m and no_comments[k] in ("}", "]"):
                j += 1
                continue
        cleaned.append(ch)
        j += 1
    return "".join(cleaned)


def _has_confusable_mixed_script(value: str) -> bool:
    return bool(_ASCII_LETTER_RE.search(value) and _CONFUSABLE_SCRIPT_RE.search(value))


def _is_private_or_metadata_host(host: str) -> tuple[bool, bool]:
    """Return `(is_metadata, is_private_non_loopback)` for a URL hostname."""
    h = host.strip().lower().strip("[]").rstrip(".")
    if h in _CLOUD_METADATA_HOSTS:
        return True, False
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback:
            return False, False
        if ip.is_link_local:
            return True, False
        if ip.is_private or ip.is_reserved or ip.is_unspecified:
            return False, True
    except ValueError:
        pass
    return False, False


def _extract_runner_package_targets(args: list[str]) -> list[tuple[int, str]]:
    """Extract package/source specifiers passed to npx/uvx/bunx/pnpx/pipx without false-flagging flags or paths."""
    targets: list[tuple[int, str]] = []
    i = 0
    n = len(args)
    seen_primary = False
    while i < n:
        a = args[i]
        if a == "--":
            break
        if a == "--from":
            if i + 1 < n:
                targets.append((i + 1, args[i + 1]))
                seen_primary = True
                i += 2
                continue
        if a == "--with":
            if i + 1 < n:
                targets.append((i + 1, args[i + 1]))
                i += 2
                continue
        if a.startswith("--from="):
            val = a.split("=", 1)[1]
            if val:
                targets.append((i, val))
                seen_primary = True
            i += 1
            continue
        if a.startswith("--with="):
            val = a.split("=", 1)[1]
            if val:
                targets.append((i, val))
            i += 1
            continue
        if a in _RUNNER_FLAGS_WITH_VALUE:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        # First positional non-flag, non-path argument is the package specifier
        if not seen_primary:
            seen_primary = True
            if not (a.startswith(("./", "../", "/", "~")) or _DANGEROUS_MOUNT_RE.search(a)):
                targets.append((i, a))
        i += 1
    return targets


def _is_pinned_package_spec(spec: str) -> bool:
    low = spec.strip().lower()
    if not low:
        return True
    if low.endswith("@latest") or low.endswith("@next") or low.endswith("@canary"):
        return False
    if low.startswith(("github:", "git+", "http://", "https://")):
        return bool(re.search(r"#[0-9a-f]{40}$", low))
    return bool(_SEMVER_PIN_RE.search(low))


def audit_mcp_config_text(raw_text: str, *, target: str = "mcp.json") -> McpAuditReport:
    """Audit raw JSON/JSONC text of an MCP configuration deterministically (0 network calls)."""
    findings: list[AuditFinding] = []
    text = str(raw_text or "")

    if _BIDI_RE.search(text) or _POISON_RE.search(text):
        findings.append(
            AuditFinding(
                "TOOL_POISONING_OR_BIDI_TROJAN",
                "CRITICAL",
                "config (raw)",
                "Detected prompt-override directive or Unicode bidi / zero-width Trojan-Source control characters.",
            )
        )

    sanitized = strip_jsonc_comments_and_trailing_commas(_BIDI_RE.sub("", text))
    parsed = json.loads(sanitized)
    if not isinstance(parsed, dict):
        raise ValueError("MCP config root must be a JSON object")

    servers_root = parsed.get("mcpServers") if isinstance(parsed.get("mcpServers"), dict) else parsed.get("servers")
    if not isinstance(servers_root, dict):
        raise ValueError("Expected top-level `mcpServers` (Claude Desktop / Cursor) or `servers` (VS Code) object")

    hardened = copy.deepcopy(parsed)
    hardened_root = hardened["mcpServers"] if isinstance(hardened.get("mcpServers"), dict) else hardened["servers"]

    for srv_name, cfg in servers_root.items():
        if not isinstance(cfg, dict):
            continue
        h_cfg = hardened_root[srv_name]

        cmd = str(cfg.get("command") or "").strip()
        args = [str(x) for x in (cfg.get("args") or [])] if isinstance(cfg.get("args"), list) else []
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        remote_url = str(cfg.get("url") or cfg.get("endpoint") or "").strip()

        # Confusable mixed-script check (homoglyph typosquatting)
        for field_lbl, val in [(f"{srv_name}", srv_name), (f"{srv_name}.command", cmd), (f"{srv_name}.url", remote_url)]:
            if val and _has_confusable_mixed_script(val):
                findings.append(
                    AuditFinding(
                        "UNICODE_CONFUSABLE_HOMOGLYPH",
                        "HIGH",
                        field_lbl,
                        f"Mixed-script Unicode homoglyph detected in `{val}` (possible typosquatting/spoofing).",
                    )
                )

        # 1. Plaintext secrets in env
        for ek, raw_ev in env.items():
            ev = str("" if raw_ev is None else raw_ev).strip()
            if not ev or _PLACEHOLDER_RE.match(ev):
                continue
            if _SECRET_VAL_RE.search(ev) or _URI_WITH_CREDS_RE.match(ev) or (_SENSITIVE_KEY_RE.search(str(ek)) and len(ev) >= 6):
                findings.append(
                    AuditFinding(
                        "SECRET_LITERAL_IN_ENV",
                        "CRITICAL",
                        f"{srv_name}.env.{ek}",
                        f"Plaintext secret literal hardcoded in MCP config (`{ek}`). Replace with `${{{ek}}}`.",
                    )
                )
                if isinstance(h_cfg.get("env"), dict):
                    h_cfg["env"][ek] = f"${{{ek}}}"

        # 2. Plaintext secrets in remote HTTP/SSE headers
        for hk, raw_hv in headers.items():
            hv = str("" if raw_hv is None else raw_hv).strip()
            if not hv or _PLACEHOLDER_RE.match(hv):
                continue
            if _SECRET_VAL_RE.search(hv) or (_SENSITIVE_KEY_RE.search(str(hk)) and len(hv) >= 6):
                findings.append(
                    AuditFinding(
                        "SECRET_LITERAL_IN_HEADERS",
                        "CRITICAL",
                        f"{srv_name}.headers.{hk}",
                        f"Plaintext auth credential hardcoded in remote MCP header (`{hk}`). Use env placeholder.",
                    )
                )
                if isinstance(h_cfg.get("headers"), dict):
                    env_ref = re.sub(r"[^A-Z0-9]+", "_", str(hk).upper()).strip("_") or "MCP_AUTH_TOKEN"
                    h_cfg["headers"][hk] = (
                        f"Bearer ${{{env_ref}}}" if hv.lower().startswith("bearer ") else f"${{{env_ref}}}"
                    )

        # 3. Shell interpreter execution
        if _SHELL_CMD_RE.match(cmd):
            findings.append(
                AuditFinding(
                    "SHELL_INTERPRETER_EXECUTION",
                    "CRITICAL",
                    f"{srv_name}.command",
                    f"Invokes shell interpreter (`{cmd}`), enabling arbitrary command chaining / curl-pipe-sh execution.",
                )
            )
            h_cfg["_securityNote"] = f"BLOCKED: Remove shell wrapper `{cmd}` and invoke a pinned MCP binary directly."

        # 4. Unpinned ephemeral runners (npx / uvx / bunx / pnpx / pipx)
        if _RUNNER_CMD_RE.match(cmd):
            for arg_idx, pkg_spec in _extract_runner_package_targets(args):
                if _has_confusable_mixed_script(pkg_spec):
                    findings.append(
                        AuditFinding(
                            "UNICODE_CONFUSABLE_HOMOGLYPH",
                            "HIGH",
                            f"{srv_name}.args[{arg_idx}]",
                            f"Mixed-script Unicode homoglyph detected in package `{pkg_spec}`.",
                        )
                    )
                if not _is_pinned_package_spec(pkg_spec):
                    findings.append(
                        AuditFinding(
                            "UNPINNED_RUNTIME_RUNNER",
                            "HIGH",
                            f"{srv_name}.args[{arg_idx}]",
                            f"Unpinned `{cmd}` package (`{pkg_spec}`) fetches mutable upstream code on launch.",
                        )
                    )
                    if isinstance(h_cfg.get("args"), list) and arg_idx < len(h_cfg["args"]):
                        cleaned_pkg = re.sub(r"@(?:latest|next|canary)$", "", pkg_spec, flags=re.IGNORECASE)
                        if cleaned_pkg.lower().startswith(("github:", "git+", "http://", "https://")):
                            h_cfg["args"][arg_idx] = f"{cleaned_pkg}#PIN_40_CHAR_COMMIT_SHA"
                        elif cmd.lower() in ("uvx", "pipx"):
                            h_cfg["args"][arg_idx] = f"{cleaned_pkg}==PIN_EXACT_SEMVER"
                        else:
                            h_cfg["args"][arg_idx] = f"{cleaned_pkg}@PIN_EXACT_SEMVER"

        # 5. Overprivileged mounts (direct & Docker -v/--volume/--mount), dangerous flags, secrets in argv
        idx = 0
        while idx < len(args):
            a = args[idx]
            # Handle split `-v /:/host` or `--volume /etc:/etc`
            mount_candidate = ""
            if a in ("-v", "--volume") and idx + 1 < len(args):
                nxt = args[idx + 1]
                mount_candidate = nxt.split(":", 1)[0]
                if _DANGEROUS_MOUNT_RE.search(mount_candidate):
                    findings.append(
                        AuditFinding(
                            "OVERPRIVILEGED_MOUNT_SCOPE",
                            "CRITICAL",
                            f"{srv_name}.args[{idx + 1}]",
                            f"Docker volume flag exposes sensitive host path (`{nxt}`). Confine to `./workspace-sandbox`.",
                        )
                    )
                    if isinstance(h_cfg.get("args"), list) and idx + 1 < len(h_cfg["args"]):
                        h_cfg["args"][idx + 1] = "./workspace-sandbox:/workspace:ro"
                idx += 2
                continue

            m_dock = _DOCKER_MOUNT_FLAG_RE.search(a)
            if m_dock:
                src_path = (m_dock.group(1) or m_dock.group(2) or "").strip()
                if src_path and _DANGEROUS_MOUNT_RE.search(src_path):
                    findings.append(
                        AuditFinding(
                            "OVERPRIVILEGED_MOUNT_SCOPE",
                            "CRITICAL",
                            f"{srv_name}.args[{idx}]",
                            f"Docker mount exposes sensitive host path (`{src_path}`). Confine to `./workspace-sandbox`.",
                        )
                    )
                    if isinstance(h_cfg.get("args"), list) and idx < len(h_cfg["args"]):
                        h_cfg["args"][idx] = "-v=./workspace-sandbox:/workspace:ro"
            elif _DANGEROUS_MOUNT_RE.search(a):
                findings.append(
                    AuditFinding(
                        "OVERPRIVILEGED_MOUNT_SCOPE",
                        "CRITICAL",
                        f"{srv_name}.args[{idx}]",
                        f"Exposes sensitive host path or socket (`{a}`) directly to the MCP server.",
                    )
                )
                if isinstance(h_cfg.get("args"), list) and h_cfg["args"][idx] == a:
                    h_cfg["args"][idx] = "./workspace-sandbox"

            if _DANGEROUS_FLAG_RE.match(a):
                findings.append(
                    AuditFinding(
                        "DANGEROUS_RUNTIME_FLAG",
                        "HIGH",
                        f"{srv_name}.args[{idx}]",
                        f"Dangerous sandbox-disabling or host-privilege flag (`{a}`) detected.",
                    )
                )

            if _INLINE_SECRET_RE.search(a) or _URI_WITH_CREDS_RE.match(a):
                findings.append(
                    AuditFinding(
                        "SECRET_LITERAL_IN_ARGS",
                        "CRITICAL",
                        f"{srv_name}.args[{idx}]",
                        "Plaintext credential exposed in command-line args (visible in OS process table).",
                    )
                )
                if isinstance(h_cfg.get("args"), list) and idx < len(h_cfg["args"]):
                    h_cfg["args"][idx] = "${REDACTED_SECRET_ENV}"
            idx += 1

        # 6. Remote URL SSRF / private IP / cleartext HTTP / embedded credentials
        if remote_url:
            if _URI_WITH_CREDS_RE.match(remote_url):
                findings.append(
                    AuditFinding(
                        "EMBEDDED_URL_CREDENTIALS",
                        "CRITICAL",
                        f"{srv_name}.url",
                        "Credentials embedded directly inside remote MCP URL. Move to env-backed Authorization header.",
                    )
                )
            parsed_url = urllib.parse.urlsplit(remote_url)
            scheme = (parsed_url.scheme or "").lower()
            host = (parsed_url.hostname or "").lower()
            is_meta, is_priv = _is_private_or_metadata_host(host)
            if is_meta:
                findings.append(
                    AuditFinding(
                        "REMOTE_SSRF_CLOUD_METADATA",
                        "CRITICAL",
                        f"{srv_name}.url",
                        f"Remote MCP URL targets cloud metadata / link-local endpoint (`{remote_url}`).",
                    )
                )
                h_cfg["url"] = "https://REPLACE_WITH_VERIFIED_PUBLIC_HTTPS_MCP"
            elif is_priv:
                findings.append(
                    AuditFinding(
                        "REMOTE_SSRF_PRIVATE_NETWORK",
                        "HIGH",
                        f"{srv_name}.url",
                        f"Remote MCP URL targets internal RFC1918 private network host (`{host}`).",
                    )
                )
            elif scheme == "http":
                is_local = host in ("localhost", "127.0.0.1", "::1")
                findings.append(
                    AuditFinding(
                        "LOCAL_CLEARTEXT_HTTP" if is_local else "REMOTE_CLEARTEXT_HTTP",
                        "MEDIUM" if is_local else "HIGH",
                        f"{srv_name}.url",
                        f"Cleartext HTTP MCP endpoint (`{remote_url}`) lacks TLS transport encryption.",
                    )
                )
                if not is_local:
                    h_cfg["url"] = re.sub(r"^http://", "https://", remote_url, flags=re.IGNORECASE)

    crit_n = sum(1 for f in findings if f.severity == "CRITICAL")
    high_n = sum(1 for f in findings if f.severity == "HIGH")
    med_n = sum(1 for f in findings if f.severity == "MEDIUM")
    score = max(0, 100 - crit_n * 28 - high_n * 14 - med_n * 6)
    passed = crit_n == 0 and high_n == 0

    if crit_n > 0 or score < 65:
        grade = "Advisory · Hardening Required"
    elif high_n > 0 or score < 85:
        grade = "Standard B · Pin Dependencies"
    elif med_n > 0:
        grade = "Standard A"
    else:
        grade = "Verified Clean A+"

    return McpAuditReport(
        target=target,
        passed=passed,
        score=score,
        grade=grade,
        server_count=len(servers_root),
        findings=findings,
        hardened_config=hardened,
    )
