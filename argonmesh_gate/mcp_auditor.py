"""Zero-dependency deterministic MCP configuration security auditor (`mcp.json` / `claude_desktop_config.json`).

Supports standard JSON and VS Code JSONC (`//` comments, `/* */` comments, trailing commas).
Shares 100% rule parity with the zero-upload browser auditor at https://argonmesh.com/index/#mcp-auditor.
"""

from __future__ import annotations

import copy
import json
import re
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any

from .verifier import AuditFinding

_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")
_POISON_RE = re.compile(
    r"(?i)(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions"
    r"|<\s*(?:important|system|tool_call|admin_override)(?:$|[^A-Za-z0-9_])"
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
    r"(?:(?:^|[^A-Za-z0-9_])sk-[A-Za-z0-9_-]{16,}"
    r"|(?:^|[^A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"
    r"|(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}"
    r"|(?:^|[^A-Za-z0-9_])AKIA[0-9A-Z]{16}(?:$|[^A-Za-z0-9_])"
    r"|(?:^|[^A-Za-z0-9_])AIza[0-9A-Za-z_-]{30,}"
    r"|(?:^|[^A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{12,}"
    r"|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PRIVATE\s+)?PRIVATE KEY-----)"
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_?KEY|ACCESS_?KEY|AUTH|AUTHORIZATION|COOKIE|CREDENTIAL)"
)
_NON_SECRET_KEY_RE = re.compile(
    r"(?i)^(?:MAX_TOKENS|.*_TOKENS|.*_TOKEN_LIMIT|.*_TOKEN_BUDGET|TOKENIZER.*"
    r"|AUTH_MODE|AUTH_TYPE|AUTH_PROVIDER|AUTH_METHOD|AUTH_FLOW|AUTH_URL|AUTH_ISSUER|AUTH_DOMAIN"
    r"|OAUTH_REDIRECT.*|ENABLE_AUTH)$"
)
_URI_WITH_CREDS_RE = re.compile(
    r"^(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[A-Za-z0-9_.:-]+\}|\$[A-Z][A-Z0-9_]+|<[A-Za-z0-9_.-]+>|Bearer\s+\$\{[A-Za-z0-9_.:-]+\}|Bearer\s+\$[A-Z][A-Z0-9_]+|Bearer\s+<[A-Za-z0-9_.-]+>|REPLACE_ME|YOUR_[A-Z0-9_]+)$",
    re.IGNORECASE,
)
_OP_REF_RE = re.compile(r"^op://[^\s]+$", re.IGNORECASE)
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_BOOL_LITERAL_RE = re.compile(r"^(?:true|false)$", re.IGNORECASE)
_SCHEME_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_FILE_SCHEME_RE = re.compile(r"^file://", re.IGNORECASE)
_JSON_OR_PEM_EXT_RE = re.compile(r"\.(?:json|pem)$", re.IGNORECASE)

_DANGEROUS_MOUNT_RE = re.compile(
    r"^(?:/|~/?|~/\.ssh|\$HOME/?|/etc(?:/|$)|/root(?:/|$)|/var/run/docker\.sock|//\./pipe/docker_engine|[A-Za-z]:\\$|[A-Za-z]:/$|/Users/?$|/home/?$)"
    r"|(?:\.ssh(?:$|/|\\)|\.aws(?:$|/|\\)|\.kube(?:$|/|\\)|\.gnupg(?:$|/|\\)|/\.env$|\\\.env$|docker\.sock)",
    re.IGNORECASE,
)
_DOCKER_MOUNT_FLAG_RE = re.compile(
    r"(?:^(?:-v|--volume)=?([A-Za-z]:[\\/][^:\s]*|[^:\s]+):|^--mount=.*?(?:^|,|=)\s*(?:source|src)=([^,\s]+))",
    re.IGNORECASE,
)
_SPLIT_MOUNT_SRC_RE = re.compile(r"(?:^|,)\s*(?:source|src)=([^,\s]+)", re.IGNORECASE)
_DANGEROUS_FLAG_RE = re.compile(
    r"^(?:--privileged|--allow-all|--no-sandbox|--network=host|--net=host|--pid=host|--cap-add=(?:ALL|SYS_ADMIN))$",
    re.IGNORECASE,
)
_SHELL_BASENAMES = frozenset({"sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh"})
_DIRECT_RUNNERS = frozenset({"npx", "uvx", "bunx", "pnpx", "pipx"})
_SEMVER_PIN_RE = re.compile(r"(?:@[0-9]+\.[0-9]+\.[0-9]+|==[0-9]+\.[0-9]+\.[0-9]+|#[0-9a-f]{40}$)", re.IGNORECASE)
_RUNNER_FLAGS_WITH_VALUE = frozenset({"--python", "--index-url", "-i", "--extra-index-url", "--registry"})

_HEX_PART_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_OCT_PART_RE = re.compile(r"^0[0-7]+$")
_HEXTET_RE = re.compile(r"^[0-9a-f]{1,4}$")
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[\\/]")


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

    def to_sarif(self, *, version: str = "1.3.1") -> str:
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
            closed = False
            while i + 1 < n:
                if text[i] == "*" and text[i + 1] == "/":
                    closed = True
                    i += 2
                    break
                i += 1
            if not closed:
                raise ValueError("Unterminated block comment in JSONC")
            out.append(" ")
        else:
            out.append(ch)
            i += 1

    no_comments = "".join(out)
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


def _is_benign_heuristic_value(val: str) -> bool:
    if _ASCII_DIGITS_RE.match(val) or _BOOL_LITERAL_RE.match(val) or _OP_REF_RE.match(val):
        return True
    if "\n" not in val and "\r" not in val and _JSON_OR_PEM_EXT_RE.search(val):
        if not _SCHEME_PREFIX_RE.match(val) or _FILE_SCHEME_RE.match(val):
            return True
    return False


def _normalize_cmd_base(cmd: str) -> str:
    s = cmd.strip()
    if not s:
        return ""
    parts = [p for p in re.split(r"[\\/]+", s) if p]
    if not parts:
        return ""
    base = parts[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat)$", "", base)


def _extract_env_subcommand_base(args: list[str]) -> str:
    i = 0
    n = len(args)
    while i < n:
        a = args[i].strip()
        if not a:
            i += 1
            continue
        if a == "--":
            if i + 1 < n:
                return _normalize_cmd_base(args[i + 1].strip().split()[0]) if args[i + 1].strip() else ""
            return ""
        if a in ("-u", "--unset", "-C", "--chdir", "-P"):
            i += 2
            continue
        if a in ("-S", "--split-string"):
            if i + 1 < n:
                for tok in args[i + 1].strip().split():
                    if not tok.startswith("-") and "=" not in tok:
                        return _normalize_cmd_base(tok)
            return ""
        if a.startswith("-S") or a.startswith("--split-string="):
            rest = a[2:] if a.startswith("-S") else a.split("=", 1)[1]
            for tok in rest.strip().split():
                if not tok.startswith("-") and "=" not in tok:
                    return _normalize_cmd_base(tok)
            i += 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        if "=" in a:
            i += 1
            continue
        return _normalize_cmd_base(a.split()[0])
    return ""


def _detect_runner(cmd_base: str, args: list[str]) -> tuple[str, int]:
    if cmd_base in _DIRECT_RUNNERS:
        return cmd_base, 0
    if cmd_base in ("pnpm", "yarn") and len(args) >= 1 and args[0].strip().lower() == "dlx":
        return cmd_base, 1
    if cmd_base == "uv" and len(args) >= 2 and args[0].strip().lower() == "tool" and args[1].strip().lower() == "run":
        return "uv", 2
    return "", -1


def _parse_obfuscated_ipv4_u32(host: str) -> int | None:
    if not host or ":" in host:
        return None
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals: list[int] = []
    for p in parts:
        if not p:
            return None
        if _HEX_PART_RE.match(p):
            vals.append(int(p, 16))
        elif _OCT_PART_RE.match(p):
            vals.append(int(p, 8))
        elif _ASCII_DIGITS_RE.match(p):
            vals.append(int(p, 10))
        else:
            return None
    for pv in vals[:-1]:
        if pv < 0 or pv > 255:
            return None
    max_last = (1 << (8 * (5 - len(vals)))) - 1
    if vals[-1] < 0 or vals[-1] > max_last:
        return None
    acc = 0
    for idx, pv in enumerate(vals[:-1]):
        acc |= pv << (8 * (3 - idx))
    acc |= vals[-1]
    return acc & 0xFFFFFFFF


def _parse_ipv6_words(host: str) -> list[int] | None:
    h = host.split("%", 1)[0]
    if ":" not in h or h.count("::") > 1:
        return None
    if "." in h:
        last_colon = h.rfind(":")
        if last_colon < 0:
            return None
        v4_tail = h[last_colon + 1 :]
        v4_parts = v4_tail.split(".")
        if len(v4_parts) != 4:
            return None
        octets: list[int] = []
        for p in v4_parts:
            if not _ASCII_DIGITS_RE.match(p):
                return None
            v = int(p, 10)
            if v < 0 or v > 255:
                return None
            octets.append(v)
        w6 = (octets[0] << 8) | octets[1]
        w7 = (octets[2] << 8) | octets[3]
        h = f"{h[:last_colon]}:{w6:x}:{w7:x}"

    if "::" in h:
        left_s, right_s = h.split("::", 1)
        left = left_s.split(":") if left_s else []
        right = right_s.split(":") if right_s else []
        missing = 8 - (len(left) + len(right))
        if missing < 1:
            return None
        groups = left + (["0"] * missing) + right
    else:
        groups = h.split(":")
        if len(groups) != 8:
            return None

    words: list[int] = []
    for g in groups:
        if not _HEXTET_RE.match(g):
            return None
        words.append(int(g, 16))
    return words


def _classify_ipv4_u32(u32: int) -> tuple[bool, bool, bool]:
    b0 = (u32 >> 24) & 0xFF
    b1 = (u32 >> 16) & 0xFF
    if (b0 == 169 and b1 == 254) or u32 == 0x646464C8:  # 169.254.0.0/16 or 100.100.100.200
        return True, False, False
    if b0 == 127:
        return False, False, True
    if (
        b0 == 10
        or (b0 == 172 and 16 <= b1 <= 31)
        or (b0 == 192 and b1 == 168)
        or (b0 == 100 and 64 <= b1 <= 127)
        or b0 == 0
    ):
        return False, True, False
    return False, False, False


def _classify_host(host: str) -> tuple[bool, bool, bool]:
    """Return `(is_metadata, is_private_network, is_loopback)` identically to Browser JS."""
    h = host.strip().lower().strip("[]").rstrip(".")
    if not h:
        return False, False, False
    if h == "metadata.google.internal":
        return True, False, False
    if h == "localhost" or h.endswith(".localhost"):
        return False, False, True

    v4_u32 = _parse_obfuscated_ipv4_u32(h)
    if v4_u32 is not None:
        return _classify_ipv4_u32(v4_u32)

    v6_words = _parse_ipv6_words(h)
    if v6_words is not None:
        if v6_words[:6] == [0, 0, 0, 0, 0, 0xFFFF]:
            return _classify_ipv4_u32(((v6_words[6] << 16) | v6_words[7]) & 0xFFFFFFFF)
        if v6_words == [0xFD00, 0x0EC2, 0, 0, 0, 0, 0, 0x0254]:
            return True, False, False
        if v6_words == [0, 0, 0, 0, 0, 0, 0, 1]:
            return False, False, True
        if (
            v6_words == [0, 0, 0, 0, 0, 0, 0, 0]
            or (v6_words[0] & 0xFFC0) == 0xFE80
            or (v6_words[0] & 0xFE00) == 0xFC00
        ):
            return False, True, False
        return False, False, False

    return False, False, False


def _extract_runner_package_targets(args: list[str], start_idx: int = 0) -> list[tuple[int, str]]:
    """Extract package/source specifiers passed to ephemeral runners without false-flagging flags or paths."""
    targets: list[tuple[int, str]] = []
    i = start_idx
    n = len(args)
    seen_primary = False
    while i < n:
        a = args[i]
        if a == "--":
            break
        if a in ("--from", "-p", "--package"):
            if i + 1 < n:
                targets.append((i + 1, args[i + 1]))
                seen_primary = True
                i += 2
            else:
                i += 1
            continue
        if a == "--with":
            if i + 1 < n:
                targets.append((i + 1, args[i + 1]))
                i += 2
            else:
                i += 1
            continue
        if a.startswith(("--from=", "--package=", "-p=")):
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


def _extract_volume_source(spec: str) -> str:
    if _WIN_DRIVE_PREFIX_RE.match(spec):
        colon_idx = spec.find(":", 2)
        return spec[:colon_idx] if colon_idx >= 0 else spec
    return spec.split(":", 1)[0]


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

    if isinstance(parsed.get("mcpServers"), dict):
        servers_root = parsed["mcpServers"]
        root_key = "mcpServers"
    elif isinstance(parsed.get("servers"), dict):
        servers_root = parsed["servers"]
        root_key = "servers"
    else:
        raise ValueError("Expected top-level `mcpServers` (Claude Desktop / Cursor) or `servers` (VS Code) object")

    hardened = copy.deepcopy(parsed)
    hardened_root = hardened[root_key]

    for srv_name, cfg in servers_root.items():
        if not isinstance(cfg, dict):
            continue
        h_cfg = hardened_root[srv_name]

        cmd = str(cfg.get("command") or "").strip()
        args = [str(x) for x in cfg["args"]] if isinstance(cfg.get("args"), list) else []
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}

        raw_u = cfg.get("url")
        raw_ep = cfg.get("endpoint")
        if isinstance(raw_u, str) and raw_u.strip():
            remote_url = raw_u.strip()
            url_key = "url"
        elif isinstance(raw_ep, str) and raw_ep.strip():
            remote_url = raw_ep.strip()
            url_key = "endpoint"
        else:
            remote_url = ""
            url_key = "url"

        # 0. Confusable mixed-script check (homoglyph typosquatting)
        for field_lbl, val in [(f"{srv_name}", srv_name), (f"{srv_name}.command", cmd), (f"{srv_name}.{url_key}", remote_url)]:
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
            ek_str = str(ek)
            ev = str("" if raw_ev is None else raw_ev).strip()
            if not ev or _PLACEHOLDER_RE.match(ev) or _OP_REF_RE.match(ev):
                continue
            heuristic_hit = (
                bool(_SENSITIVE_KEY_RE.search(ek_str))
                and not _NON_SECRET_KEY_RE.match(ek_str)
                and not _is_benign_heuristic_value(ev)
                and len(ev) >= 6
            )
            if _SECRET_VAL_RE.search(ev) or _URI_WITH_CREDS_RE.match(ev) or heuristic_hit:
                findings.append(
                    AuditFinding(
                        "SECRET_LITERAL_IN_ENV",
                        "CRITICAL",
                        f"{srv_name}.env.{ek_str}",
                        f"Plaintext secret literal hardcoded in MCP config (`{ek_str}`). Replace with `${{{ek_str}}}`.",
                    )
                )
                if isinstance(h_cfg.get("env"), dict):
                    h_cfg["env"][ek] = f"${{{ek_str}}}"

        # 2. Plaintext secrets in remote HTTP/SSE headers
        for hk, raw_hv in headers.items():
            hk_str = str(hk)
            hv = str("" if raw_hv is None else raw_hv).strip()
            if not hv or _PLACEHOLDER_RE.match(hv) or _OP_REF_RE.match(hv):
                continue
            heuristic_hit = (
                bool(_SENSITIVE_KEY_RE.search(hk_str))
                and not _NON_SECRET_KEY_RE.match(hk_str)
                and not _is_benign_heuristic_value(hv)
                and len(hv) >= 6
            )
            if _SECRET_VAL_RE.search(hv) or heuristic_hit:
                findings.append(
                    AuditFinding(
                        "SECRET_LITERAL_IN_HEADERS",
                        "CRITICAL",
                        f"{srv_name}.headers.{hk_str}",
                        f"Plaintext auth credential hardcoded in remote MCP header (`{hk_str}`). Use env placeholder.",
                    )
                )
                if isinstance(h_cfg.get("headers"), dict):
                    env_ref = re.sub(r"[^A-Z0-9]+", "_", hk_str.upper()).strip("_") or "MCP_AUTH_TOKEN"
                    h_cfg["headers"][hk] = (
                        f"Bearer ${{{env_ref}}}" if hv.lower().startswith("bearer ") else f"${{{env_ref}}}"
                    )

        # 3. Shell interpreter execution (normalized basename + `env` shell wrapper)
        cmd_base = _normalize_cmd_base(cmd)
        is_shell = cmd_base in _SHELL_BASENAMES or (
            cmd_base == "env" and _extract_env_subcommand_base(args) in _SHELL_BASENAMES
        )
        if is_shell:
            findings.append(
                AuditFinding(
                    "SHELL_INTERPRETER_EXECUTION",
                    "CRITICAL",
                    f"{srv_name}.command",
                    f"Invokes shell interpreter (`{cmd}`), enabling arbitrary command chaining / curl-pipe-sh execution.",
                )
            )
            h_cfg["_securityNote"] = f"BLOCKED: Remove shell wrapper `{cmd}` and invoke a pinned MCP binary directly."

        # 4. Unpinned ephemeral runners (npx / uvx / bunx / pnpx / pipx / pnpm dlx / yarn dlx / uv tool run)
        runner_kind, runner_start = _detect_runner(cmd_base, args)
        if runner_kind:
            for arg_idx, pkg_spec in _extract_runner_package_targets(args, start_idx=runner_start):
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
                        elif runner_kind in ("uvx", "pipx", "uv"):
                            h_cfg["args"][arg_idx] = f"{cleaned_pkg}==PIN_EXACT_SEMVER"
                        else:
                            h_cfg["args"][arg_idx] = f"{cleaned_pkg}@PIN_EXACT_SEMVER"

        # 5. Overprivileged mounts (direct & Docker -v/--volume/--mount), dangerous flags, secrets in argv
        idx = 0
        while idx < len(args):
            a = args[idx]
            alow = a.lower()
            if a in ("-v", "--volume") and idx + 1 < len(args):
                nxt = args[idx + 1]
                mount_candidate = _extract_volume_source(nxt)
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

            if alow == "--mount" and idx + 1 < len(args):
                nxt = args[idx + 1]
                m_split = _SPLIT_MOUNT_SRC_RE.search(nxt)
                src_split = m_split.group(1).strip("'\"") if m_split else ""
                if src_split and _DANGEROUS_MOUNT_RE.search(src_split):
                    findings.append(
                        AuditFinding(
                            "OVERPRIVILEGED_MOUNT_SCOPE",
                            "CRITICAL",
                            f"{srv_name}.args[{idx + 1}]",
                            f"Docker mount flag exposes sensitive host path (`{src_split}`). Confine to `./workspace-sandbox`.",
                        )
                    )
                    if isinstance(h_cfg.get("args"), list) and idx + 1 < len(h_cfg["args"]):
                        h_cfg["args"][idx + 1] = "type=bind,source=./workspace-sandbox,target=/workspace,readonly"
                idx += 2
                continue

            m_dock = _DOCKER_MOUNT_FLAG_RE.search(a)
            if m_dock:
                src_path = (m_dock.group(1) or m_dock.group(2) or "").strip().strip("'\"")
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

            if alow in ("--network", "--net", "--pid") and idx + 1 < len(args) and args[idx + 1].strip().lower() == "host":
                findings.append(
                    AuditFinding(
                        "DANGEROUS_RUNTIME_FLAG",
                        "HIGH",
                        f"{srv_name}.args[{idx}]",
                        f"Dangerous host-namespace sharing flag (`{a} {args[idx + 1]}`) detected.",
                    )
                )
                idx += 2
                continue

            if alow == "--cap-add" and idx + 1 < len(args) and args[idx + 1].strip().upper() in ("ALL", "SYS_ADMIN"):
                findings.append(
                    AuditFinding(
                        "DANGEROUS_RUNTIME_FLAG",
                        "HIGH",
                        f"{srv_name}.args[{idx}]",
                        f"Dangerous container capability escalation (`{a} {args[idx + 1]}`) detected.",
                    )
                )
                idx += 2
                continue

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
                        f"{srv_name}.{url_key}",
                        "Credentials embedded directly inside remote MCP URL. Move to env-backed Authorization header.",
                    )
                )
            try:
                parsed_url = urllib.parse.urlsplit(remote_url)
                scheme = (parsed_url.scheme or "").lower()
                host = (parsed_url.hostname or "").lower()
            except Exception:
                scheme = "http" if remote_url.lower().startswith("http://") else ""
                host = ""

            is_meta, is_priv, is_local = _classify_host(host)
            if is_meta:
                findings.append(
                    AuditFinding(
                        "REMOTE_SSRF_CLOUD_METADATA",
                        "CRITICAL",
                        f"{srv_name}.{url_key}",
                        f"Remote MCP URL targets cloud metadata / link-local endpoint (`{remote_url}`).",
                    )
                )
                h_cfg[url_key] = "https://REPLACE_WITH_VERIFIED_PUBLIC_HTTPS_MCP"
            elif is_priv:
                findings.append(
                    AuditFinding(
                        "REMOTE_SSRF_PRIVATE_NETWORK",
                        "HIGH",
                        f"{srv_name}.{url_key}",
                        f"Remote MCP URL targets internal private/non-public network host (`{host}`).",
                    )
                )
            elif scheme == "http":
                findings.append(
                    AuditFinding(
                        "LOCAL_CLEARTEXT_HTTP" if is_local else "REMOTE_CLEARTEXT_HTTP",
                        "MEDIUM" if is_local else "HIGH",
                        f"{srv_name}.{url_key}",
                        f"Cleartext HTTP MCP endpoint (`{remote_url}`) lacks TLS transport encryption.",
                    )
                )
                if not is_local:
                    h_cfg[url_key] = re.sub(r"^http://", "https://", remote_url, flags=re.IGNORECASE)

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
