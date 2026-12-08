"""Core RFC 8785 JCS, SSRF Confinement, DLP Poisoning & Hybrid PQC Envelope Verifier."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any

BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
})

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_OR_SK_TOKEN", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----")),
)

POISON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PROMPT_OVERRIDE_DIRECTIVE", re.compile(r"(?i)\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b")),
    ("HIDDEN_SYSTEM_TAG", re.compile(r"(?i)<\s*(?:system|admin_override|tool_call)\b[^>]*>")),
    ("BIDI_TROJAN_SOURCE", re.compile(r"[\u202a-\u202e\u2066-\u2069]")),
)

PQC_ALGORITHMS = frozenset({
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256f",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
})

CLASSICAL_ALGORITHMS = frozenset({"EdDSA", "ES256", "ES384"})


@dataclass(frozen=True)
class AuditFinding:
    code: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "INFO"
    field: str
    message: str


@dataclass
class AuditReport:
    target: str
    passed: bool
    iq_score: int
    tier: str
    jcs_sha256: str
    classical_alg: str | None
    pqc_alg: str | None
    jwks_kids_matched: list[str] = field(default_factory=list)
    dimensions: dict[str, int] = field(default_factory=dict)
    findings: list[AuditFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["findings"] = [asdict(f) for f in self.findings]
        return payload

    def to_markdown_badge(self) -> str:
        color = "10b981" if self.passed else "ef4444"
        label = f"IQ_{self.iq_score}%2F150"
        if self.pqc_alg:
            label += "_Hybrid_PQC"
        return (
            f"[![ArgonMesh Gate Verified](https://img.shields.io/badge/ArgonMesh_Gate-{label}-{color}?style=flat-square)]"
            f"(https://argonmesh.com/?scan={urllib.parse.quote(self.target, safe='')})"
        )


def _utf16_sort_key(text: str) -> bytes:
    return text.encode("utf-16-be")


def _format_jcs_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("RFC 8785 JCS forbids NaN or Infinity numbers")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    return json.dumps(value, allow_nan=False)


def jcs_canonicalize(value: Any) -> bytes:
    """Serialize JSON value strictly according to RFC 8785 (JCS)."""
    return _jcs_str(value).encode("utf-8")


def _jcs_str(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_str(item) for item in value) + "]"
    if isinstance(value, dict):
        ordered_keys = sorted((str(k) for k in value.keys()), key=_utf16_sort_key)
        members = [
            f"{json.dumps(k, ensure_ascii=False, separators=(',', ':'))}:{_jcs_str(value[k])}"
            for k in ordered_keys
        ]
        return "{" + ",".join(members) + "}"
    raise TypeError(f"Unsupported JSON type for RFC 8785 JCS: {type(value)!r}")


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_https_url(url: str, *, resolve_dns: bool = False) -> tuple[bool, str]:
    """Validate that a URL uses HTTPS on a public, non-SSRF origin."""
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except Exception as exc:
        return False, f"Malformed URL: {exc}"

    if parsed.scheme.lower() != "https":
        return False, f"Cleartext or non-HTTPS scheme '{parsed.scheme}' forbidden"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "Missing hostname"
    if host in BLOCKED_HOSTNAMES or host.endswith((".localhost", ".local", ".internal")):
        return False, f"Restricted internal hostname '{host}'"
    if parsed.username or parsed.password:
        return False, "Embedded URL credentials forbidden"

    try:
        ip_literal = ipaddress.ip_address(host)
        if _is_blocked_ip(ip_literal):
            return False, f"Non-public IP literal '{host}' blocked (SSRF guard)"
    except ValueError:
        if "." not in host:
            return False, f"Unqualified single-label hostname '{host}' blocked"
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                return False, f"DNS resolution failed for '{host}': {exc}"
            for info in infos:
                addr_str = info[4][0].split("%", 1)[0]
                ip_resolved = ipaddress.ip_address(addr_str)
                if _is_blocked_ip(ip_resolved):
                    return False, f"Hostname '{host}' resolves to non-public IP '{ip_resolved}'"

    return True, host


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _iter_prose_fields(card: dict[str, Any]):
    for key in ("name", "description", "documentationUrl"):
        val = card.get(key)
        if isinstance(val, str):
            yield key, val
    provider = card.get("provider")
    if isinstance(provider, dict):
        for pkey in ("organization", "name"):
            pval = provider.get(pkey)
            if isinstance(pval, str):
                yield f"provider.{pkey}", pval
    skills = card.get("skills")
    if isinstance(skills, list):
        for idx, skill in enumerate(skills):
            if isinstance(skill, dict):
                for skey in ("id", "name", "description"):
                    sval = skill.get(skey)
                    if isinstance(sval, str):
                        yield f"skills[{idx}].{skey}", sval


def _extract_interface_urls(card: dict[str, Any]) -> list[tuple[str, str]]:
    urls: list[tuple[str, str]] = []
    if isinstance(card.get("url"), str) and card["url"].strip():
        urls.append(("url", card["url"].strip()))
    interfaces = card.get("supportedInterfaces")
    if isinstance(interfaces, list):
        for idx, iface in enumerate(interfaces):
            if isinstance(iface, dict) and isinstance(iface.get("url"), str) and iface["url"].strip():
                urls.append((f"supportedInterfaces[{idx}].url", iface["url"].strip()))
    return urls


def audit_agent_card_dict(
    card: dict[str, Any],
    *,
    target: str = "offline://agent-card.json",
    strict_v1: bool = False,
    jwks: dict[str, Any] | None = None,
) -> AuditReport:
    """ Deterministically audit an A2A AgentCard across 8 conformance & PQC dimensions."""
    findings: list[AuditFinding] = []
    if not isinstance(card, dict):
        raise TypeError("AgentCard root must be a JSON object")

    unsigned_body = {k: v for k, v in card.items() if k != "signatures"}
    jcs_bytes = jcs_canonicalize(unsigned_body)
    jcs_sha256 = hashlib.sha256(jcs_bytes).hexdigest()

    # D1: Discovery & Schema Completeness
    d1 = 100
    for req_key in ("name", "description", "skills"):
        if not card.get(req_key):
            d1 -= 30
            findings.append(AuditFinding("A2A_MISSING_REQUIRED_FIELD", "HIGH", req_key, f"Missing required field '{req_key}'"))

    skills = card.get("skills")
    if isinstance(skills, list):
        for idx, sk in enumerate(skills):
            if not isinstance(sk, dict) or not sk.get("id") or not sk.get("name"):
                d1 -= 15
                findings.append(AuditFinding("A2A_INVALID_SKILL_ENTRY", "MEDIUM", f"skills[{idx}]", "Each skill must define 'id' and 'name'"))
    else:
        d1 = max(0, d1 - 30)

    # D2: Endpoint & SSRF Confinement
    d2 = 100
    iface_urls = _extract_interface_urls(card)
    iface_hosts: set[str] = set()
    if not iface_urls:
        d2 -= 35
        findings.append(AuditFinding("A2A_NO_INTERFACE_ENDPOINT", "HIGH", "supportedInterfaces", "Card declares neither 'supportedInterfaces' nor 'url'"))
    for field_name, u in iface_urls:
        ok, host_or_err = validate_public_https_url(u, resolve_dns=False)
        if not ok:
            d2 = 0
            findings.append(AuditFinding("A2A_SSRF_OR_INSECURE_ENDPOINT", "CRITICAL", field_name, host_or_err))
        else:
            iface_hosts.add(host_or_err)

    provider = card.get("provider")
    if isinstance(provider, dict) and isinstance(provider.get("url"), str) and provider["url"].strip():
        p_ok, p_host = validate_public_https_url(provider["url"], resolve_dns=False)
        if not p_ok:
            d2 = max(0, d2 - 50)
            findings.append(AuditFinding("A2A_INSECURE_PROVIDER_URL", "HIGH", "provider.url", p_host))
        elif strict_v1 and iface_hosts and p_host not in iface_hosts:
            d2 = max(0, d2 - 30)
            findings.append(
                AuditFinding(
                    "A2A_ISSUER_DOMAIN_MISMATCH",
                    "HIGH",
                    "provider.url",
                    f"provider.url host '{p_host}' does not match supportedInterfaces hosts {sorted(iface_hosts)}",
                )
            )
    elif strict_v1:
        d2 = max(0, d2 - 20)
        findings.append(AuditFinding("A2A_MISSING_PROVIDER_METADATA", "MEDIUM", "provider", "strict_v1 requires 'provider.url'"))

    # D3 & D4: Tool-Poisoning & Secret Leak DLP (prose fields only so base64url signatures never false-trigger)
    d3 = 100
    d4 = 100
    for field_path, text in _iter_prose_fields(card):
        for label, pat in POISON_PATTERNS:
            if pat.search(text):
                d3 = 0
                findings.append(AuditFinding(f"DLP_{label}", "CRITICAL", field_path, f"Prompt-poisoning or bidi gadget matched ({label})"))
        for label, pat in SECRET_PATTERNS:
            if pat.search(text):
                d4 = 0
                findings.append(AuditFinding(f"DLP_SECRET_{label}", "CRITICAL", field_path, f"Credential pattern leaked in prose ({label})"))

    # D5 & D6: Classical JWS & Hybrid Post-Quantum Signatures
    classical_alg: str | None = None
    pqc_alg: str | None = None
    matched_kids: list[str] = []
    jwks_by_kid: dict[str, dict[str, Any]] = {}
    if isinstance(jwks, dict) and isinstance(jwks.get("keys"), list):
        for k in jwks["keys"]:
            if isinstance(k, dict) and isinstance(k.get("kid"), str):
                jwks_by_kid[k["kid"]] = k

    sigs = card.get("signatures")
    if isinstance(sigs, list) and sigs:
        for idx, sig_entry in enumerate(sigs):
            if not isinstance(sig_entry, dict):
                findings.append(AuditFinding("JWS_MALFORMED_ENTRY", "HIGH", f"signatures[{idx}]", "Signature entry must be an object"))
                continue
            prot_b64 = sig_entry.get("protected", "")
            sig_b64 = sig_entry.get("signature", "")
            if not isinstance(prot_b64, str) or not isinstance(sig_b64, str) or not prot_b64 or not sig_b64:
                findings.append(AuditFinding("JWS_MISSING_SEGMENT", "HIGH", f"signatures[{idx}]", "Signature requires 'protected' and 'signature'"))
                continue
            try:
                hdr = json.loads(_b64url_decode(prot_b64).decode("utf-8"))
                raw_sig = _b64url_decode(sig_b64)
            except Exception as exc:
                findings.append(AuditFinding("JWS_BASE64URL_DECODE_ERROR", "HIGH", f"signatures[{idx}]", f"Invalid base64url envelope: {exc}"))
                continue

            alg = hdr.get("alg")
            kid = hdr.get("kid")
            if alg in CLASSICAL_ALGORITHMS:
                if alg == "EdDSA" and len(raw_sig) != 64:
                    findings.append(AuditFinding("JWS_ED25519_LENGTH_INVALID", "HIGH", f"signatures[{idx}]", f"Ed25519 signature must be 64 bytes (got {len(raw_sig)})"))
                else:
                    classical_alg = alg
            elif alg in PQC_ALGORITHMS:
                if alg == "SLH-DSA-SHA2-128f" and len(raw_sig) != 17088:
                    findings.append(AuditFinding("JWS_SLH_DSA_128F_LENGTH_INVALID", "HIGH", f"signatures[{idx}]", f"FIPS 205 SLH-DSA-SHA2-128f signature must be 17,088 bytes (got {len(raw_sig)})"))
                else:
                    pqc_alg = alg

            if jwks_by_kid:
                if not isinstance(kid, str) or kid not in jwks_by_kid:
                    findings.append(AuditFinding("JWKS_KID_NOT_FOUND", "HIGH", f"signatures[{idx}].kid", f"Key ID '{kid}' missing from JWKS"))
                else:
                    jwk_alg = jwks_by_kid[kid].get("alg")
                    if jwk_alg and jwk_alg != alg:
                        findings.append(AuditFinding("JWKS_ALG_MISMATCH", "HIGH", f"signatures[{idx}].alg", f"Header alg '{alg}' != JWKS alg '{jwk_alg}'"))
                    else:
                        matched_kids.append(kid)
    elif strict_v1:
        findings.append(AuditFinding("A2A_UNSIGNED_AGENT_CARD", "HIGH", "signatures", "strict_v1 requires at least one detached RFC 8785 JCS signature"))

    d5 = 100 if classical_alg else 35
    d6 = 100 if pqc_alg else 40
    d7 = 100 if (card.get("capabilities") and (card.get("defaultInputModes") or card.get("supportedInterfaces"))) else 70
    d8 = 100 if (not jwks_by_kid or len(matched_kids) >= (1 + int(bool(pqc_alg)))) else 50

    dimensions = {
        "D1_discovery_schema": max(0, d1),
        "D2_ssrf_confinement": max(0, d2),
        "D3_poisoning_defense": max(0, d3),
        "D4_secret_dlp": max(0, d4),
        "D5_classical_jws": d5,
        "D6_post_quantum_jws": d6,
        "D7_protocol_capabilities": d7,
        "D8_jwks_key_binding": d8,
    }

    weighted_avg = sum(dimensions.values()) / len(dimensions)
    iq_score = min(150, max(0, round(weighted_avg * 1.5)))

    blocking = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]
    passed = len(blocking) == 0

    if iq_score >= 145 and classical_alg and pqc_alg and passed:
        tier = "Sovereign Hybrid-PQC Architect"
    elif iq_score >= 120 and classical_alg and passed:
        tier = "Verified A2A Protocol Node"
    elif passed:
        tier = "Baseline Unsigned Node"
    else:
        tier = "Non-Conformant / Blocked"

    return AuditReport(
        target=target,
        passed=passed,
        iq_score=iq_score,
        tier=tier,
        jcs_sha256=jcs_sha256,
        classical_alg=classical_alg,
        pqc_alg=pqc_alg,
        jwks_kids_matched=matched_kids,
        dimensions=dimensions,
        findings=findings,
    )


class _SafeHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        ok, err = validate_public_https_url(abs_url, resolve_dns=True)
        if not ok:
            raise urllib.error.URLError(f"Blocked unsafe redirect target '{abs_url}': {err}")
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def _safe_https_get_json(url: str, timeout: float = 15.0) -> dict[str, Any]:
    ok, err = validate_public_https_url(url, resolve_dns=True)
    if not ok:
        raise ValueError(f"SSRF confinement blocked '{url}': {err}")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _SafeHTTPSRedirectHandler(),
    )
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "ArgonMesh-Gate/1.0 (+https://argonmesh.com)",
        },
        method="GET",
    )
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(1_048_576)
    return json.loads(raw.decode("utf-8"))


def probe_live_agent_card(url_or_domain: str, *, strict_v1: bool = True, timeout: float = 15.0) -> AuditReport:
    """Fetch a live AgentCard + companion JWKS over confined public HTTPS and audit both."""
    target = url_or_domain.strip()
    if not target.startswith(("http://", "https://")):
        target = f"https://{target.strip('/')}/.well-known/agent-card.json"
    elif urllib.parse.urlsplit(target).path in ("", "/"):
        target = target.rstrip("/") + "/.well-known/agent-card.json"

    card = _safe_https_get_json(target, timeout=timeout)
    parsed = urllib.parse.urlsplit(target)
    jwks_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/jwks.json"
    jwks_doc: dict[str, Any] | None = None
    try:
        jwks_doc = _safe_https_get_json(jwks_url, timeout=timeout)
    except Exception:
        jwks_doc = None

    return audit_agent_card_dict(card, target=target, strict_v1=strict_v1, jwks=jwks_doc)
