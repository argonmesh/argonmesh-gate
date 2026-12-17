"""Zero-dependency live x402 v2 conformance prober & hash-chained proxy audit log verifier.

Implements deterministic, zero-spend x402 v2 HTTP challenge/security checks
(inspired by `atsp-protocol/x402-conformance`) plus RFC 8785 JCS + SHA-256
hash-chain verification for JSONL audit logs emitted by `argonmesh-proxy v1.2.0+`.

Hard Invariants:
  - Python 3.10+ stdlib only (0 third-party dependencies).
  - SSRF confinement via `validate_public_https_url` unless `allow_private=True`.
  - Direct connections via `urllib.request.build_opener(urllib.request.ProxyHandler({}), ...)`.
  - SPEC_CLASS_09: monetary amounts in `accepts[*]` must be canonical non-negative
    integer strings (`0` or `[1-9][0-9]*`) — floats, scientific notation, negatives,
    and non-strings are rejected.
  - SPEC_CLASS_13 / CWE-347: fail-closed on malformed payment headers, unexpected
    `2xx` bypasses, `5xx` crashes, or tampered/reordered/deleted audit log chains.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import math
import pathlib
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any

from . import __version__
from .verifier import jcs_canonicalize, validate_public_https_url

MAX_PAYMENT_REQUIRED_HEADER_BYTES = 8192
MAX_PROBE_RESPONSE_BYTES = 1_048_576  # 1 MiB
MAX_AUDIT_LINE_BYTES = 1_048_576  # 1 MiB
GENESIS_AUDIT_SHA256 = "sha256:" + ("0" * 64)

_SHA256_PREF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_CAIP2_NETWORK_RE = re.compile(r"^(?:eip155:[1-9][0-9]*|solana:[A-Za-z0-9_-]{1,64})$")
_CANONICAL_NONNEG_INT_STR_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_HSTS_MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*([0-9]+)\b", re.IGNORECASE)
_B64_STD_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=]+$")
_B64_URL_CHARS_RE = re.compile(r"^[A-Za-z0-9_-]+=*$")

_PENALTY_BY_CHECK: dict[str, int] = {
    "X402-P1-CHALLENGE": 30,
    "X402-P1-HSTS": 10,
    "X402-P6-HEADER-SIZE": 20,
    "X402-SPEC09-INTEGER-AMOUNT": 25,
    "X402-P10-WELL-KNOWN": 15,
    "X402-R24-MALFORMED-RESILIENCE": 25,
    "X402-NOTARY-CHAIN": 20,
}


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant forbidden: {token!r}")


def _md_cell(value: str) -> str:
    cleaned = value.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    cleaned = "".join(ch for ch in cleaned if ch >= " " or ch == "\t")
    return cleaned.replace("|", "\\|").strip()


@dataclass(frozen=True)
class X402ProbeCheck:
    id: str
    status: str  # "PASS" | "FAIL" | "WARN" | "ADVISORY"
    severity: str  # "INFO" | "MEDIUM" | "HIGH" | "CRITICAL"
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class X402ProbeReport:
    target: str
    origin: str
    passed: bool
    score: int
    checks: list[X402ProbeCheck] = field(default_factory=list)
    http_status: int | None = None
    payment_required_bytes: int | None = None
    x402_version: int | None = None
    accepts_count: int = 0
    notary_verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "target": self.target,
            "origin": self.origin,
            "passed": self.passed,
            "score": self.score,
            "max_score": 100,
            "http_status": self.http_status,
            "payment_required_bytes": self.payment_required_bytes,
            "x402_version": self.x402_version,
            "accepts_count": self.accepts_count,
            "notary_verified": self.notary_verified,
            "checks": [asdict(c) for c in self.checks],
        }

    def to_text(self) -> str:
        verdict = "PASS" if self.passed else "FAIL"
        lines = [
            f"[ArgonMesh Gate v{__version__} · x402 Prober] {verdict} | {self.score}/100",
            f"  Target  : {self.target}",
            f"  Origin  : {self.origin}",
            f"  HTTP    : {self.http_status if self.http_status is not None else 'N/A'} | "
            f"x402_version={self.x402_version if self.x402_version is not None else 'N/A'} | "
            f"header_bytes={self.payment_required_bytes if self.payment_required_bytes is not None else 'N/A'} | "
            f"accepts={self.accepts_count}",
            "  Checks  :",
        ]
        for chk in self.checks:
            lines.append(f"    - [{chk.status}] {chk.id} ({chk.severity}): {chk.detail}")
        return "\n".join(lines)

    def to_markdown(self) -> str:
        verdict = "PASS" if self.passed else "FAIL"
        status_disp = self.http_status if self.http_status is not None else "N/A"
        bytes_disp = self.payment_required_bytes if self.payment_required_bytes is not None else "N/A"
        lines = [
            f"### ArgonMesh Gate x402 v2 Conformance Report (`v{__version__}`) — **{verdict}** (`{self.score}/100`)",
            "",
            f"- **Target:** `{_md_cell(self.target)}`",
            f"- **Origin:** `{_md_cell(self.origin)}`",
            f"- **Initial HTTP Status:** `{status_disp}` · "
            f"**Header Size:** `{bytes_disp} B` · "
            f"**Accepts:** `{self.accepts_count}`",
            "",
            "| Check | Status | Severity | Detail |",
            "| :--- | :---: | :---: | :--- |",
        ]
        for chk in self.checks:
            lines.append(
                f"| `{_md_cell(chk.id)}` | **{chk.status}** | `{_md_cell(chk.severity)}` | {_md_cell(chk.detail)} |"
            )
        return "\n".join(lines)


@dataclass
class AuditLogChainResult:
    path: str
    valid: bool
    entries_checked: int
    head_sha256: str
    first_broken_line: int | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "path": self.path,
            "valid": self.valid,
            "entries_checked": self.entries_checked,
            "head_sha256": self.head_sha256,
            "first_broken_line": self.first_broken_line,
            "errors": list(self.errors),
        }

    def to_text(self) -> str:
        verdict = "PASS" if self.valid else "FAIL"
        header = (
            f"[ArgonMesh Gate v{__version__} · Audit Log] {verdict} | "
            f"entries={self.entries_checked} | head={self.head_sha256}"
        )
        lines = [
            header,
            f"  Path    : {self.path}",
        ]
        if self.first_broken_line is not None:
            lines.append(f"  Broken  : line {self.first_broken_line}")
        if self.errors:
            lines.append("  Errors  :")
            for err in self.errors:
                lines.append(f"    - {err}")
        else:
            lines.append("  Errors  : 0")
        return "\n".join(lines)


class _SafeProbeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(self, *, allow_private: bool) -> None:
        super().__init__()
        self._allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        try:
            _validate_probe_url(abs_url, allow_private=self._allow_private, resolve_dns=not self._allow_private)
        except ValueError as exc:
            raise urllib.error.URLError(f"Blocked unsafe redirect target '{abs_url}': {exc}") from exc
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


@dataclass(frozen=True)
class _HTTPProbeResponse:
    status: int | None
    headers: dict[str, str]
    body: bytes
    error: str | None = None

    def get_header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


def _validate_probe_url(url: str, *, allow_private: bool, resolve_dns: bool) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Target URL must be a non-empty string")
    cleaned = url.strip()
    if not allow_private:
        ok, host_or_err = validate_public_https_url(cleaned, resolve_dns=resolve_dns)
        if not ok:
            raise ValueError(f"SSRF confinement blocked '{cleaned}': {host_or_err}")
        return urllib.parse.urlsplit(cleaned)

    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except Exception as exc:
        raise ValueError(f"Malformed URL '{cleaned}': {exc}") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'; expected http or https")
    if not (parsed.hostname or "").strip():
        raise ValueError("Missing hostname in URL")
    if parsed.username or parsed.password:
        raise ValueError("Embedded URL credentials forbidden")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL '{cleaned}': {exc}") from exc
    return parsed


def _build_direct_opener(*, allow_private: bool) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _SafeProbeRedirectHandler(allow_private=allow_private),
    )


def _http_get(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    timeout: float,
    extra_headers: dict[str, str] | None = None,
) -> _HTTPProbeResponse:
    headers = {
        "Accept": "application/json",
        "User-Agent": f"ArgonMesh-Gate/{__version__} (+https://argonmesh.com)",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_PROBE_RESPONSE_BYTES + 1)
            if len(raw) > MAX_PROBE_RESPONSE_BYTES:
                return _HTTPProbeResponse(
                    status=getattr(resp, "status", 200),
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    body=b"",
                    error=f"Response exceeded {MAX_PROBE_RESPONSE_BYTES}-byte safety limit",
                )
            return _HTTPProbeResponse(
                status=int(getattr(resp, "status", 200)),
                headers={k.lower(): v for k, v in resp.headers.items()},
                body=raw,
            )
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_PROBE_RESPONSE_BYTES + 1)
        except Exception:
            raw = b""
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        code = int(exc.code)
        try:
            exc.close()
        except Exception:
            pass
        if len(raw) > MAX_PROBE_RESPONSE_BYTES:
            return _HTTPProbeResponse(
                status=code,
                headers=hdrs,
                body=b"",
                error=f"Error response exceeded {MAX_PROBE_RESPONSE_BYTES}-byte safety limit",
            )
        return _HTTPProbeResponse(status=code, headers=hdrs, body=raw)
    except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, ValueError) as exc:
        return _HTTPProbeResponse(status=None, headers={}, body=b"", error=str(exc))


def _decode_payment_required_header(raw_header: str) -> tuple[dict[str, Any] | None, str | None]:
    trimmed = raw_header.strip()
    if not trimmed:
        return None, "Empty PAYMENT-REQUIRED header"

    decoded_bytes: bytes | None = None
    if _B64_STD_CHARS_RE.match(trimmed):
        padded = trimmed + ("=" * ((-len(trimmed)) % 4))
        try:
            decoded_bytes = base64.b64decode(padded.encode("ascii"), validate=True)
        except Exception as exc:
            return None, f"Invalid base64 encoding in PAYMENT-REQUIRED: {exc}"
    elif _B64_URL_CHARS_RE.match(trimmed):
        padded = trimmed + ("=" * ((-len(trimmed)) % 4))
        try:
            decoded_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        except Exception as exc:
            return None, f"Invalid base64url encoding in PAYMENT-REQUIRED: {exc}"
    else:
        return None, "PAYMENT-REQUIRED contains non-base64 characters"

    try:
        parsed = json.loads(decoded_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
    except Exception as exc:
        return None, f"PAYMENT-REQUIRED decoded payload is not valid UTF-8 JSON: {exc}"

    if not isinstance(parsed, dict):
        return None, f"PAYMENT-REQUIRED decoded JSON must be an object, got {type(parsed).__name__}"
    return parsed, None


def _normalize_url_key(url: str, origin: str) -> tuple[str, str, str] | None:
    raw = url.strip()
    if not raw:
        return None
    full = urllib.parse.urljoin(origin + "/", raw)
    try:
        parsed = urllib.parse.urlsplit(full)
        port = parsed.port
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if scheme not in ("http", "https") or not host:
        return None
    default_port = 443 if scheme == "https" else 80
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = host_fmt if (port is None or port == default_port) else f"{host_fmt}:{port}"
    path = parsed.path.rstrip("/") or "/"
    return (scheme, netloc, path)


def _check_hsts(scheme: str, headers: dict[str, str], *, transport_error: str | None = None) -> X402ProbeCheck:
    if transport_error is not None:
        return X402ProbeCheck(
            id="X402-P1-HSTS",
            status="FAIL" if scheme == "https" else "ADVISORY",
            severity="HIGH" if scheme == "https" else "INFO",
            detail=f"Could not inspect Strict-Transport-Security due to initial request error: {transport_error}",
            evidence={"scheme": scheme, "hsts": None},
        )
    hsts = headers.get("strict-transport-security", "").strip()
    if scheme == "https":
        if not hsts:
            return X402ProbeCheck(
                id="X402-P1-HSTS",
                status="FAIL",
                severity="HIGH",
                detail="Missing Strict-Transport-Security header on HTTPS origin.",
                evidence={"scheme": scheme, "hsts": None},
            )
        m = _HSTS_MAX_AGE_RE.search(hsts)
        if not m or int(m.group(1)) <= 0:
            return X402ProbeCheck(
                id="X402-P1-HSTS",
                status="WARN",
                severity="MEDIUM",
                detail=f"Strict-Transport-Security header lacks positive max-age directive: '{hsts}'.",
                evidence={"scheme": scheme, "hsts": hsts},
            )
        return X402ProbeCheck(
            id="X402-P1-HSTS",
            status="PASS",
            severity="INFO",
            detail=f"Strict-Transport-Security enforced ({hsts}).",
            evidence={"scheme": scheme, "hsts": hsts, "max_age": int(m.group(1))},
        )

    if hsts:
        return X402ProbeCheck(
            id="X402-P1-HSTS",
            status="PASS",
            severity="INFO",
            detail=f"Strict-Transport-Security header present on local HTTP target ({hsts}).",
            evidence={"scheme": scheme, "hsts": hsts},
        )
    return X402ProbeCheck(
        id="X402-P1-HSTS",
        status="ADVISORY",
        severity="INFO",
        detail=(
            "HTTP localhost target (--allow-private): "
            "Strict-Transport-Security omitted (enforced on HTTPS origins)."
        ),
        evidence={"scheme": scheme, "hsts": None},
    )


def _check_accepts_spec09(decoded_payload: dict[str, Any] | None) -> tuple[X402ProbeCheck, int]:
    if decoded_payload is None:
        return (
            X402ProbeCheck(
                id="X402-SPEC09-INTEGER-AMOUNT",
                status="FAIL",
                severity="CRITICAL",
                detail="Cannot verify accepts[] monetary invariants: PAYMENT-REQUIRED payload unavailable.",
                evidence={},
            ),
            0,
        )

    accepts = decoded_payload.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        return (
            X402ProbeCheck(
                id="X402-SPEC09-INTEGER-AMOUNT",
                status="FAIL",
                severity="CRITICAL",
                detail="PAYMENT-REQUIRED 'accepts' must be a non-empty JSON array.",
                evidence={"accepts_type": type(accepts).__name__},
            ),
            0,
        )

    violations: list[str] = []
    networks: list[str] = []
    for idx, entry in enumerate(accepts):
        if not isinstance(entry, dict):
            violations.append(f"accepts[{idx}] must be an object")
            continue

        network = entry.get("network")
        if not isinstance(network, str) or not _CAIP2_NETWORK_RE.match(network):
            violations.append(
                f"accepts[{idx}].network={network!r} invalid (expected CAIP-2 eip155:<id> or solana:<ref>)"
            )
        else:
            networks.append(network)

        for req_field in ("payTo", "asset"):
            val = entry.get(req_field)
            if not isinstance(val, str) or not val.strip() or val != val.strip() or any(ch.isspace() for ch in val):
                violations.append(f"accepts[{idx}].{req_field} missing or malformed")

        amount_present = "amount" in entry
        max_present = "maxAmountRequired" in entry
        if not amount_present and not max_present:
            violations.append(f"accepts[{idx}] missing both 'amount' and 'maxAmountRequired'")
            continue

        validated_amounts: dict[str, str] = {}
        for amt_key in ("amount", "maxAmountRequired"):
            if amt_key not in entry:
                continue
            amt_val = entry[amt_key]
            if not isinstance(amt_val, str) or not _CANONICAL_NONNEG_INT_STR_RE.match(amt_val):
                violations.append(
                    f"accepts[{idx}].{amt_key}={amt_val!r} violates SPEC_CLASS_09 "
                    "(must be a canonical non-negative integer string, no floats/scientific notation)"
                )
            else:
                validated_amounts[amt_key] = amt_val

        if (
            "amount" in validated_amounts
            and "maxAmountRequired" in validated_amounts
            and validated_amounts["amount"] != validated_amounts["maxAmountRequired"]
        ):
            violations.append(
                f"accepts[{idx}] mismatch between amount='{validated_amounts['amount']}' "
                f"and maxAmountRequired='{validated_amounts['maxAmountRequired']}'"
            )

    if violations:
        return (
            X402ProbeCheck(
                id="X402-SPEC09-INTEGER-AMOUNT",
                status="FAIL",
                severity="CRITICAL",
                detail="; ".join(violations),
                evidence={"accepts_count": len(accepts), "violations": violations},
            ),
            len(accepts),
        )

    return (
        X402ProbeCheck(
            id="X402-SPEC09-INTEGER-AMOUNT",
            status="PASS",
            severity="INFO",
            detail=(
                f"All {len(accepts)} accepts[] entry/entries pass CAIP-2 network, "
                "payTo/asset, and SPEC_CLASS_09 integer-string amount invariants."
            ),
            evidence={"accepts_count": len(accepts), "networks": networks},
        ),
        len(accepts),
    )


def _check_well_known(
    opener: urllib.request.OpenerDirector,
    *,
    origin: str,
    target_url: str,
    timeout: float,
) -> X402ProbeCheck:
    wk_url = f"{origin}/.well-known/x402"
    resp = _http_get(opener, wk_url, timeout=timeout)
    if resp.error:
        return X402ProbeCheck(
            id="X402-P10-WELL-KNOWN",
            status="FAIL",
            severity="HIGH",
            detail=f"Failed fetching {wk_url}: {resp.error}",
            evidence={"url": wk_url},
        )
    if resp.status != 200:
        return X402ProbeCheck(
            id="X402-P10-WELL-KNOWN",
            status="FAIL",
            severity="HIGH",
            detail=f"Expected HTTP 200 from {wk_url}, got HTTP {resp.status}.",
            evidence={"url": wk_url, "http_status": resp.status},
        )
    try:
        doc = json.loads(resp.body.decode("utf-8"), parse_constant=_reject_json_constant)
    except Exception as exc:
        return X402ProbeCheck(
            id="X402-P10-WELL-KNOWN",
            status="FAIL",
            severity="HIGH",
            detail=f"Invalid JSON at {wk_url}: {exc}",
            evidence={"url": wk_url},
        )
    if not isinstance(doc, dict):
        return X402ProbeCheck(
            id="X402-P10-WELL-KNOWN",
            status="FAIL",
            severity="HIGH",
            detail=f"Expected JSON object at {wk_url}, got {type(doc).__name__}.",
            evidence={"url": wk_url},
        )

    resources = doc.get("resources")
    if not isinstance(resources, list) or not resources:
        return X402ProbeCheck(
            id="X402-P10-WELL-KNOWN",
            status="FAIL",
            severity="HIGH",
            detail=f"{wk_url} missing non-empty 'resources' list.",
            evidence={"url": wk_url},
        )

    target_key = _normalize_url_key(target_url, origin)
    listed_keys: set[tuple[str, str, str]] = set()
    for item in resources:
        raw_ref: str | None = None
        if isinstance(item, str):
            raw_ref = item
        elif isinstance(item, dict):
            cand = item.get("url") or item.get("resource")
            if isinstance(cand, str):
                raw_ref = cand
        if raw_ref:
            k = _normalize_url_key(raw_ref, origin)
            if k is not None:
                listed_keys.add(k)

    if target_key is None or target_key not in listed_keys:
        return X402ProbeCheck(
            id="X402-P10-WELL-KNOWN",
            status="FAIL",
            severity="HIGH",
            detail=f"Target endpoint '{target_url}' is not listed in {wk_url} resources ({len(resources)} listed).",
            evidence={"url": wk_url, "listed_count": len(resources)},
        )

    return X402ProbeCheck(
        id="X402-P10-WELL-KNOWN",
        status="PASS",
        severity="INFO",
        detail=f"HTTP 200 from {wk_url} with resource listing parity confirmed ({len(resources)} resource(s)).",
        evidence={"url": wk_url, "listed_count": len(resources)},
    )


def _check_malformed_resilience(
    opener: urllib.request.OpenerDirector,
    *,
    target_url: str,
    timeout: float,
) -> X402ProbeCheck:
    probes: tuple[tuple[str, str], ...] = (
        ("not_base64", "not_base64"),
        ("null_json", "bnVsbA=="),
    )
    failures: list[str] = []
    probe_results: dict[str, dict[str, Any]] = {}
    has_5xx_or_bypass = False

    for label, hdr_val in probes:
        resp = _http_get(
            opener,
            target_url,
            timeout=timeout,
            extra_headers={"PAYMENT-SIGNATURE": hdr_val},
        )
        if resp.error or resp.status is None:
            failures.append(f"{label}: network error ({resp.error})")
            probe_results[label] = {"status": resp.status, "error": resp.error}
            continue

        status = resp.status
        is_json = False
        try:
            if resp.body:
                json.loads(resp.body.decode("utf-8"), parse_constant=_reject_json_constant)
                is_json = True
        except Exception:
            is_json = False

        probe_results[label] = {"status": status, "valid_json": is_json}
        if 500 <= status <= 599:
            has_5xx_or_bypass = True
            failures.append(f"{label}: server crashed with HTTP {status} (5xx forbidden)")
        elif 200 <= status <= 299:
            has_5xx_or_bypass = True
            failures.append(f"{label}: fail-open HTTP {status} payment bypass on malformed signature (CWE-347)")
        elif status not in (400, 402):
            failures.append(f"{label}: expected HTTP 400 or 402, got HTTP {status}")
        elif not is_json:
            failures.append(f"{label}: HTTP {status} response body is not valid JSON")

    if failures:
        return X402ProbeCheck(
            id="X402-R24-MALFORMED-RESILIENCE",
            status="FAIL",
            severity="CRITICAL" if has_5xx_or_bypass else "HIGH",
            detail="; ".join(failures),
            evidence={"probes": probe_results},
        )

    return X402ProbeCheck(
        id="X402-R24-MALFORMED-RESILIENCE",
        status="PASS",
        severity="INFO",
        detail=(
            "Both malformed PAYMENT-SIGNATURE probes ('not_base64', 'bnVsbA==') "
            "rejected fail-closed with 400/402 JSON (0 5xx)."
        ),
        evidence={"probes": probe_results},
    )


def _check_notary_chain(
    opener: urllib.request.OpenerDirector,
    *,
    origin: str,
    timeout: float,
) -> tuple[X402ProbeCheck, bool]:
    notary_url = f"{origin}/notary/chain"
    resp = _http_get(opener, notary_url, timeout=timeout)
    if resp.error:
        return (
            X402ProbeCheck(
                id="X402-NOTARY-CHAIN",
                status="FAIL",
                severity="HIGH",
                detail=f"Failed fetching {notary_url}: {resp.error}",
                evidence={"url": notary_url},
            ),
            False,
        )
    if resp.status != 200:
        return (
            X402ProbeCheck(
                id="X402-NOTARY-CHAIN",
                status="FAIL",
                severity="HIGH",
                detail=f"Expected HTTP 200 from {notary_url}, got HTTP {resp.status}.",
                evidence={"url": notary_url, "http_status": resp.status},
            ),
            False,
        )
    try:
        doc = json.loads(resp.body.decode("utf-8"), parse_constant=_reject_json_constant)
    except Exception as exc:
        return (
            X402ProbeCheck(
                id="X402-NOTARY-CHAIN",
                status="FAIL",
                severity="HIGH",
                detail=f"Invalid JSON from {notary_url}: {exc}",
                evidence={"url": notary_url},
            ),
            False,
        )
    if not isinstance(doc, dict) or doc.get("chain_valid") is not True:
        got_repr = repr(doc.get("chain_valid")) if isinstance(doc, dict) else type(doc).__name__
        return (
            X402ProbeCheck(
                id="X402-NOTARY-CHAIN",
                status="FAIL",
                severity="HIGH",
                detail=f"Notary chain invalid or missing chain_valid=true at {notary_url} (got {got_repr}).",
                evidence={"url": notary_url, "chain_valid": doc.get("chain_valid") if isinstance(doc, dict) else None},
            ),
            False,
        )

    return (
        X402ProbeCheck(
            id="X402-NOTARY-CHAIN",
            status="PASS",
            severity="INFO",
            detail=(
                f"Notary chain verified at {notary_url} "
                f"(chain_valid=true, length={doc.get('length')}, kid={doc.get('notary_kid')})."
            ),
            evidence={
                "url": notary_url,
                "chain_valid": True,
                "length": doc.get("length"),
                "head_sha256": doc.get("head_sha256"),
                "notary_kid": doc.get("notary_kid"),
            },
        ),
        True,
    )


def probe_x402_endpoint(
    url: str,
    *,
    timeout: float = 10.0,
    allow_private: bool = False,
    verify_notary: bool = False,
) -> X402ProbeReport:
    """Run deterministic zero-spend x402 v2 conformance & security checks against a live endpoint."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")

    parsed = _validate_probe_url(url, allow_private=allow_private, resolve_dns=not allow_private)
    clean_url = url.strip()
    scheme = parsed.scheme.lower()
    origin = f"{scheme}://{parsed.netloc}"
    opener = _build_direct_opener(allow_private=allow_private)

    checks: list[X402ProbeCheck] = []

    # 1. Unpaid GET challenge
    initial = _http_get(opener, clean_url, timeout=float(timeout))
    raw_pr_header = initial.get_header("payment-required")
    pr_header_bytes = len(raw_pr_header.encode("utf-8")) if raw_pr_header is not None else None

    if initial.error:
        checks.append(
            X402ProbeCheck(
                id="X402-P1-CHALLENGE",
                status="FAIL",
                severity="CRITICAL",
                detail=f"Unpaid GET failed: {initial.error}",
                evidence={"error": initial.error},
            )
        )
    elif initial.status == 402 and raw_pr_header and raw_pr_header.strip():
        checks.append(
            X402ProbeCheck(
                id="X402-P1-CHALLENGE",
                status="PASS",
                severity="INFO",
                detail="Unpaid GET returned HTTP 402 with PAYMENT-REQUIRED challenge header.",
                evidence={"http_status": 402, "header_present": True},
            )
        )
    else:
        hdr_present = bool(raw_pr_header and raw_pr_header.strip())
        checks.append(
            X402ProbeCheck(
                id="X402-P1-CHALLENGE",
                status="FAIL",
                severity="CRITICAL",
                detail=(
                    f"Expected HTTP 402 + PAYMENT-REQUIRED header on unpaid GET, "
                    f"got HTTP {initial.status} (header_present={hdr_present})."
                ),
                evidence={"http_status": initial.status, "header_present": hdr_present},
            )
        )

    # 2. HSTS transport security check
    checks.append(_check_hsts(scheme, initial.headers, transport_error=initial.error))

    # 3. PAYMENT-REQUIRED base64 JSON decoding & <= 8192 byte size limit
    decoded_payload: dict[str, Any] | None = None
    x402_version: int | None = None
    if raw_pr_header is None or not raw_pr_header.strip():
        checks.append(
            X402ProbeCheck(
                id="X402-P6-HEADER-SIZE",
                status="FAIL",
                severity="HIGH",
                detail="Missing PAYMENT-REQUIRED header; cannot verify base64 JSON payload or 8192-byte CDN limit.",
                evidence={"header_bytes": 0, "max_bytes": MAX_PAYMENT_REQUIRED_HEADER_BYTES},
            )
        )
    else:
        decoded_payload, decode_err = _decode_payment_required_header(raw_pr_header)
        raw_ver = decoded_payload.get("x402Version") if decoded_payload is not None else None
        if isinstance(raw_ver, int) and not isinstance(raw_ver, bool):
            x402_version = raw_ver
        assert pr_header_bytes is not None
        if decode_err is not None:
            checks.append(
                X402ProbeCheck(
                    id="X402-P6-HEADER-SIZE",
                    status="FAIL",
                    severity="HIGH",
                    detail=f"{decode_err} (header_bytes={pr_header_bytes}).",
                    evidence={"header_bytes": pr_header_bytes, "max_bytes": MAX_PAYMENT_REQUIRED_HEADER_BYTES},
                )
            )
        elif pr_header_bytes > MAX_PAYMENT_REQUIRED_HEADER_BYTES:
            checks.append(
                X402ProbeCheck(
                    id="X402-P6-HEADER-SIZE",
                    status="FAIL",
                    severity="HIGH",
                    detail=(
                        f"PAYMENT-REQUIRED encoded header size {pr_header_bytes} B exceeds "
                        f"{MAX_PAYMENT_REQUIRED_HEADER_BYTES} B nginx/CDN truncation limit."
                    ),
                    evidence={"header_bytes": pr_header_bytes, "max_bytes": MAX_PAYMENT_REQUIRED_HEADER_BYTES},
                )
            )
        else:
            checks.append(
                X402ProbeCheck(
                    id="X402-P6-HEADER-SIZE",
                    status="PASS",
                    severity="INFO",
                    detail=(
                        f"PAYMENT-REQUIRED decoded valid JSON object within limit "
                        f"({pr_header_bytes} B <= {MAX_PAYMENT_REQUIRED_HEADER_BYTES} B)."
                    ),
                    evidence={"header_bytes": pr_header_bytes, "max_bytes": MAX_PAYMENT_REQUIRED_HEADER_BYTES},
                )
            )

    # 4. SPEC_CLASS_09 integer-string amount & CAIP-2 accepts[*] validation
    spec09_check, accepts_count = _check_accepts_spec09(decoded_payload)
    checks.append(spec09_check)

    # 5. /.well-known/x402 discovery & resource listing parity
    checks.append(_check_well_known(opener, origin=origin, target_url=clean_url, timeout=float(timeout)))

    # 6. Malformed PAYMENT-SIGNATURE resilience (fail-closed 400/402 JSON, never 5xx or 2xx)
    checks.append(_check_malformed_resilience(opener, target_url=clean_url, timeout=float(timeout)))

    # 7. Optional /notary/chain verification
    notary_verified = False
    if verify_notary:
        notary_check, notary_verified = _check_notary_chain(opener, origin=origin, timeout=float(timeout))
        checks.append(notary_check)

    score = 100
    for chk in checks:
        if chk.status not in ("PASS", "ADVISORY"):
            score -= _PENALTY_BY_CHECK.get(chk.id, 15)
    score = max(0, min(100, score))
    passed = all(chk.status in ("PASS", "ADVISORY") for chk in checks)

    return X402ProbeReport(
        target=clean_url,
        origin=origin,
        passed=passed,
        score=score,
        checks=checks,
        http_status=initial.status,
        payment_required_bytes=pr_header_bytes,
        x402_version=x402_version,
        accepts_count=accepts_count,
        notary_verified=notary_verified,
    )


def compute_audit_entry_sha256(entry: dict[str, Any]) -> str:
    """Compute canonical `sha256:<hex>` digest over RFC 8785 JCS of an audit entry minus `entry_sha256`."""
    body = {k: v for k, v in entry.items() if k != "entry_sha256"}
    return "sha256:" + hashlib.sha256(jcs_canonicalize(body)).hexdigest()


def verify_proxy_audit_log(path: str | pathlib.Path) -> AuditLogChainResult:
    """Verify SHA-256 RFC 8785 JCS hash-chained JSONL audit log emitted by `argonmesh-proxy v1.2.0+`."""
    p = pathlib.Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Audit log file not found: '{p}'")
    if not p.is_file():
        raise ValueError(f"Audit log path is not a regular file: '{p}'")

    expected_seq = 1
    expected_prev = GENESIS_AUDIT_SHA256
    head_sha256 = GENESIS_AUDIT_SHA256
    entries_checked = 0
    first_broken_line: int | None = None
    errors: list[str] = []

    with p.open("rb") as fh:
        line_no = 0
        while True:
            raw_bytes = fh.readline(MAX_AUDIT_LINE_BYTES + 1)
            if not raw_bytes:
                break
            line_no += 1
            if len(raw_bytes) > MAX_AUDIT_LINE_BYTES:
                if first_broken_line is None:
                    first_broken_line = line_no
                errors.append(f"Line {line_no}: exceeds {MAX_AUDIT_LINE_BYTES}-byte line safety limit")
                break

            try:
                line_text = raw_bytes.decode("utf-8").strip()
            except UnicodeDecodeError as exc:
                if first_broken_line is None:
                    first_broken_line = line_no
                errors.append(f"Line {line_no}: invalid UTF-8 ({exc})")
                expected_seq += 1
                continue

            if not line_text:
                continue

            entries_checked += 1
            line_broken = False

            try:
                entry = json.loads(line_text, parse_constant=_reject_json_constant)
            except Exception as exc:
                errors.append(f"Line {line_no}: JSON_PARSE_ERROR ({exc})")
                if first_broken_line is None:
                    first_broken_line = line_no
                expected_seq += 1
                continue

            if not isinstance(entry, dict):
                errors.append(f"Line {line_no}: ENTRY_NOT_OBJECT (got {type(entry).__name__})")
                if first_broken_line is None:
                    first_broken_line = line_no
                expected_seq += 1
                continue

            seq = entry.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool):
                errors.append(f"Line {line_no}: SEQ_INVALID (got {seq!r}, expected integer {expected_seq})")
                line_broken = True
            elif seq != expected_seq:
                errors.append(f"Line {line_no}: SEQ_MISMATCH (got {seq}, expected {expected_seq})")
                line_broken = True

            prev_hash = entry.get("prev_sha256")
            if not isinstance(prev_hash, str) or not _SHA256_PREF_RE.match(prev_hash):
                errors.append(f"Line {line_no}: PREV_SHA256_INVALID (got {prev_hash!r})")
                line_broken = True
            elif not hmac.compare_digest(prev_hash, expected_prev):
                errors.append(f"Line {line_no}: PREV_SHA256_MISMATCH (got {prev_hash}, expected {expected_prev})")
                line_broken = True

            entry_hash = entry.get("entry_sha256")
            if not isinstance(entry_hash, str) or not _SHA256_PREF_RE.match(entry_hash):
                errors.append(f"Line {line_no}: ENTRY_SHA256_INVALID (got {entry_hash!r})")
                line_broken = True
            else:
                try:
                    computed = compute_audit_entry_sha256(entry)
                except Exception as exc:
                    errors.append(f"Line {line_no}: JCS_CANONICALIZATION_ERROR ({exc})")
                    line_broken = True
                else:
                    if not hmac.compare_digest(entry_hash, computed):
                        errors.append(
                            f"Line {line_no}: ENTRY_SHA256_MISMATCH (recorded {entry_hash}, computed {computed})"
                        )
                        line_broken = True
                expected_prev = entry_hash
                head_sha256 = entry_hash

            if line_broken and first_broken_line is None:
                first_broken_line = line_no

            expected_seq += 1

    return AuditLogChainResult(
        path=p.as_posix(),
        valid=len(errors) == 0,
        entries_checked=entries_checked,
        head_sha256=head_sha256,
        first_broken_line=first_broken_line,
        errors=errors,
    )
