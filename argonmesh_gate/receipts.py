"""B2A2A2C Non-Custodial Proof-of-Fulfillment Receipts & Signed Quote-Locks.

Zero-dependency RFC 8785 JCS + RFC 8032 Ed25519 signed artifacts enabling any
Seller Agent (A1), Buyer/Broker Agent (A2), or Neutral Notary to issue and
verify tamper-evident fulfillment proofs and TTL-bounded price/inventory locks
offline in < 2ms.

Schemas:
  - `argonmesh.fulfillment-receipt/1`
  - `argonmesh.quote-lock/1`

Security & Financial Invariants:
  - Strictly integer minor-unit monetary amounts (`int`, `>= 0`, `bool` rejected — SPEC_CLASS_09).
  - Detached JWS header forbids inline key injection (`jwk`, `jku`, `x5u`, `x5c`) and `alg != "EdDSA"`.
  - Canonical RFC 8785 JCS signing input binds every payload field except the detached `signature` object.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .crypto import ed25519_public_key_from_seed, ed25519_sign, ed25519_verify
from .verifier import jcs_canonicalize

FULFILLMENT_RECEIPT_SCHEMA = "argonmesh.fulfillment-receipt/1"
QUOTE_LOCK_SCHEMA = "argonmesh.quote-lock/1"

VALID_SLA_VERDICTS: frozenset[str] = frozenset({"FULFILLED", "PARTIAL", "SLA_BREACH", "REFUNDED"})
_FORBIDDEN_JWS_HEADER_KEYS: frozenset[str] = frozenset({"jwk", "jku", "x5u", "x5c", "crit"})
_SHA256_HEX_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$")
_CURRENCY_RE = re.compile(r"^[A-Z0-9_-]{2,16}$")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes | None:
    if not isinstance(encoded, str) or not encoded or any(ch.isspace() for ch in encoded):
        return None
    pad = (-len(encoded)) % 4
    try:
        return base64.urlsafe_b64decode(encoded + ("=" * pad))
    except Exception:
        return None


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _is_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def compute_payload_sha256(data: bytes | str | dict[str, Any] | list[Any]) -> str:
    """Compute canonical `sha256:<hex>` digest for raw bytes, UTF-8 text, or JCS JSON."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = jcs_canonicalize(data)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def build_ed25519_jwk(seed32: bytes, *, kid: str) -> dict[str, str]:
    """Derive a public OKP Ed25519 JWK dict (`kty/crv/x/alg/use/kid`) from a 32-byte seed."""
    if not isinstance(kid, str) or not kid.strip():
        raise ValueError("kid must be a non-empty string")
    pub32 = ed25519_public_key_from_seed(seed32)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": _b64url_encode(pub32),
        "alg": "EdDSA",
        "use": "sig",
        "kid": kid.strip(),
    }


def _detached_signing_input(protected_b64: str, unsigned_doc: dict[str, Any]) -> bytes:
    payload_b64 = _b64url_encode(jcs_canonicalize(unsigned_doc))
    return f"{protected_b64}.{payload_b64}".encode("ascii")


def _sign_document(unsigned_doc: dict[str, Any], *, seed32: bytes, kid: str) -> dict[str, Any]:
    if not isinstance(kid, str) or not kid.strip():
        raise ValueError("kid must be a non-empty string")
    header = {"alg": "EdDSA", "kid": kid.strip(), "typ": unsigned_doc["schema"]}
    protected_b64 = _b64url_encode(jcs_canonicalize(header))
    signing_input = _detached_signing_input(protected_b64, unsigned_doc)
    sig64 = ed25519_sign(seed32, signing_input)
    signed = dict(unsigned_doc)
    signed["signature"] = {
        "protected": protected_b64,
        "signature": _b64url_encode(sig64),
    }
    return signed


def _resolve_ed25519_pubkey_from_jwks(jwks: dict[str, Any] | None, kid: str) -> bytes | None:
    if not isinstance(jwks, dict):
        return None
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        return None
    for key in keys:
        if not isinstance(key, dict):
            continue
        if key.get("kid") != kid:
            continue
        if key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
            continue
        alg = key.get("alg")
        if alg is not None and alg != "EdDSA":
            continue
        raw = _b64url_decode(str(key.get("x", "")))
        if raw is not None and len(raw) == 32:
            return raw
    return None


@dataclass(frozen=True)
class ArtifactVerificationResult:
    valid: bool
    schema: str
    artifact_id: str
    kid: str | None
    errors: tuple[str, ...]
    digest_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "schema": self.schema,
            "artifact_id": self.artifact_id,
            "kid": self.kid,
            "errors": list(self.errors),
            "digest_sha256": self.digest_sha256,
        }


def _verify_detached_ed25519_signature(
    doc: dict[str, Any],
    *,
    expected_schema: str,
    jwks: dict[str, Any] | None,
    public_key32: bytes | None,
) -> tuple[str | None, list[str]]:
    errors: list[str] = []
    sig_obj = doc.get("signature")
    if not isinstance(sig_obj, dict):
        return None, ["SIGNATURE_MISSING"]

    protected_b64 = sig_obj.get("protected")
    sig_b64 = sig_obj.get("signature")
    if not isinstance(protected_b64, str) or not isinstance(sig_b64, str):
        return None, ["SIGNATURE_FORMAT_INVALID"]

    protected_raw = _b64url_decode(protected_b64)
    if protected_raw is None:
        return None, ["SIGNATURE_PROTECTED_B64_INVALID"]

    try:
        header = json.loads(protected_raw.decode("utf-8"))
    except Exception:
        return None, ["SIGNATURE_PROTECTED_JSON_INVALID"]

    if not isinstance(header, dict):
        return None, ["SIGNATURE_PROTECTED_NOT_OBJECT"]

    forbidden = sorted(k for k in header if k in _FORBIDDEN_JWS_HEADER_KEYS)
    if forbidden:
        errors.append(f"JWS_FORBIDDEN_HEADER_PARAMETER:{','.join(forbidden)}")

    if header.get("alg") != "EdDSA":
        errors.append(f"JWS_FORBIDDEN_ALG:{header.get('alg')!r}")

    if header.get("typ") != expected_schema:
        errors.append(f"JWS_TYP_MISMATCH:{header.get('typ')!r}")

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        errors.append("JWS_KID_MISSING")
        return None, errors

    sig64 = _b64url_decode(sig_b64)
    if sig64 is None or len(sig64) != 64:
        errors.append("JWS_SIGNATURE_BYTES_INVALID")
        return kid, errors

    resolved_pk = public_key32
    if resolved_pk is None:
        resolved_pk = _resolve_ed25519_pubkey_from_jwks(jwks, kid)
    if resolved_pk is None:
        errors.append(f"JWKS_KID_NOT_FOUND:{kid}")
        return kid, errors

    if errors:
        return kid, errors

    unsigned_doc = {k: v for k, v in doc.items() if k != "signature"}
    signing_input = _detached_signing_input(protected_b64, unsigned_doc)
    if not ed25519_verify(resolved_pk, signing_input, sig64):
        errors.append("JWS_ED25519_SIGNATURE_INVALID")
    return kid, errors


def create_fulfillment_receipt(
    *,
    receipt_id: str,
    seller_agent: str,
    buyer_agent: str,
    resource_url: str,
    payment_ref: str,
    amount_minor: int,
    currency: str,
    request_sha256: str,
    response_sha256: str,
    sla_latency_ms: int,
    verdict: str,
    seed32: bytes,
    kid: str,
    quote_id: str | None = None,
    issued_at_utc: str | None = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a `argonmesh.fulfillment-receipt/1` Proof-of-Fulfillment."""
    if not isinstance(receipt_id, str) or not receipt_id.strip():
        raise ValueError("receipt_id must be a non-empty string")
    if not isinstance(seller_agent, str) or not seller_agent.strip():
        raise ValueError("seller_agent must be a non-empty string")
    if not isinstance(buyer_agent, str) or not buyer_agent.strip():
        raise ValueError("buyer_agent must be a non-empty string")
    if not isinstance(resource_url, str) or not resource_url.startswith("https://"):
        raise ValueError("resource_url must be a valid https:// URL")
    if not isinstance(payment_ref, str) or not payment_ref.strip():
        raise ValueError("payment_ref must be a non-empty string")
    if not _is_nonneg_int(amount_minor):
        raise ValueError("amount_minor must be a non-negative integer (SPEC_CLASS_09)")
    if not isinstance(currency, str) or not _CURRENCY_RE.match(currency):
        raise ValueError("currency must be an uppercase code (e.g. USDC, VND, USD)")
    if not isinstance(request_sha256, str) or not _SHA256_HEX_RE.match(request_sha256):
        raise ValueError("request_sha256 must be a valid sha256 hex digest")
    if not isinstance(response_sha256, str) or not _SHA256_HEX_RE.match(response_sha256):
        raise ValueError("response_sha256 must be a valid sha256 hex digest")
    if not _is_nonneg_int(sla_latency_ms):
        raise ValueError("sla_latency_ms must be a non-negative integer")
    if verdict not in VALID_SLA_VERDICTS:
        raise ValueError(f"verdict must be one of {sorted(VALID_SLA_VERDICTS)}")

    ts = issued_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if _parse_iso_utc(ts) is None:
        raise ValueError("issued_at_utc must be a valid timezone-aware ISO-8601 UTC timestamp")

    unsigned: dict[str, Any] = {
        "schema": FULFILLMENT_RECEIPT_SCHEMA,
        "receipt_id": receipt_id.strip(),
        "issued_at_utc": ts,
        "seller_agent": seller_agent.strip(),
        "buyer_agent": buyer_agent.strip(),
        "resource_url": resource_url.strip(),
        "payment_ref": payment_ref.strip(),
        "amount_minor": amount_minor,
        "currency": currency,
        "request_sha256": request_sha256 if request_sha256.startswith("sha256:") else f"sha256:{request_sha256}",
        "response_sha256": response_sha256 if response_sha256.startswith("sha256:") else f"sha256:{response_sha256}",
        "sla_latency_ms": sla_latency_ms,
        "verdict": verdict,
    }
    if quote_id:
        unsigned["quote_id"] = quote_id.strip()
    return _sign_document(unsigned, seed32=seed32, kid=kid)


def verify_fulfillment_receipt(
    receipt: dict[str, Any],
    *,
    jwks: dict[str, Any] | None = None,
    public_key32: bytes | None = None,
    expected_request_sha256: str | None = None,
    expected_response_sha256: str | None = None,
    max_sla_ms: int | None = None,
) -> ArtifactVerificationResult:
    """Deterministically verify structure, monetary invariants, hashes, and Ed25519 signature."""
    if not isinstance(receipt, dict):
        return ArtifactVerificationResult(False, "", "", None, ("RECEIPT_NOT_OBJECT",), "")

    errors: list[str] = []
    schema = str(receipt.get("schema", ""))
    artifact_id = str(receipt.get("receipt_id", ""))
    if schema != FULFILLMENT_RECEIPT_SCHEMA:
        errors.append(f"SCHEMA_MISMATCH:{schema!r}")
    if not artifact_id.strip():
        errors.append("RECEIPT_ID_MISSING")
    if _parse_iso_utc(receipt.get("issued_at_utc")) is None:
        errors.append("ISSUED_AT_UTC_INVALID")
    for field in ("seller_agent", "buyer_agent", "payment_ref"):
        if not isinstance(receipt.get(field), str) or not str(receipt.get(field)).strip():
            errors.append(f"FIELD_MISSING:{field}")
    if not isinstance(receipt.get("resource_url"), str) or not str(receipt.get("resource_url")).startswith("https://"):
        errors.append("RESOURCE_URL_NOT_HTTPS")
    if not _is_nonneg_int(receipt.get("amount_minor")):
        errors.append("AMOUNT_MINOR_INVALID_INT")
    if not isinstance(receipt.get("currency"), str) or not _CURRENCY_RE.match(str(receipt.get("currency"))):
        errors.append("CURRENCY_INVALID")
    if not isinstance(receipt.get("request_sha256"), str) or not _SHA256_HEX_RE.match(str(receipt.get("request_sha256"))):
        errors.append("REQUEST_SHA256_INVALID")
    if not isinstance(receipt.get("response_sha256"), str) or not _SHA256_HEX_RE.match(str(receipt.get("response_sha256"))):
        errors.append("RESPONSE_SHA256_INVALID")
    if not _is_nonneg_int(receipt.get("sla_latency_ms")):
        errors.append("SLA_LATENCY_MS_INVALID")
    if receipt.get("verdict") not in VALID_SLA_VERDICTS:
        errors.append(f"VERDICT_INVALID:{receipt.get('verdict')!r}")

    if expected_request_sha256 is not None and receipt.get("request_sha256") != expected_request_sha256:
        errors.append("REQUEST_SHA256_MISMATCH")
    if expected_response_sha256 is not None and receipt.get("response_sha256") != expected_response_sha256:
        errors.append("RESPONSE_SHA256_MISMATCH")
    if max_sla_ms is not None and _is_nonneg_int(receipt.get("sla_latency_ms")) and int(receipt["sla_latency_ms"]) > max_sla_ms:
        errors.append(f"SLA_LATENCY_EXCEEDED:{receipt['sla_latency_ms']}>{max_sla_ms}")

    kid, sig_errors = _verify_detached_ed25519_signature(
        receipt,
        expected_schema=FULFILLMENT_RECEIPT_SCHEMA,
        jwks=jwks,
        public_key32=public_key32,
    )
    errors.extend(sig_errors)

    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    digest = compute_payload_sha256(unsigned)
    return ArtifactVerificationResult(
        valid=len(errors) == 0,
        schema=schema,
        artifact_id=artifact_id,
        kid=kid,
        errors=tuple(errors),
        digest_sha256=digest,
    )


def create_quote_lock(
    *,
    quote_id: str,
    seller_agent: str,
    sku_or_skill: str,
    quantity: int,
    unit_price_minor: int,
    currency: str,
    inventory_hold_id: str,
    ttl_seconds: int,
    seed32: bytes,
    kid: str,
    buyer_cohort_hash: str | None = None,
    issued_at_utc: str | None = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a `argonmesh.quote-lock/1` TTL-bounded price & inventory lock."""
    if not isinstance(quote_id, str) or not quote_id.strip():
        raise ValueError("quote_id must be a non-empty string")
    if not isinstance(seller_agent, str) or not seller_agent.strip():
        raise ValueError("seller_agent must be a non-empty string")
    if not isinstance(sku_or_skill, str) or not sku_or_skill.strip():
        raise ValueError("sku_or_skill must be a non-empty string")
    if not _is_pos_int(quantity):
        raise ValueError("quantity must be a positive integer")
    if not _is_nonneg_int(unit_price_minor):
        raise ValueError("unit_price_minor must be a non-negative integer (SPEC_CLASS_09)")
    if not isinstance(currency, str) or not _CURRENCY_RE.match(currency):
        raise ValueError("currency must be an uppercase code (e.g. USDC, VND, USD)")
    if not isinstance(inventory_hold_id, str) or not inventory_hold_id.strip():
        raise ValueError("inventory_hold_id must be a non-empty string")
    if not _is_pos_int(ttl_seconds) or ttl_seconds > 86_400:
        raise ValueError("ttl_seconds must be an integer in 1..86400")

    now_dt = _parse_iso_utc(issued_at_utc) if issued_at_utc else datetime.now(timezone.utc)
    if now_dt is None:
        raise ValueError("issued_at_utc must be a valid timezone-aware ISO-8601 UTC timestamp")
    exp_dt = datetime.fromtimestamp(now_dt.timestamp() + ttl_seconds, tz=timezone.utc)

    total_price_minor = unit_price_minor * quantity
    unsigned: dict[str, Any] = {
        "schema": QUOTE_LOCK_SCHEMA,
        "quote_id": quote_id.strip(),
        "issued_at_utc": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at_utc": exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ttl_seconds": ttl_seconds,
        "seller_agent": seller_agent.strip(),
        "sku_or_skill": sku_or_skill.strip(),
        "quantity": quantity,
        "unit_price_minor": unit_price_minor,
        "total_price_minor": total_price_minor,
        "currency": currency,
        "inventory_hold_id": inventory_hold_id.strip(),
    }
    if buyer_cohort_hash:
        unsigned["buyer_cohort_hash"] = buyer_cohort_hash.strip()
    return _sign_document(unsigned, seed32=seed32, kid=kid)


def verify_quote_lock(
    quote: dict[str, Any],
    *,
    jwks: dict[str, Any] | None = None,
    public_key32: bytes | None = None,
    now_utc: datetime | None = None,
    max_allowed_total_minor: int | None = None,
) -> ArtifactVerificationResult:
    """Deterministically verify a `argonmesh.quote-lock/1` price lock, TTL expiry, and Ed25519 signature."""
    if not isinstance(quote, dict):
        return ArtifactVerificationResult(False, "", "", None, ("QUOTE_NOT_OBJECT",), "")

    errors: list[str] = []
    schema = str(quote.get("schema", ""))
    artifact_id = str(quote.get("quote_id", ""))
    if schema != QUOTE_LOCK_SCHEMA:
        errors.append(f"SCHEMA_MISMATCH:{schema!r}")
    if not artifact_id.strip():
        errors.append("QUOTE_ID_MISSING")

    issued_dt = _parse_iso_utc(quote.get("issued_at_utc"))
    expires_dt = _parse_iso_utc(quote.get("expires_at_utc"))
    if issued_dt is None:
        errors.append("ISSUED_AT_UTC_INVALID")
    if expires_dt is None:
        errors.append("EXPIRES_AT_UTC_INVALID")
    if issued_dt is not None and expires_dt is not None:
        if expires_dt <= issued_dt:
            errors.append("QUOTE_EXPIRES_BEFORE_ISSUED")
        check_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if check_now > expires_dt:
            errors.append("QUOTE_EXPIRED")

    for field in ("seller_agent", "sku_or_skill", "inventory_hold_id"):
        if not isinstance(quote.get(field), str) or not str(quote.get(field)).strip():
            errors.append(f"FIELD_MISSING:{field}")

    qty_ok = _is_pos_int(quote.get("quantity"))
    unit_ok = _is_nonneg_int(quote.get("unit_price_minor"))
    total_ok = _is_nonneg_int(quote.get("total_price_minor"))
    if not qty_ok:
        errors.append("QUANTITY_INVALID_INT")
    if not unit_ok:
        errors.append("UNIT_PRICE_MINOR_INVALID_INT")
    if not total_ok:
        errors.append("TOTAL_PRICE_MINOR_INVALID_INT")
    if qty_ok and unit_ok and total_ok:
        expected_total = int(quote["quantity"]) * int(quote["unit_price_minor"])
        if int(quote["total_price_minor"]) != expected_total:
            errors.append(f"TOTAL_PRICE_ARITHMETIC_MISMATCH:{quote['total_price_minor']}!={expected_total}")
        if max_allowed_total_minor is not None and int(quote["total_price_minor"]) > max_allowed_total_minor:
            errors.append(f"QUOTE_EXCEEDS_MAX_BUDGET:{quote['total_price_minor']}>{max_allowed_total_minor}")

    if not isinstance(quote.get("currency"), str) or not _CURRENCY_RE.match(str(quote.get("currency"))):
        errors.append("CURRENCY_INVALID")

    kid, sig_errors = _verify_detached_ed25519_signature(
        quote,
        expected_schema=QUOTE_LOCK_SCHEMA,
        jwks=jwks,
        public_key32=public_key32,
    )
    errors.extend(sig_errors)

    unsigned = {k: v for k, v in quote.items() if k != "signature"}
    digest = compute_payload_sha256(unsigned)
    return ArtifactVerificationResult(
        valid=len(errors) == 0,
        schema=schema,
        artifact_id=artifact_id,
        kid=kid,
        errors=tuple(errors),
        digest_sha256=digest,
    )
