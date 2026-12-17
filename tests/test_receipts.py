"""Adversarial & invariant tests for B2A2A2C Proof-of-Fulfillment Receipts & Signed Quote-Locks."""

from __future__ import annotations

import base64
import json
import pathlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from argonmesh_gate.cli import main as cli_main
from argonmesh_gate.receipts import (
    FULFILLMENT_RECEIPT_SCHEMA,
    QUOTE_LOCK_SCHEMA,
    build_ed25519_jwk,
    compute_payload_sha256,
    create_fulfillment_receipt,
    create_quote_lock,
    verify_fulfillment_receipt,
    verify_quote_lock,
)


class TestB2A2A2CReceiptsAndQuotes(unittest.TestCase):
    def setUp(self) -> None:
        self.seller_seed = bytes(range(1, 33))
        self.attacker_seed = bytes(range(33, 65))
        self.kid = "seller-ed25519-2026"
        self.jwks = {"keys": [build_ed25519_jwk(self.seller_seed, kid=self.kid)]}

    def test_fulfillment_receipt_roundtrip_and_hash_binding(self) -> None:
        req_hash = compute_payload_sha256({"skill": "audit", "target": "https://example.org"})
        resp_hash = compute_payload_sha256({"verdict": "ALLOW", "score": 96})
        receipt = create_fulfillment_receipt(
            receipt_id="rcpt-20261216-001",
            seller_agent="a2a-live-node.khoap1220.workers.dev",
            buyer_agent="broker-a2.example.com",
            resource_url="https://a2a-live-node.khoap1220.workers.dev/x402/audit",
            payment_ref="eip155:8453:0xabc123",
            amount_minor=10_000,
            currency="USDC",
            request_sha256=req_hash,
            response_sha256=resp_hash,
            sla_latency_ms=145,
            verdict="FULFILLED",
            seed32=self.seller_seed,
            kid=self.kid,
            quote_id="ql-001",
        )
        res = verify_fulfillment_receipt(
            receipt,
            jwks=self.jwks,
            expected_request_sha256=req_hash,
            expected_response_sha256=resp_hash,
            max_sla_ms=500,
        )
        self.assertTrue(res.valid, msg=f"Unexpected errors: {res.errors}")
        self.assertEqual(res.schema, FULFILLMENT_RECEIPT_SCHEMA)
        self.assertEqual(res.kid, self.kid)

    def test_fulfillment_receipt_rejects_tampered_amount_and_output_hash(self) -> None:
        req_hash = compute_payload_sha256("req-1")
        resp_hash = compute_payload_sha256("resp-1")
        receipt = create_fulfillment_receipt(
            receipt_id="rcpt-tamper-1",
            seller_agent="seller.example.com",
            buyer_agent="buyer.example.com",
            resource_url="https://seller.example.com/x402/task",
            payment_ref="tx-01",
            amount_minor=50_000,
            currency="USDC",
            request_sha256=req_hash,
            response_sha256=resp_hash,
            sla_latency_ms=210,
            verdict="FULFILLED",
            seed32=self.seller_seed,
            kid=self.kid,
        )
        tampered = dict(receipt)
        tampered["amount_minor"] = 1
        res = verify_fulfillment_receipt(tampered, jwks=self.jwks)
        self.assertFalse(res.valid)
        self.assertIn("JWS_ED25519_SIGNATURE_INVALID", res.errors)

        res_hash_mismatch = verify_fulfillment_receipt(
            receipt,
            jwks=self.jwks,
            expected_response_sha256=compute_payload_sha256("different-output"),
        )
        self.assertFalse(res_hash_mismatch.valid)
        self.assertIn("RESPONSE_SHA256_MISMATCH", res_hash_mismatch.errors)

    def test_fulfillment_receipt_rejects_inline_jwk_injection_and_float_money(self) -> None:
        # SPEC_CLASS_09: reject float / bool / negative money at creation
        with self.assertRaises(ValueError):
            create_fulfillment_receipt(
                receipt_id="rcpt-float",
                seller_agent="s",
                buyer_agent="b",
                resource_url="https://s.example.com/x",
                payment_ref="tx",
                amount_minor=10.5,  # type: ignore[arg-type]
                currency="USDC",
                request_sha256=compute_payload_sha256("a"),
                response_sha256=compute_payload_sha256("b"),
                sla_latency_ms=10,
                verdict="FULFILLED",
                seed32=self.seller_seed,
                kid=self.kid,
            )

        receipt = create_fulfillment_receipt(
            receipt_id="rcpt-jwk-inj",
            seller_agent="s",
            buyer_agent="b",
            resource_url="https://s.example.com/x",
            payment_ref="tx",
            amount_minor=100,
            currency="USDC",
            request_sha256=compute_payload_sha256("a"),
            response_sha256=compute_payload_sha256("b"),
            sla_latency_ms=10,
            verdict="FULFILLED",
            seed32=self.attacker_seed,
            kid=self.kid,
        )
        attacker_jwk = build_ed25519_jwk(self.attacker_seed, kid=self.kid)
        injected_hdr = {
            "alg": "EdDSA",
            "kid": self.kid,
            "typ": FULFILLMENT_RECEIPT_SCHEMA,
            "jwk": attacker_jwk,
        }
        receipt["signature"]["protected"] = base64.urlsafe_b64encode(
            json.dumps(injected_hdr, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        res = verify_fulfillment_receipt(receipt, jwks=self.jwks)
        self.assertFalse(res.valid)
        self.assertTrue(any(e.startswith("JWS_FORBIDDEN_HEADER_PARAMETER:jwk") for e in res.errors))

    def test_quote_lock_ttl_expiry_and_budget_enforcement(self) -> None:
        issued = datetime(2026, 12, 16, 16, 0, 0, tzinfo=timezone.utc)
        quote = create_quote_lock(
            quote_id="ql-20261216-99",
            seller_agent="seller.example.com",
            sku_or_skill="x402.audit.pro",
            quantity=3,
            unit_price_minor=10_000,
            currency="USDC",
            inventory_hold_id="hold-abc-01",
            ttl_seconds=60,
            seed32=self.seller_seed,
            kid=self.kid,
            buyer_cohort_hash="cohort_9f8e7d",
            issued_at_utc=issued.strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        self.assertEqual(quote["schema"], QUOTE_LOCK_SCHEMA)
        self.assertEqual(quote["total_price_minor"], 30_000)

        # Valid inside TTL
        res_ok = verify_quote_lock(
            quote,
            jwks=self.jwks,
            now_utc=issued + timedelta(seconds=30),
            max_allowed_total_minor=50_000,
        )
        self.assertTrue(res_ok.valid, msg=f"Unexpected errors: {res_ok.errors}")

        # Rejected after TTL
        res_exp = verify_quote_lock(
            quote,
            jwks=self.jwks,
            now_utc=issued + timedelta(seconds=61),
        )
        self.assertFalse(res_exp.valid)
        self.assertIn("QUOTE_EXPIRED", res_exp.errors)

        # Rejected if over buyer budget ceiling
        res_budget = verify_quote_lock(
            quote,
            jwks=self.jwks,
            now_utc=issued + timedelta(seconds=10),
            max_allowed_total_minor=25_000,
        )
        self.assertFalse(res_budget.valid)
        self.assertTrue(any(e.startswith("QUOTE_EXCEEDS_MAX_BUDGET") for e in res_budget.errors))

    def test_cli_verify_receipt_and_verify_quote(self) -> None:
        req_hash = compute_payload_sha256("cli-req")
        resp_hash = compute_payload_sha256("cli-resp")
        receipt = create_fulfillment_receipt(
            receipt_id="rcpt-cli-1",
            seller_agent="seller.example.com",
            buyer_agent="buyer.example.com",
            resource_url="https://seller.example.com/x402/audit",
            payment_ref="tx-cli",
            amount_minor=1000,
            currency="USDC",
            request_sha256=req_hash,
            response_sha256=resp_hash,
            sla_latency_ms=42,
            verdict="FULFILLED",
            seed32=self.seller_seed,
            kid=self.kid,
        )
        quote = create_quote_lock(
            quote_id="ql-cli-1",
            seller_agent="seller.example.com",
            sku_or_skill="audit",
            quantity=1,
            unit_price_minor=1000,
            currency="USDC",
            inventory_hold_id="hold-cli",
            ttl_seconds=300,
            seed32=self.seller_seed,
            kid=self.kid,
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            jwks_p = root / "jwks.json"
            rcpt_p = root / "receipt.json"
            quote_p = root / "quote.json"
            jwks_p.write_text(json.dumps(self.jwks), encoding="utf-8")
            rcpt_p.write_text(json.dumps(receipt), encoding="utf-8")
            quote_p.write_text(json.dumps(quote), encoding="utf-8")

            self.assertEqual(
                cli_main(["verify-receipt", str(rcpt_p), "--jwks", str(jwks_p), "--format", "json"]),
                0,
            )
            self.assertEqual(
                cli_main(["verify-quote", str(quote_p), "--jwks", str(jwks_p), "--max-budget-minor", "2000", "--format", "json"]),
                0,
            )
            self.assertEqual(
                cli_main(["verify-quote", str(quote_p), "--jwks", str(jwks_p), "--max-budget-minor", "500", "--format", "json"]),
                1,
            )

    def test_cli_keygen_sign_and_verify_full_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            seed_p = root / "seller.seed"
            jwks_p = root / "jwks.json"
            self.assertEqual(
                cli_main(["keygen", "--kid", "k-2026", "--seed-out", str(seed_p), "--jwks-out", str(jwks_p)]),
                0,
            )
            raw_rcpt = root / "unsigned_receipt.json"
            signed_rcpt = root / "signed_receipt.json"
            raw_rcpt.write_text(json.dumps({
                "receipt_id": "rcpt-kg-1",
                "seller_agent": "seller.example.com",
                "buyer_agent": "buyer.example.com",
                "resource_url": "https://seller.example.com/x402/task",
                "payment_ref": "eip155:84532:0x123",
                "amount_minor": 10000,
                "currency": "USDC",
                "request": {"target": "https://example.org"},
                "response": {"verdict": "ALLOW"},
                "sla_latency_ms": 88,
                "verdict": "FULFILLED",
            }), encoding="utf-8")
            self.assertEqual(
                cli_main(["sign-receipt", str(raw_rcpt), "--seed-file", str(seed_p), "--kid", "k-2026", "--out", str(signed_rcpt)]),
                0,
            )
            self.assertEqual(
                cli_main(["verify-receipt", str(signed_rcpt), "--jwks", str(jwks_p)]),
                0,
            )

            raw_q = root / "unsigned_quote.json"
            signed_q = root / "signed_quote.json"
            raw_q.write_text(json.dumps({
                "quote_id": "ql-kg-1",
                "seller_agent": "seller.example.com",
                "sku_or_skill": "audit.v1",
                "quantity": 2,
                "unit_price_minor": 5000,
                "currency": "USDC",
                "inventory_hold_id": "hold-kg-1",
                "ttl_seconds": 120,
            }), encoding="utf-8")
            self.assertEqual(
                cli_main(["sign-quote", str(raw_q), "--seed-file", str(seed_p), "--kid", "k-2026", "--out", str(signed_q)]),
                0,
            )
            self.assertEqual(
                cli_main(["verify-quote", str(signed_q), "--jwks", str(jwks_p), "--max-budget-minor", "10000"]),
                0,
            )


if __name__ == "__main__":
    unittest.main()
