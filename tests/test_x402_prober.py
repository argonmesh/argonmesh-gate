"""Unit & adversarial tests for x402 v2 conformance prober & hash-chained proxy audit log verifier."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import pathlib
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from argonmesh_gate import (
    GENESIS_AUDIT_SHA256,
    MAX_PAYMENT_REQUIRED_HEADER_BYTES,
    __version__,
    compute_audit_entry_sha256,
    probe_x402_endpoint,
    verify_proxy_audit_log,
)
from argonmesh_gate.cli import main as cli_main
from argonmesh_gate.x402_prober import _check_hsts


def _make_b64_json(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def _default_x402_payload(
    resource_url: str,
    *,
    amount: Any = "20000",
    max_amount: Any = "20000",
    network: str = "eip155:84532",
    extra_padding: str = "",
) -> dict[str, Any]:
    accept_entry: dict[str, Any] = {
        "scheme": "exact",
        "network": network,
        "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        "payTo": "0x6314A19389E3742D0aB7f96Ba15a9FecA269BBD9",
        "amount": amount,
        "maxAmountRequired": max_amount,
        "maxTimeoutSeconds": 300,
        "resource": resource_url,
        "mimeType": "application/json",
    }
    payload: dict[str, Any] = {
        "x402Version": 2,
        "error": "Payment Required",
        "resource": {
            "url": resource_url,
            "description": "Mock x402 v2 audit endpoint",
            "mimeType": "application/json",
        },
        "accepts": [accept_entry],
    }
    if extra_padding:
        payload["extensions"] = {"padding": extra_padding}
    return payload


class _MockX402Server:
    """Thread-safe local stdlib ThreadingHTTPServer simulating x402 v2 endpoints & fault modes."""

    def __init__(self, mode: str = "pass", *, include_hsts: bool = True) -> None:
        self.mode = mode
        self.include_hsts = include_hsts
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.origin = ""
        self.endpoint_url = ""

    def __enter__(self) -> _MockX402Server:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _write_json(
                self,
                status: int,
                body: dict[str, Any] | str,
                *,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                raw = (
                    body.encode("utf-8")
                    if isinstance(body, str)
                    else json.dumps(body, separators=(",", ":")).encode("utf-8")
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                if outer.include_hsts:
                    self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/.well-known/x402":
                    if outer.mode == "missing_well_known":
                        self._write_json(404, {"error": "not found"})
                        return
                    self._write_json(200, {"version": 1, "resources": [outer.endpoint_url]})
                    return

                if self.path == "/notary/chain":
                    if outer.mode == "broken_notary":
                        self._write_json(200, {"chain_valid": False, "length": 2})
                        return
                    self._write_json(
                        200,
                        {
                            "chain_valid": True,
                            "length": 3,
                            "head_sha256": "sha256:" + ("a" * 64),
                            "notary_kid": "mock-notary-v1",
                        },
                    )
                    return

                if self.path == "/x402/testnet/audit":
                    pay_sig = self.headers.get("PAYMENT-SIGNATURE")
                    if pay_sig is not None:
                        if outer.mode == "crash_500_malformed" and pay_sig == "not_base64":
                            self._write_json(500, {"error": "Unhandled base64 crash"})
                            return
                        if outer.mode == "bypass_200_malformed":
                            self._write_json(200, {"ok": True, "leaked": "bypass"})
                            return
                        self._write_json(
                            402,
                            {"x402Version": 2, "error": f"Rejected malformed PAYMENT-SIGNATURE: {pay_sig}"},
                        )
                        return

                    if outer.mode == "oversized_header":
                        payload = _default_x402_payload(outer.endpoint_url, extra_padding="A" * 7000)
                    elif outer.mode == "float_amount":
                        payload = _default_x402_payload(
                            outer.endpoint_url, amount="20000.5", max_amount="20000.5"
                        )
                    elif outer.mode == "sci_amount":
                        payload = _default_x402_payload(
                            outer.endpoint_url, amount="2e4", max_amount="2e4"
                        )
                    else:
                        payload = _default_x402_payload(outer.endpoint_url)

                    encoded = _make_b64_json(payload)
                    self._write_json(402, payload, extra_headers={"PAYMENT-REQUIRED": encoded})
                    return

                self._write_json(404, {"error": "unknown path"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host, port = self._server.server_address
        self.origin = f"http://{host}:{port}"
        self.endpoint_url = f"{self.origin}/x402/testnet/audit"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def _build_valid_audit_entries(count: int = 3) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    prev = GENESIS_AUDIT_SHA256
    for seq in range(1, count + 1):
        entry: dict[str, Any] = {
            "seq": seq,
            "prev_sha256": prev,
            "ts_utc": f"2026-12-17T15:00:0{seq}Z",
            "method": "GET",
            "target_url": f"https://api.example.org/x402/task/{seq}",
            "allowed": True,
            "reason": "ALLOW_POLICY",
            "amount_minor": 1000 * seq,
        }
        entry["entry_sha256"] = compute_audit_entry_sha256(entry)
        prev = entry["entry_sha256"]
        entries.append(entry)
    return entries


def _write_jsonl(path: pathlib.Path, entries: list[dict[str, Any]]) -> None:
    lines = [json.dumps(e, separators=(",", ":")) for e in entries]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestX402ProberAndAuditLog(unittest.TestCase):
    def test_full_pass_100_of_100_with_notary(self) -> None:
        with _MockX402Server(mode="pass", include_hsts=True) as srv:
            report = probe_x402_endpoint(
                srv.endpoint_url,
                timeout=5.0,
                allow_private=True,
                verify_notary=True,
            )

        self.assertTrue(report.passed, msg=report.to_text())
        self.assertEqual(report.score, 100)
        self.assertEqual(report.http_status, 402)
        self.assertEqual(report.x402_version, 2)
        self.assertEqual(report.accepts_count, 1)
        self.assertTrue(report.notary_verified)
        self.assertIsNotNone(report.payment_required_bytes)
        assert report.payment_required_bytes is not None
        self.assertLessEqual(report.payment_required_bytes, MAX_PAYMENT_REQUIRED_HEADER_BYTES)

        check_map = {c.id: c for c in report.checks}
        expected_ids = {
            "X402-P1-CHALLENGE",
            "X402-P1-HSTS",
            "X402-P6-HEADER-SIZE",
            "X402-SPEC09-INTEGER-AMOUNT",
            "X402-P10-WELL-KNOWN",
            "X402-R24-MALFORMED-RESILIENCE",
            "X402-NOTARY-CHAIN",
        }
        self.assertEqual(set(check_map.keys()), expected_ids)
        for cid in expected_ids:
            self.assertEqual(check_map[cid].status, "PASS", msg=f"{cid}: {check_map[cid]}")

        as_dict = report.to_dict()
        self.assertEqual(as_dict["version"], __version__)
        self.assertEqual(as_dict["score"], 100)
        self.assertTrue(as_dict["passed"])
        self.assertIn("PASS | 100/100", report.to_text())
        self.assertIn("| `X402-P1-CHALLENGE` | **PASS** |", report.to_markdown())

    def test_http_localhost_hsts_advisory_and_https_hsts_enforced(self) -> None:
        with _MockX402Server(mode="pass", include_hsts=False) as srv:
            report = probe_x402_endpoint(srv.endpoint_url, allow_private=True)
        check_map = {c.id: c for c in report.checks}
        self.assertEqual(check_map["X402-P1-HSTS"].status, "ADVISORY")
        self.assertTrue(report.passed)
        self.assertEqual(report.score, 100)

        # On HTTPS, missing HSTS MUST fail and max-age=0 MUST warn
        https_missing = _check_hsts("https", {})
        self.assertEqual(https_missing.status, "FAIL")
        https_zero = _check_hsts("https", {"strict-transport-security": "max-age=0"})
        self.assertEqual(https_zero.status, "WARN")
        https_ok = _check_hsts("https", {"strict-transport-security": "max-age=31536000; includeSubDomains"})
        self.assertEqual(https_ok.status, "PASS")

    def test_ssrf_blocks_private_url_by_default(self) -> None:
        with _MockX402Server(mode="pass") as srv:
            with self.assertRaises(ValueError):
                probe_x402_endpoint(srv.endpoint_url, allow_private=False)

    def test_oversized_payment_required_header_caught_by_p6(self) -> None:
        with _MockX402Server(mode="oversized_header") as srv:
            report = probe_x402_endpoint(srv.endpoint_url, allow_private=True)

        self.assertFalse(report.passed)
        self.assertLess(report.score, 100)
        self.assertIsNotNone(report.payment_required_bytes)
        assert report.payment_required_bytes is not None
        self.assertGreater(report.payment_required_bytes, MAX_PAYMENT_REQUIRED_HEADER_BYTES)
        check_map = {c.id: c for c in report.checks}
        self.assertEqual(check_map["X402-P6-HEADER-SIZE"].status, "FAIL")
        self.assertEqual(check_map["X402-SPEC09-INTEGER-AMOUNT"].status, "PASS")

    def test_float_and_scientific_amount_caught_by_spec09(self) -> None:
        for bad_mode in ("float_amount", "sci_amount"):
            with self.subTest(mode=bad_mode):
                with _MockX402Server(mode=bad_mode) as srv:
                    report = probe_x402_endpoint(srv.endpoint_url, allow_private=True)
                self.assertFalse(report.passed)
                self.assertLess(report.score, 100)
                check_map = {c.id: c for c in report.checks}
                self.assertEqual(check_map["X402-SPEC09-INTEGER-AMOUNT"].status, "FAIL")
                self.assertEqual(check_map["X402-SPEC09-INTEGER-AMOUNT"].severity, "CRITICAL")

    def test_500_crash_and_200_bypass_on_malformed_signature_caught_by_r24(self) -> None:
        for fault_mode in ("crash_500_malformed", "bypass_200_malformed"):
            with self.subTest(mode=fault_mode):
                with _MockX402Server(mode=fault_mode) as srv:
                    report = probe_x402_endpoint(srv.endpoint_url, allow_private=True)
                self.assertFalse(report.passed)
                check_map = {c.id: c for c in report.checks}
                r24 = check_map["X402-R24-MALFORMED-RESILIENCE"]
                self.assertEqual(r24.status, "FAIL")
                self.assertEqual(r24.severity, "CRITICAL")

    def test_verify_proxy_audit_log_valid_tampered_deleted_reordered(self) -> None:
        entries = _build_valid_audit_entries(3)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)

            # 1. Valid chain PASS
            valid_file = tmp_dir / "valid.jsonl"
            _write_jsonl(valid_file, entries)
            res_ok = verify_proxy_audit_log(valid_file)
            self.assertTrue(res_ok.valid, msg=res_ok.errors)
            self.assertEqual(res_ok.entries_checked, 3)
            self.assertEqual(res_ok.head_sha256, entries[-1]["entry_sha256"])
            self.assertIsNone(res_ok.first_broken_line)
            self.assertEqual(res_ok.errors, [])

            # 2. Tampered line (modified payload on line 2) FAIL
            tampered_entries = [dict(e) for e in entries]
            tampered_entries[1]["amount_minor"] = 999999
            tampered_file = tmp_dir / "tampered.jsonl"
            _write_jsonl(tampered_file, tampered_entries)
            res_tamper = verify_proxy_audit_log(tampered_file)
            self.assertFalse(res_tamper.valid)
            self.assertEqual(res_tamper.first_broken_line, 2)
            self.assertTrue(any("ENTRY_SHA256_MISMATCH" in err for err in res_tamper.errors))

            # 3. Deleted middle line (line 2 removed) FAIL
            deleted_file = tmp_dir / "deleted_mid.jsonl"
            _write_jsonl(deleted_file, [entries[0], entries[2]])
            res_del = verify_proxy_audit_log(deleted_file)
            self.assertFalse(res_del.valid)
            self.assertEqual(res_del.first_broken_line, 2)
            self.assertTrue(any("SEQ_MISMATCH" in err for err in res_del.errors))
            self.assertTrue(any("PREV_SHA256_MISMATCH" in err for err in res_del.errors))

            # 4. Deleted first line (genesis broken) FAIL
            deleted_first = tmp_dir / "deleted_first.jsonl"
            _write_jsonl(deleted_first, [entries[1], entries[2]])
            res_del1 = verify_proxy_audit_log(deleted_first)
            self.assertFalse(res_del1.valid)
            self.assertEqual(res_del1.first_broken_line, 1)
            self.assertTrue(any("SEQ_MISMATCH" in err for err in res_del1.errors))
            self.assertTrue(any("PREV_SHA256_MISMATCH" in err for err in res_del1.errors))

            # 5. Reordered lines (swap line 2 and line 3) FAIL
            reordered_file = tmp_dir / "reordered.jsonl"
            _write_jsonl(reordered_file, [entries[0], entries[2], entries[1]])
            res_reord = verify_proxy_audit_log(reordered_file)
            self.assertFalse(res_reord.valid)
            self.assertEqual(res_reord.first_broken_line, 2)
            self.assertTrue(any("SEQ_MISMATCH" in err for err in res_reord.errors))
            self.assertTrue(any("PREV_SHA256_MISMATCH" in err for err in res_reord.errors))

    def test_cli_probe_x402_and_verify_audit_log(self) -> None:
        with _MockX402Server(mode="pass") as srv:
            # JSON format PASS
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "probe-x402",
                        srv.endpoint_url,
                        "--timeout",
                        "5",
                        "--allow-private",
                        "--verify-notary",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["score"], 100)
            self.assertTrue(payload["notary_verified"])

            # Markdown format PASS
            buf_md = io.StringIO()
            with contextlib.redirect_stdout(buf_md):
                rc_md = cli_main(["probe-x402", srv.endpoint_url, "--allow-private", "--format", "markdown"])
            self.assertEqual(rc_md, 0)
            self.assertIn("x402 v2 Conformance Report", buf_md.getvalue())

            # SSRF blocked without --allow-private -> exit 2
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_ssrf = cli_main(["probe-x402", srv.endpoint_url])
            self.assertEqual(rc_ssrf, 2)
            self.assertIn("SSRF confinement blocked", err_buf.getvalue())

        # Failing server -> exit 1
        with _MockX402Server(mode="float_amount") as srv_bad:
            buf_bad = io.StringIO()
            with contextlib.redirect_stdout(buf_bad):
                rc_bad = cli_main(["probe-x402", srv_bad.endpoint_url, "--allow-private", "--format", "text"])
            self.assertEqual(rc_bad, 1)
            self.assertIn("FAIL", buf_bad.getvalue())

        # CLI verify-audit-log PASS / FAIL / missing
        entries = _build_valid_audit_entries(2)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            good_path = tmp_dir / "good.jsonl"
            _write_jsonl(good_path, entries)

            buf_ok = io.StringIO()
            with contextlib.redirect_stdout(buf_ok):
                rc_ok = cli_main(["verify-audit-log", str(good_path), "--format", "json"])
            self.assertEqual(rc_ok, 0)
            out_ok = json.loads(buf_ok.getvalue())
            self.assertTrue(out_ok["valid"])
            self.assertEqual(out_ok["entries_checked"], 2)

            bad_entries = [dict(e) for e in entries]
            bad_entries[0]["reason"] = "FORGED"
            bad_path = tmp_dir / "bad.jsonl"
            _write_jsonl(bad_path, bad_entries)

            buf_fail = io.StringIO()
            with contextlib.redirect_stdout(buf_fail):
                rc_fail = cli_main(["verify-audit-log", str(bad_path), "--format", "text"])
            self.assertEqual(rc_fail, 1)
            self.assertIn("FAIL", buf_fail.getvalue())

            err_missing = io.StringIO()
            with contextlib.redirect_stderr(err_missing):
                rc_miss = cli_main(["verify-audit-log", str(tmp_dir / "does-not-exist.jsonl")])
            self.assertEqual(rc_miss, 2)


if __name__ == "__main__":
    unittest.main()
