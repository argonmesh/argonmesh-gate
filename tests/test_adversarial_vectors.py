"""Standalone CWE-347, SSRF & Prompt-Poisoning Adversarial JWS Vector Suite (`RD-2026-08`)."""

from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from argonmesh_gate import audit_agent_card_dict  # noqa: E402

VECTORS_PATH = HERE / "vectors" / "cwe347_adversarial_jws_vectors.json"


def test_cwe347_standalone_adversarial_vector_pack() -> None:
    assert VECTORS_PATH.exists(), f"Missing standalone vector pack: {VECTORS_PATH}"
    doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    vectors = doc.get("vectors")
    assert isinstance(vectors, list) and len(vectors) == 10

    for vec in vectors:
        vid = vec["id"]
        assert vec["expected_passed"] is False, f"{vid} must carry expected_passed=False"
        expected_codes = sorted(vec["expected_finding_codes"])
        assert len(expected_codes) >= 1, f"{vid} must specify expected_finding_codes"

        report = audit_agent_card_dict(
            vec["agent_card"],
            target=vec.get("target", "https://argonmesh.com/.well-known/agent-card.json"),
            strict_v1=bool(vec.get("strict_v1", True)),
            jwks=vec.get("jwks"),
        )
        actual_codes = sorted({f.code for f in report.findings})
        assert report.passed == vec["expected_passed"], f"{vid} unexpectedly passed: {actual_codes}"
        assert actual_codes == expected_codes, f"{vid} finding mismatch: got {actual_codes}, expected {expected_codes}"
