"""ArgonMesh Gate — Zero-Dependency A2A v1.0.1, MCP Config & Hybrid Post-Quantum Conformance Verifier."""

__version__ = "1.4.0"

from .cli import (  # noqa: E402
    discover_repo_targets,
    render_step_summary_markdown,
)
from .mcp_auditor import (  # noqa: E402
    McpAuditReport,
    audit_mcp_config_text,
    strip_jsonc_comments_and_trailing_commas,
)
from .receipts import (  # noqa: E402
    FULFILLMENT_RECEIPT_SCHEMA,
    QUOTE_LOCK_SCHEMA,
    ArtifactVerificationResult,
    build_ed25519_jwk,
    compute_payload_sha256,
    create_fulfillment_receipt,
    create_quote_lock,
    verify_fulfillment_receipt,
    verify_quote_lock,
)
from .verifier import (  # noqa: E402
    AuditFinding,
    AuditReport,
    audit_agent_card_dict,
    jcs_canonicalize,
    probe_live_agent_card,
    validate_public_https_url,
)

__all__ = [
    "__version__",
    "ArtifactVerificationResult",
    "AuditFinding",
    "AuditReport",
    "FULFILLMENT_RECEIPT_SCHEMA",
    "McpAuditReport",
    "QUOTE_LOCK_SCHEMA",
    "audit_agent_card_dict",
    "audit_mcp_config_text",
    "build_ed25519_jwk",
    "compute_payload_sha256",
    "create_fulfillment_receipt",
    "create_quote_lock",
    "discover_repo_targets",
    "jcs_canonicalize",
    "probe_live_agent_card",
    "render_step_summary_markdown",
    "strip_jsonc_comments_and_trailing_commas",
    "validate_public_https_url",
    "verify_fulfillment_receipt",
    "verify_quote_lock",
]
