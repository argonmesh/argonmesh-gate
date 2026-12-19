"""ArgonMesh Gate — Zero-Dependency A2A v1.0.1, MCP Config, x402 v2 & Hybrid Post-Quantum Conformance Verifier."""

__version__ = "1.5.1"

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
from .x402_prober import (  # noqa: E402
    GENESIS_AUDIT_SHA256,
    MAX_PAYMENT_REQUIRED_HEADER_BYTES,
    AuditLogChainResult,
    X402ProbeCheck,
    X402ProbeReport,
    compute_audit_entry_sha256,
    probe_x402_endpoint,
    verify_proxy_audit_log,
)

__all__ = [
    "__version__",
    "ArtifactVerificationResult",
    "AuditFinding",
    "AuditLogChainResult",
    "AuditReport",
    "FULFILLMENT_RECEIPT_SCHEMA",
    "GENESIS_AUDIT_SHA256",
    "MAX_PAYMENT_REQUIRED_HEADER_BYTES",
    "McpAuditReport",
    "QUOTE_LOCK_SCHEMA",
    "X402ProbeCheck",
    "X402ProbeReport",
    "audit_agent_card_dict",
    "audit_mcp_config_text",
    "build_ed25519_jwk",
    "compute_audit_entry_sha256",
    "compute_payload_sha256",
    "create_fulfillment_receipt",
    "create_quote_lock",
    "discover_repo_targets",
    "jcs_canonicalize",
    "probe_live_agent_card",
    "probe_x402_endpoint",
    "render_step_summary_markdown",
    "strip_jsonc_comments_and_trailing_commas",
    "validate_public_https_url",
    "verify_fulfillment_receipt",
    "verify_proxy_audit_log",
    "verify_quote_lock",
]
