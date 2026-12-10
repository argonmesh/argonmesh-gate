"""ArgonMesh Gate — Zero-Dependency A2A v1.0.1, MCP Config & Hybrid Post-Quantum Conformance Verifier."""

__version__ = "1.3.1"

from .mcp_auditor import (  # noqa: E402
    McpAuditReport,
    audit_mcp_config_text,
    strip_jsonc_comments_and_trailing_commas,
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
    "AuditFinding",
    "AuditReport",
    "McpAuditReport",
    "audit_agent_card_dict",
    "audit_mcp_config_text",
    "jcs_canonicalize",
    "probe_live_agent_card",
    "strip_jsonc_comments_and_trailing_commas",
    "validate_public_https_url",
]
