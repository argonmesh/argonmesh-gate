"""ArgonMesh Gate — Zero-Dependency A2A v1.0.1, MCP Config & Hybrid Post-Quantum Conformance Verifier."""

from .mcp_auditor import (
    McpAuditReport,
    audit_mcp_config_text,
    strip_jsonc_comments_and_trailing_commas,
)
from .verifier import (
    AuditFinding,
    AuditReport,
    audit_agent_card_dict,
    jcs_canonicalize,
    probe_live_agent_card,
    validate_public_https_url,
)

__version__ = "1.3.0"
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
