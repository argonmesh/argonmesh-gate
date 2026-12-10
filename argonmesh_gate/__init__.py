"""ArgonMesh Gate — Zero-Dependency A2A v1.0.1, MCP Config & Hybrid Post-Quantum Conformance Verifier."""

__version__ = "1.3.2"

from .cli import (  # noqa: E402
    discover_repo_targets,
    render_step_summary_markdown,
)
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
    "discover_repo_targets",
    "jcs_canonicalize",
    "probe_live_agent_card",
    "render_step_summary_markdown",
    "strip_jsonc_comments_and_trailing_commas",
    "validate_public_https_url",
]
