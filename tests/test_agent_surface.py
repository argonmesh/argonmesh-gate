"""Unit tests verifying argonmesh-gate's machine-readable agent adoption surface."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_agent_surface_verify_passes_cleanly() -> None:
    spec = importlib.util.spec_from_file_location(
        "verify_gate_agent_surface",
        str(ROOT / "agent" / "verify_agent_surface.py"),
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.verify_surface(ROOT) == []
    assert mod.main(["--check"]) == 0

    idx = json.loads((ROOT / "agent" / "index.json").read_text(encoding="utf-8"))
    assert idx["schema"] == "argonmesh.agent-surface/1"
    assert idx["package"] == "argonmesh-gate"
    assert len(idx["subcommands"]) >= 7
