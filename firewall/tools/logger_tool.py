"""Thin tool wrapper that persists a Decision via the store layer.

Kept as a separate "tool" so the agent's tool_trace can record the logging
step explicitly, matching the orchestration described in the spec.
"""

from __future__ import annotations

import time

from firewall import store
from firewall.schema import Decision, ToolResult


def log_decision(decision: Decision) -> ToolResult:
    """Persist ``decision`` and return a ToolResult describing the write."""
    start = time.perf_counter()
    ok = True
    row_id = -1
    try:
        row_id = store.save_decision(decision)
    except Exception as exc:  # pragma: no cover - store already defensive
        ok = False
        detail = str(exc)
    else:
        detail = f"row_id={row_id}"

    ms = (time.perf_counter() - start) * 1000.0
    return ToolResult(
        tool="log_decision",
        input=f"{decision.decision} / {decision.label}",
        output=f"persisted to SQLite+CSV ({detail})",
        evidence=[f"log_decision: {detail}"],
        ms=ms,
        ok=ok,
        details={"row_id": row_id},
    )
