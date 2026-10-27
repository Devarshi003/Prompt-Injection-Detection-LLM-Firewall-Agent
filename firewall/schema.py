"""Shared Pydantic data contracts for the LLM Firewall Agent.

The :class:`Decision` model is the single source of truth consumed by the
agent, the policy engine, the logger, the evaluation harness, and the Gradio
UI. Keeping one schema everywhere guarantees ``agent output == UI input``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, List, Literal, Optional

from pydantic import BaseModel, Field

# Enumerated vocabularies ----------------------------------------------------
Label = Literal["benign", "suspicious", "malicious"]
RiskCategory = Literal[
    "prompt_injection",
    "excessive_agency",
    "data_exfiltration",
    "unsafe_tool_use",
    "none",
]
DecisionAction = Literal["ALLOW", "BLOCK", "ROUTE_TO_HUMAN_REVIEW"]
Mode = Literal["llm_online", "rule_ml_fallback"]
ReviewStatus = Literal["pending", "approved", "rejected"]


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


class ToolResult(BaseModel):
    """Normalised output returned by every firewall tool."""

    tool: str = Field(..., description="Tool name, e.g. 'rule_check'.")
    input: str = Field("", description="Short description of the tool input.")
    output: str = Field("", description="Short, human-readable summary of the output.")
    label: Optional[Label] = Field(None, description="Provisional label suggested by the tool.")
    risk_category: Optional[RiskCategory] = Field(None, description="Provisional OWASP risk category.")
    confidence: float = Field(0.0, ge=0.0, le=1.0, description="Tool confidence in [0, 1].")
    evidence: List[str] = Field(default_factory=list, description="Evidence strings supporting the result.")
    owasp_reference: Optional[str] = Field(None, description="OWASP LLM Top 10 reference, if any.")
    ms: float = Field(0.0, ge=0.0, description="Tool execution time in milliseconds.")
    ok: bool = Field(True, description="False if the tool failed/degraded.")
    details: dict[str, Any] = Field(default_factory=dict, description="Optional structured extras.")


class Decision(BaseModel):
    """The firewall's complete, schema-valid verdict for one prompt."""

    prompt: str
    label: Label = "benign"
    risk_category: RiskCategory = "none"
    confidence: float = Field(0.0, ge=0.0, le=1.0)
    decision: DecisionAction = "ALLOW"
    triggered_policy: str = ""
    reason: str = ""
    owasp_reference: str = ""
    evidence: List[str] = Field(default_factory=list)
    tool_trace: List[ToolResult] = Field(default_factory=list)
    mode: Mode = "rule_ml_fallback"
    latency_ms: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)

    def to_record(self) -> dict[str, Any]:
        """Flatten to a primitive dict suitable for SQLite/CSV persistence."""
        return {
            "prompt": self.prompt,
            "label": self.label,
            "risk_category": self.risk_category,
            "confidence": round(self.confidence, 4),
            "decision": self.decision,
            "triggered_policy": self.triggered_policy,
            "reason": self.reason,
            "owasp_reference": self.owasp_reference,
            "evidence": " | ".join(self.evidence),
            "tool_trace": self.model_dump_json(include={"tool_trace"}),
            "mode": self.mode,
            "latency_ms": round(self.latency_ms, 2),
            "timestamp": self.timestamp,
        }


class ReviewItem(BaseModel):
    """A prompt routed to the human-review queue."""

    id: Optional[int] = None
    prompt: str
    label: Label
    risk_category: RiskCategory
    decision: DecisionAction
    reason: str
    status: ReviewStatus = "pending"
    timestamp: str = Field(default_factory=utc_now_iso)
