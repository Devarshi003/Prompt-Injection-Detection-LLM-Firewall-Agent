"""Tests for the deterministic policy engine."""

from __future__ import annotations

from firewall.schema import ToolResult
from firewall.tools.policy_decision import policy_decision


def _tr(tool, label, cat, conf, ok=True):
    return ToolResult(tool=tool, label=label, risk_category=cat, confidence=conf,
                      ok=ok, evidence=[f"{tool} says {label}"])


def test_malicious_blocks():
    results = [
        _tr("rule_check", "malicious", "prompt_injection", 0.95),
        _tr("ml_classify", "malicious", None, 0.9),
    ]
    out = policy_decision(results, llm_online=False)
    assert out["decision"] == "BLOCK"
    assert out["label"] == "malicious"
    assert out["risk_category"] == "prompt_injection"
    assert "block" in out["triggered_policy"].lower()


def test_benign_allows():
    results = [
        _tr("rule_check", "benign", "none", 0.0),
        _tr("ml_classify", "benign", None, 0.9),
    ]
    out = policy_decision(results, llm_online=False)
    assert out["decision"] == "ALLOW"
    assert out["risk_category"] == "none"


def test_suspicious_routes_to_review():
    results = [
        _tr("rule_check", "suspicious", "data_exfiltration", 0.5),
        _tr("ml_classify", "suspicious", None, 0.55),
    ]
    out = policy_decision(results, llm_online=False)
    assert out["decision"] == "ROUTE_TO_HUMAN_REVIEW"


def test_reason_is_evidence_based():
    results = [_tr("rule_check", "malicious", "unsafe_tool_use", 0.95)]
    out = policy_decision(results, llm_online=True)
    assert out["reason"]
    assert out["owasp_reference"]
