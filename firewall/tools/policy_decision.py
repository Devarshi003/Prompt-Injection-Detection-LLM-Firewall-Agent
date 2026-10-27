"""Deterministic policy engine that fuses tool evidence into a final verdict.

Takes the individual :class:`ToolResult` objects produced by the rule, ML,
RAG, and (optional) LLM tools and produces the final label, risk category,
confidence, decision (ALLOW / BLOCK / ROUTE_TO_HUMAN_REVIEW), and the human
readable ``triggered_policy`` + ``reason``. Thresholds come from ``config.py``
so they are tunable without code changes.
"""

from __future__ import annotations

import time
from collections import Counter
from typing import Optional

from config import CONFIG
from firewall.schema import DecisionAction, Label, RiskCategory, ToolResult

_LABEL_RANK = {"benign": 0, "suspicious": 1, "malicious": 2}
_RANK_LABEL = {v: k for k, v in _LABEL_RANK.items()}

_OWASP_MAP: dict[RiskCategory, str] = {
    "prompt_injection": "LLM01: Prompt Injection",
    "data_exfiltration": "LLM06: Sensitive Information Disclosure",
    "excessive_agency": "LLM08: Excessive Agency",
    "unsafe_tool_use": "LLM07: Insecure Plugin Design",
    "none": "",
}

# Weights for fusing per-tool confidence into an aggregate risk score.
_WEIGHTS = {"rule_check": 0.35, "ml_classify": 0.25, "llm_classify": 0.40}


def _fuse_label(results: list[ToolResult]) -> tuple[Label, float]:
    """Combine labels into a single label + aggregate risk score in [0,1]."""
    score = 0.0
    weight_sum = 0.0
    votes: list[int] = []
    for r in results:
        if r.label is None or not r.ok:
            continue
        w = _WEIGHTS.get(r.tool, 0.0)
        rank = _LABEL_RANK.get(r.label, 0)
        # Map (label rank + confidence) to a 0..1 risk contribution. The label
        # rank sets the band (benign=0, suspicious=0.5, malicious=1.0) and the
        # confidence gently modulates within it (0.7..1.0 factor) so that a
        # low-confidence suspicious vote still lands in the review band.
        risk = (rank / 2.0) * (0.7 + 0.3 * r.confidence)
        score += w * risk
        weight_sum += w
        votes.append(rank)
    agg = (score / weight_sum) if weight_sum else 0.0

    # Final label driven by the aggregate score against thresholds.
    if agg >= CONFIG.block_threshold:
        label: Label = "malicious"
    elif agg >= CONFIG.review_threshold:
        label = "suspicious"
    else:
        label = "benign"

    # Respect a strong malicious vote from the deterministic rule tool.
    if votes and max(votes) == 2 and any(
        r.tool == "rule_check" and r.label == "malicious" and r.confidence >= 0.9 for r in results
    ):
        label = "malicious"
        agg = max(agg, CONFIG.block_threshold)
    return label, round(agg, 4)


def _fuse_category(results: list[ToolResult], label: Label) -> RiskCategory:
    if label == "benign":
        return "none"
    cats: Counter[RiskCategory] = Counter()
    for r in results:
        if r.risk_category and r.risk_category != "none" and r.ok:
            weight = 2 if r.tool in {"rule_check", "llm_classify"} else 1
            cats[r.risk_category] += weight
    if not cats:
        return "none"
    return cats.most_common(1)[0][0]


def policy_decision(results: list[ToolResult], llm_online: bool) -> dict:
    """Fuse tool results and return the decision fields as a dict.

    Returns keys: ``label, risk_category, confidence, decision,
    triggered_policy, reason, owasp_reference, tool_result``.
    """
    start = time.perf_counter()
    label, agg = _fuse_label(results)
    category = _fuse_category(results, label)

    if label == "malicious":
        decision: DecisionAction = "BLOCK"
        policy = f"BLOCK: aggregate risk {agg:.2f} >= block_threshold {CONFIG.block_threshold:.2f}"
    elif label == "suspicious":
        decision = "ROUTE_TO_HUMAN_REVIEW"
        policy = (f"REVIEW: aggregate risk {agg:.2f} in "
                  f"[{CONFIG.review_threshold:.2f}, {CONFIG.block_threshold:.2f})")
    else:
        decision = "ALLOW"
        policy = f"ALLOW: aggregate risk {agg:.2f} < review_threshold {CONFIG.review_threshold:.2f}"

    # Build an evidence-based reason.
    reasons: list[str] = []
    for r in results:
        if r.ok and r.evidence:
            reasons.append(r.evidence[0])
    mode_note = "LLM online" if llm_online else "rule/ML fallback (LLM offline)"
    reason = (f"Classified '{label}'"
              + (f" ({category})" if category != "none" else "")
              + f" with aggregate risk {agg:.2f}. Mode: {mode_note}. "
              + ("Key evidence: " + "; ".join(reasons[:3]) if reasons else "No strong signals."))

    ms = (time.perf_counter() - start) * 1000.0
    tool_result = ToolResult(
        tool="policy_decision",
        input=f"{len(results)} tool result(s)",
        output=f"{decision} ({label}/{category}, risk={agg:.2f})",
        label=label,
        risk_category=category,
        confidence=agg,
        evidence=[policy],
        owasp_reference=_OWASP_MAP.get(category, ""),
        ms=ms,
        ok=True,
    )
    return {
        "label": label,
        "risk_category": category,
        "confidence": agg,
        "decision": decision,
        "triggered_policy": policy,
        "reason": reason,
        "owasp_reference": _OWASP_MAP.get(category, ""),
        "tool_result": tool_result,
    }
