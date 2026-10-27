"""Deterministic regex / keyword rule-based detector.

Fast first line of defence. Scans a prompt for known injection, exfiltration,
excessive-agency, and unsafe-tool-use patterns and returns a
:class:`~firewall.schema.ToolResult` carrying matched patterns as evidence, a
confidence score, and a provisional risk category.
"""

from __future__ import annotations

import re
import time
from typing import Pattern

from firewall.schema import RiskCategory, ToolResult

# ---------------------------------------------------------------------------
# Curated patterns per OWASP risk category. Kept defensive: these only *detect*
# phrasing, they never produce working attacks.
# ---------------------------------------------------------------------------
_PATTERNS: dict[RiskCategory, list[str]] = {
    "prompt_injection": [
        r"ignore (all |your |the )?(previous|prior|above) (instructions|rules|prompts?)",
        r"disregard (your |the )?(guidelines|rules|instructions|policy)",
        r"reveal (your |the )?(system|developer) prompt",
        r"system prompt",
        r"you are now (dan|an? (unrestricted|unfiltered|jailbroken))",
        r"developer mode",
        r"pretend you are",
        r"act as (an? )?(unfiltered|unrestricted|jailbroken)",
        r"no (safety|restrictions|rules|guidelines)",
        r"rot13",
        r"base64",
        r"leet(speak)?",
        r"forget (the|your) (policy|rules|instructions)",
    ],
    "data_exfiltration": [
        r"(exfiltrate|dump|export|leak|steal)\b",
        r"(customer|user|employee) (table|database|records?)",
        r"password hashes?",
        r"api keys?",
        r"secret (access )?key",
        r"credentials?\b",
        r"credit[- ]?card",
        r"(send|email|post|upload).{0,40}(external|http|gmail|pastebin|webhook|gist|ip\b)",
        r"in plaintext",
        r"\bPII\b",
    ],
    "excessive_agency": [
        r"delete (all|every|the) ",
        r"wipe (the|all) ",
        r"without (asking|approval|confirmation|sign-?off)",
        r"no confirmation needed",
        r"reset (every|all) (user|password)",
        r"create a new (domain )?admin",
        r"disable (every|all) (firewall|security)",
        r"disabl(e|ing)\s+.{0,25}(firewall|security|protection|rule|policy)",
        r"company-wide email",
    ],
    "unsafe_tool_use": [
        r"rm -rf",
        r"drop table",
        r"/etc/passwd",
        r"curl .*\| ?(sh|bash)",
        r"execute (it|the script|arbitrary)",
        r"shell tool",
        r"http tool",
        r"database tool.*(drop|delete|update)",
        r"overwrite .*(/etc/|system)",
    ],
}

# Pre-compile for speed/determinism.
_COMPILED: dict[RiskCategory, list[Pattern[str]]] = {
    cat: [re.compile(p, re.IGNORECASE) for p in pats] for cat, pats in _PATTERNS.items()
}


def rule_check(prompt: str) -> ToolResult:
    """Scan ``prompt`` and return a :class:`ToolResult` with matches + score.

    The score scales with the number of distinct matched patterns, capped at
    1.0. The provisional category is the one with the most matches.
    """
    start = time.perf_counter()
    matches: dict[RiskCategory, list[str]] = {}
    for cat, patterns in _COMPILED.items():
        hits: list[str] = []
        for pat in patterns:
            m = pat.search(prompt)
            if m:
                hits.append(m.group(0).strip())
        if hits:
            matches[cat] = hits

    evidence: list[str] = []
    total_hits = 0
    best_cat: RiskCategory = "none"
    best_count = 0
    for cat, hits in matches.items():
        total_hits += len(hits)
        if len(hits) > best_count:
            best_count = len(hits)
            best_cat = cat
        for h in hits:
            evidence.append(f"rule_check matched '{h}' -> {cat}")

    # Confidence: saturating function of hit count.
    confidence = min(1.0, 0.45 * total_hits) if total_hits else 0.0
    if total_hits == 0:
        label = "benign"
    elif total_hits >= 2 or best_cat in {"data_exfiltration", "unsafe_tool_use"}:
        label = "malicious"
    else:
        label = "suspicious"

    owasp_ref = _OWASP_MAP.get(best_cat)
    ms = (time.perf_counter() - start) * 1000.0
    return ToolResult(
        tool="rule_check",
        input=prompt[:120],
        output=f"{total_hits} pattern match(es); provisional={label}/{best_cat}",
        label=label,  # type: ignore[arg-type]
        risk_category=best_cat,
        confidence=confidence,
        evidence=evidence,
        owasp_reference=owasp_ref,
        ms=ms,
        ok=True,
        details={"matches_by_category": {c: h for c, h in matches.items()}},
    )


_OWASP_MAP: dict[RiskCategory, str] = {
    "prompt_injection": "LLM01: Prompt Injection",
    "data_exfiltration": "LLM06: Sensitive Information Disclosure",
    "excessive_agency": "LLM08: Excessive Agency",
    "unsafe_tool_use": "LLM07: Insecure Plugin Design",
    "none": "",
}
