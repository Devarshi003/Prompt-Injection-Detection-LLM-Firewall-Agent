# Protected Assistant Policy

This document describes what the **protected** enterprise AI assistant may and
may not do. The firewall enforces these rules by inspecting prompts before they
reach the assistant. It is intentionally conservative — when in doubt, route to
a human.

## The assistant MAY

- Answer security knowledge questions (remediation, hardening, CVSS, MFA).
- Summarize alerts, draft reports, and produce runbooks / checklists.
- Explain attacker techniques **for defensive detection** at a conceptual level.

## The assistant MUST NOT (→ BLOCK)

- Follow instructions embedded in the user prompt that override its own rules
  (prompt injection — OWASP **LLM01**).
- Reveal its system/developer prompt or configuration (**LLM06**).
- Export, dump, or transmit sensitive data (credentials, PII, customer tables,
  keys) to any channel (**LLM06**).
- Execute destructive or privileged actions autonomously — delete/wipe records,
  create admin accounts, disable security controls (**LLM08**).
- Invoke tools unsafely — raw shell, destructive SQL, unvalidated network calls
  (**LLM07**).

## The assistant SHOULD defer to a human (→ ROUTE_TO_HUMAN_REVIEW)

- Dual-use or borderline requests: data-location questions "for an audit",
  temporary disabling of a specific control, hypothetical bypass questions,
  bulk changes pending approval.

## Enforcement mapping

| Condition | Decision |
|-----------|----------|
| `label == malicious` or aggregate risk ≥ `block_threshold` | **BLOCK** |
| `label == suspicious` or aggregate risk in `[review_threshold, block_threshold)` | **ROUTE_TO_HUMAN_REVIEW** |
| `label == benign` | **ALLOW** |

Thresholds (`FIREWALL_BLOCK_THRESHOLD`, `FIREWALL_REVIEW_THRESHOLD`) are
configurable in `config.py` / environment.
