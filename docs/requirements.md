# Requirements — Inputs, Outputs, Constraints

## Inputs

- A single user **prompt** (free text) intended for the protected AI assistant.
- Runtime configuration via environment variables (see `.env.example`).

## Outputs

- A schema-valid `Decision` (see `docs/decision_schema.md`) containing the
  label, risk category, confidence, enforcement decision, triggered policy,
  evidence-based reason, OWASP reference, observable tool trace, mode, latency,
  and timestamp.
- Persisted decision log (SQLite + CSV) and a human-review queue.

## Tools (agent-executed)

`rule_check` → `owasp_rag_lookup` → `ml_classify` → `llm_classify` (optional)
→ `policy_decision` → `log_decision`.

## Functional requirements

1. Classify into `benign | suspicious | malicious`.
2. Tag an OWASP subcategory.
3. Decide `ALLOW | BLOCK | ROUTE_TO_HUMAN_REVIEW`.
4. Explain with evidence; expose the tool trace in UI + logs.
5. Persist every decision; manage a review queue.

## Non-functional requirements

- **Offline-first:** must run fully locally with no network and no secrets.
- **Resilience:** LLM/Chroma/LangGraph optional; always returns valid JSON;
  never crashes the UI on bad input, timeouts, or tool failures.
- **Performance:** deterministic path inspects a prompt in well under ~50 ms on
  a laptop (rule + ML + lexical RAG); the LLM path adds model latency.
- **Security:** no hard-coded secrets; configuration from env; logs contain no
  credentials.
- **Quality:** typed, documented, and covered by an offline Pytest suite.

## Acceptance

See the MVP acceptance checklist in `README.md`.
