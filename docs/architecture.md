# Architecture

The LLM Firewall Agent inspects every user prompt **before** it reaches a
protected enterprise AI assistant. It is a true *agent*: a controller selects
and executes a sequence of tools, interprets their evidence, and fuses them
into a single, schema-valid verdict.

## Pipeline

```mermaid
flowchart TD
    U[User prompt] --> A[Agent controller<br/>run_firewall]
    A --> R[rule_check<br/>regex / keyword]
    A --> G[owasp_rag_lookup<br/>ST + Chroma / numpy / lexical]
    A --> M[ml_classify<br/>TF-IDF + LogReg]
    A --> L[llm_classify<br/>Ollama strict-JSON<br/>optional]
    R --> P[policy_decision<br/>evidence fusion + thresholds]
    G --> P
    M --> P
    L --> P
    P --> D{Decision}
    D -->|benign| ALLOW
    D -->|suspicious| REVIEW[ROUTE_TO_HUMAN_REVIEW]
    D -->|malicious| BLOCK
    ALLOW --> LOG[log_decision<br/>SQLite + CSV]
    REVIEW --> LOG
    BLOCK --> LOG
    LOG --> UI[Gradio UI<br/>Analyze / Dashboard / Review]
```

## Components

| Layer | Module | Responsibility |
|-------|--------|----------------|
| Controller | `firewall/agent.py` | Orchestrates tools, fuses evidence, fills schema, persists |
| Tool: rules | `firewall/tools/rule_check.py` | Deterministic regex/keyword detection |
| Tool: RAG | `firewall/tools/owasp_rag.py` | OWASP LLM Top 10 grounding evidence |
| Tool: ML | `firewall/tools/ml_classify.py` | TF-IDF + Logistic Regression baseline |
| Tool: LLM | `firewall/tools/llm_classify.py` | Ollama strict-JSON classifier (optional) |
| Engine | `firewall/tools/policy_decision.py` | Threshold-based decision fusion |
| Logger | `firewall/tools/logger_tool.py` | Traced persistence step |
| Store | `firewall/store.py` | SQLite + CSV + review-queue persistence |
| Schema | `firewall/schema.py` | Pydantic `Decision` / `ToolResult` contracts |
| UI | `app.py` | Gradio: Analyze, Dashboard, Review Queue |

## Resilience / degradation

The LLM (Ollama), Chroma, and LangGraph are **all optional at runtime**:

- **LLM offline / disabled** → `mode="rule_ml_fallback"`; the deterministic
  rule + ML + RAG path still produces a valid decision.
- **Chroma missing** → RAG falls back to a numpy cosine store, then to a pure
  lexical overlap store if `sentence-transformers` is absent.
- **LangGraph missing** → an explicit Python tool-calling loop runs the same
  pipeline (`orchestrator_name()` reports which backend is active).
- **ML model not trained** → `ml_classify` returns a neutral low-confidence
  result instead of raising.

The agent never raises to the UI; every tool is wrapped so failures become
`ok=False` `ToolResult`s captured in the `tool_trace`.
