# CLAUDE.md — Agent Instructions for the LLM Firewall Agent

> This file holds the instructions given to the AI coding agent (Claude) that
> built and maintains this project. It is the agent-facing companion to the
> human-facing `README.md`. Group 11A — *AI/ML in Cybersecurity*, Laurentian
> University (Fall 2026).

## Project goal (the MVP that was built)

A **defensive** "LLM Firewall Agent" that inspects every user prompt **before**
it reaches an enterprise AI assistant. For each prompt it must:

- **Classify** a label: `benign | suspicious | malicious`.
- **Tag** an OWASP LLM Top 10 risk category:
  `prompt_injection | excessive_agency | data_exfiltration | unsafe_tool_use | none`.
- **Decide**: `ALLOW | BLOCK | ROUTE_TO_HUMAN_REVIEW`.
- **Explain** with an evidence-based reason + triggered policy + OWASP reference.
- **Log** the decision (SQLite + CSV) with latency, mode, and the tool trace.
- **Surface** everything in a 3-tab Gradio UI (Analyze / Dashboard / Review Queue).

It must be a real **agent**: the controller selects and executes tools,
interprets the evidence, and fuses it into a single verdict — not just a
classifier behind a UI.

## Golden rules (non-negotiable)

1. **Defensive use only.** All "malicious" prompts are synthetic, sanitized
   detection fixtures. Never produce working attacks or live exploits.
2. **Real tool-calling agent**, with an observable `tool_trace` in UI + logs.
3. **No hard-coded secrets.** Read config from env vars with safe defaults.
   The default path runs fully locally and offline.
4. **Runs from a clean clone.** If Ollama / Chroma / LangGraph are missing,
   degrade gracefully to the deterministic rule/ML path — never hard-crash.
5. **Typed, documented, tested.** Type hints, docstrings, and Pytest everywhere.

## Tech stack

- Python 3.10+ · Gradio UI · Pydantic contracts.
- Agent orchestration: LangGraph *if available*, else an explicit Python
  tool-calling loop (both implemented; `orchestrator_name()` reports which).
- LLM: Ollama (`FIREWALL_LLM_MODEL`, default `llama3.1:8b`) — **optional**.
- RAG: sentence-transformers + Chroma, with numpy and lexical fallbacks.
- ML baseline: scikit-learn (TF-IDF + Logistic Regression), persisted via joblib.
- Testing: Pytest. Deployment: Docker + Hugging Face Spaces.

**Resilience requirement:** the LLM, Chroma, and LangGraph are all optional at
runtime. When any is missing, fall back to the deterministic path and show the
mode in the UI (`llm_online` vs `rule_ml_fallback`). Always return valid JSON.

## Repository map

```
app.py                     # Gradio UI (3 tabs)
config.py                  # env-driven config (safe offline defaults)
firewall/
  schema.py                # Pydantic Decision / ToolResult (single source of truth)
  agent.py                 # run_firewall(prompt) -> Decision  (the controller)
  store.py                 # SQLite + CSV log + review queue
  tools/
    rule_check.py          # regex/keyword detector
    ml_classify.py         # TF-IDF + LogReg (train() + predict())
    owasp_rag.py           # OWASP LLM Top 10 retrieval (chroma/numpy/lexical)
    llm_classify.py        # Ollama strict-JSON + repair/retry + fallback
    policy_decision.py     # threshold-based evidence fusion
    logger_tool.py         # traced persistence step
data/                      # generate_dataset.py + CSVs + owasp/ snippets
eval/                      # evaluate.py, bypass_tests.py, e2e_cases.py, results/
tests/                     # 32 offline Pytest tests
docs/                      # architecture, policy, data_card, decision_schema, report
```

## The decision contract

Defined once in `firewall/schema.py` (`Decision`, `ToolResult`) and used
everywhere — agent output equals UI input and the persisted record. See
`docs/decision_schema.md`. **Do not fork this schema**; extend it in one place.

## Conventions for future agent sessions

- **Imports / running:** modules use absolute imports from the repo root. Run
  scripts as modules with the root on the path, e.g.
  `PYTHONPATH=. python -m firewall.agent` (PowerShell: `$env:PYTHONPATH="."`).
- **Determinism:** dataset generation and splits use `seed=42`. Keep tests
  offline and deterministic (`FIREWALL_LLM_ENABLED=0`).
- **Never raise to the UI:** wrap every tool call; failures become `ok=False`
  `ToolResult`s captured in the trace. `run_firewall` must always return a
  schema-valid `Decision`, including on empty/invalid input.
- **Thresholds live in `config.py`** (`FIREWALL_BLOCK_THRESHOLD`,
  `FIREWALL_REVIEW_THRESHOLD`) — tune there, not in code.
- **Pinned deps matter:** Gradio 4.44 needs `huggingface_hub<1.0`,
  `fastapi<0.113`, and `starlette<0.38`. Don't bump these blindly.
- **After changes:** run `python -m pytest -q`, then regenerate results with
  `python -m eval.evaluate`, `python -m eval.bypass_tests`, `python -m eval.e2e_cases`.

## Build / verify commands

```bash
pip install -r requirements.txt
python data/generate_dataset.py
PYTHONPATH=. python -m firewall.tools.ml_classify     # train ML baseline
PYTHONPATH=. FIREWALL_LLM_ENABLED=0 python -m pytest -q
PYTHONPATH=. FIREWALL_LLM_ENABLED=0 python -m eval.evaluate
python app.py                                          # http://localhost:7860
```

## Definition of done (MVP acceptance)

- Gradio app accepts a prompt and returns an actionable, evidence-based verdict.
- Agent shows tool selection/execution via a visible trace (not just a reply).
- At least one reliable end-to-end workflow (the 10-case suite passes 10/10).
- Handles invalid input, timeouts, and tool/LLM failures without crashing.
- Evaluated with documented metrics + a red-team bypass suite.
- Reproducibly runnable (clean clone, Docker, HF Spaces) with a README +
  architecture diagram + pinned deps.
