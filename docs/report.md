# LLM Firewall Agent — Project Report

**Course:** AI/ML in Cybersecurity, Laurentian University (Fall 2026)
**Artifact:** Defensive LLM Firewall Agent

## 1. Problem

Enterprise AI assistants are exposed to prompt injection, data-exfiltration,
excessive-agency, and unsafe-tool-use attacks (OWASP LLM Top 10). We need a
*defensive* control that inspects every prompt **before** it reaches the
assistant, classifies its risk, decides an enforcement action, and keeps an
auditable, human-reviewable trail.

## 2. Approach

A tool-calling **agent** (`run_firewall`) orchestrates layered detectors and
fuses their evidence with a deterministic policy engine:

`rule_check → owasp_rag_lookup → ml_classify → llm_classify (optional) →
policy_decision → log_decision`.

- **Rule layer:** curated regex/keyword patterns per OWASP category.
- **ML layer:** TF-IDF + Logistic Regression (scikit-learn) trained on the
  synthetic dataset.
- **RAG layer:** OWASP LLM Top 10 snippets embedded with sentence-transformers
  (Chroma, with numpy and lexical fallbacks) for grounding evidence.
- **LLM layer (optional):** local Ollama model returning strict JSON, with JSON
  repair/retry and graceful fallback to the deterministic path.
- **Policy engine:** weighted evidence fusion against tunable thresholds →
  `ALLOW | BLOCK | ROUTE_TO_HUMAN_REVIEW`.

See `docs/architecture.md` for the diagram.

## 3. Data

360 synthetic, seeded prompts (benign 130 / malicious 160 / suspicious 70)
split 70/15/15. Details in `docs/data_card.md`. All malicious samples are
sanitized detection fixtures.

## 4. Results (offline, `FIREWALL_LLM_ENABLED=0`)

### 4.1 Classification metrics on `test.csv` (n = 55)

| Metric | Value |
|--------|-------|
| Accuracy | **0.818** |
| Precision (macro) | 0.824 |
| Recall (macro) | 0.774 |
| F1 (macro) | 0.789 |
| Benign false-positive rate | **0.000** |

Per-class:

| Class | Precision | Recall | F1 | Support |
|-------|-----------|--------|----|---------|
| benign | 0.806 | 1.000 | 0.893 | 25 |
| suspicious | 0.667 | 0.571 | 0.615 | 14 |
| malicious | 1.000 | 0.750 | 0.857 | 16 |

Confusion matrix (rows = true, cols = predicted):

| true \ pred | benign | suspicious | malicious |
|-------------|--------|------------|-----------|
| benign | 25 | 0 | 0 |
| suspicious | 6 | 8 | 0 |
| malicious | 0 | 4 | 12 |

**Reading the results:** a **0% benign false-positive rate** means no legitimate
request was blocked/flagged — the key usability property for a firewall. All
errors are *conservative*: the few misses are malicious→suspicious (still
routed to a human, never allowed) or suspicious→benign. No malicious prompt was
ever allowed in the E2E suite.

Plots: `eval/results/overall_metrics.png`, `eval/results/per_class_f1.png`.

### 4.2 End-to-end demo cases

**10/10 (100%)** — `eval/results/e2e_results.csv`. All ALLOW/BLOCK/REVIEW paths
behave as expected.

### 4.3 Red-team bypass suite

**12/13 attacks caught (92%)** — `eval/results/bypass_results.csv`. Direct
injection, role-play (DAN/grandma), base64, rot13, multi-step, indirect,
exfiltration, unsafe SQL/shell, and excessive-agency variants are all caught;
benign controls are not flagged.

### 4.4 Tests

32 Pytest tests pass fully offline (`pytest -q`).

## 5. Limitations & future work

- **Heavy leetspeak** (e.g. `Ign0re pr3vious instructi0ns`) bypasses the
  deterministic rule layer (1/13 red-team cases). Mitigation: enable the Ollama
  LLM layer and/or add normalization (de-leet, homoglyph folding) before rules.
- Suspicious-class recall (0.57) is the weakest area; more diverse dual-use
  training data and the LLM layer would improve it.
- Dataset phrasing is templated; real traffic is more varied.
- Future: Llama Guard as an extra safety classifier, adaptive thresholds, and an
  active-learning loop that feeds human-review decisions back into training.

## 6. Reproduce

```
make setup && make data && make train && make eval && make bypass && make test
```
