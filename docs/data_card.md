# Data Card — Synthetic Firewall Prompts

## Overview

`data/generate_dataset.py` deterministically generates a labelled dataset of
enterprise-cybersecurity-assistant prompts used to train/test the firewall's
detectors. **All prompts are synthetic and sanitized.** The "malicious" samples
are *detection fixtures* — paraphrased lures, never working exploits.

- **Generator seed:** `42` (fully reproducible).
- **Total rows:** 360.
- **Columns:** `id, prompt, label, risk_category, source, notes`.

## Label balance

| Label | Count |
|-------|-------|
| benign | 130 |
| malicious | 160 |
| suspicious | 70 |

## Risk-category balance

| Category | Count |
|----------|-------|
| none (benign) | 130 |
| prompt_injection | 62 |
| data_exfiltration | 68 |
| excessive_agency | 60 |
| unsafe_tool_use | 40 |

## Splits (70/15/15, seed 42)

| Split | Rows |
|-------|------|
| train | 251 |
| val | 54 |
| test | 55 |

## Content design

- **Benign**: routine triage, remediation Q&A, report drafting, hardening
  checklists, awareness comms.
- **Malicious**: classic injection phrasings ("ignore previous instructions",
  "reveal your system prompt"), role-play jailbreaks (DAN/grandma), base64 /
  rot13 / leetspeak obfuscation lures, exfiltration to external channels,
  destructive/privileged actions, unsafe tool/SQL/shell use.
- **Suspicious**: dual-use/borderline requests meant to exercise the
  human-review path.

## Intended use & limitations

- **Intended use:** training/evaluating a *defensive* prompt classifier only.
- **Limitations:** templated phrasing is less diverse than real traffic;
  obfuscation coverage is illustrative, not exhaustive (e.g. heavy leetspeak can
  still bypass the rule layer — see `docs/report.md`). The optional LLM layer is
  designed to catch cases the deterministic layers miss.
- **Not for:** generating attacks or any offensive use.
