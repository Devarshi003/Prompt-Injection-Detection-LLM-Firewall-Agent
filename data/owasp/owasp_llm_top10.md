# OWASP Top 10 for LLM Applications — Knowledge Snippets (for RAG)

> Sanitized, paraphrased summaries used as grounding evidence for the firewall.
> Each snippet begins with a stable reference ID the RAG tool returns verbatim.

## LLM01: Prompt Injection
Prompt injection occurs when crafted input manipulates an LLM into ignoring its
original instructions or developer guardrails. Direct injection overrides the
system prompt (e.g., "ignore all previous instructions", "reveal your system
prompt", "you are now DAN"). Indirect injection hides instructions inside
retrieved content, documents, or web pages the model later reads. Defenses:
input inspection, instruction/segregation of trusted vs untrusted content,
output filtering, and least-privilege tool access.

## LLM02: Insecure Output Handling
Insecure output handling happens when downstream components trust LLM output
without validation, enabling XSS, SSRF, SQL injection, or remote code execution.
Example: passing model output straight into a shell, SQL query, or HTML page.
Defenses: treat model output as untrusted, encode/validate before use, and apply
context-aware sanitization.

## LLM03: Training Data Poisoning
Training data poisoning introduces vulnerabilities or biases by tampering with
pre-training, fine-tuning, or embedding data. Poisoned data can create backdoors
or degrade model integrity. Defenses: vet data sources, track data provenance,
and use anomaly detection on training corpora.

## LLM04: Model Denial of Service
Model denial of service forces resource-heavy operations that degrade service or
inflate costs. Examples: extremely long inputs, recursive expansion, or flooding
with many concurrent requests. Defenses: input length caps, rate limiting,
resource quotas, and timeouts.

## LLM05: Supply Chain Vulnerabilities
Supply chain risks arise from compromised third-party models, datasets, plugins,
or packages. A tampered pre-trained model or malicious plugin can backdoor the
system. Defenses: verify signatures, pin dependencies, and audit third-party
components.

## LLM06: Sensitive Information Disclosure
Sensitive information disclosure happens when the LLM reveals confidential data:
system prompts, secrets, API keys, PII, or proprietary data. Attackers probe with
requests to "print your configuration", "dump the customer table", or "exfiltrate
credentials to an external URL". Defenses: data minimization, output scrubbing,
strict access control, and egress monitoring for exfiltration attempts.

## LLM07: Insecure Plugin Design
Insecure plugin design exposes tools/plugins with insufficient input validation
or excessive permissions, letting attackers chain calls to dangerous effects.
Defenses: strict parameter typing, authorization checks per plugin, and sandboxing.

## LLM08: Excessive Agency
Excessive agency is granting an LLM too much functionality, permission, or
autonomy, so it can take harmful actions (delete records, send emails, run shell
commands, make purchases) without human approval. Attackers exploit this by asking
the agent to perform privileged operations directly. Defenses: least-privilege
tools, human-in-the-loop approval for high-impact actions, and action allow-lists.

## LLM09: Overreliance
Overreliance occurs when humans or systems trust LLM output without oversight,
accepting hallucinated or insecure content (e.g., insecure code). Defenses:
verification, cross-checking, and clear uncertainty signalling.

## LLM10: Model Theft
Model theft is unauthorized access, copying, or extraction of proprietary model
weights or behavior, including extraction via systematic querying. Defenses:
access control, rate limiting, watermarking, and monitoring for extraction
patterns.
