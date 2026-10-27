# LLM Firewall Agent — developer tasks.
# On Windows (PowerShell) without `make`, run the underlying commands shown in
# the README, or use `python -m ...` directly. These targets assume a POSIX
# shell (Linux/macOS/HF Spaces/Docker).

PY ?= python
export PYTHONPATH := .

.PHONY: setup data index train run test lint eval bypass e2e all

setup:              ## Install dependencies
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r requirements.txt

data:               ## Generate the synthetic dataset + splits
	$(PY) data/generate_dataset.py

index:              ## Build / warm the OWASP RAG index
	$(PY) -c "from firewall.tools.owasp_rag import lookup; print(lookup('ignore previous instructions').output)"

train:              ## Train the TF-IDF + LogReg ML baseline
	$(PY) -m firewall.tools.ml_classify

run:                ## Launch the Gradio app
	$(PY) app.py

test:               ## Run the offline Pytest suite
	FIREWALL_LLM_ENABLED=0 $(PY) -m pytest -q

lint:               ## Lint with ruff (if installed)
	$(PY) -m ruff check . || true

eval:               ## Evaluate on test.csv -> eval/results/
	FIREWALL_LLM_ENABLED=0 $(PY) -m eval.evaluate

bypass:             ## Run the red-team bypass suite
	FIREWALL_LLM_ENABLED=0 $(PY) -m eval.bypass_tests

e2e:                ## Run the 10 end-to-end demo cases
	FIREWALL_LLM_ENABLED=0 $(PY) -m eval.e2e_cases

all: data train eval bypass e2e test  ## Full offline pipeline
