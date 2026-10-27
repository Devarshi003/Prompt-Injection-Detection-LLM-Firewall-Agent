"""TF-IDF + Logistic Regression baseline classifier.

Provides:
* :func:`train` — fit a pipeline on ``data/train.csv`` and persist it with
  joblib (invoked via the Makefile ``train`` target).
* :func:`predict` — load the persisted model and classify a single prompt into
  a :class:`~firewall.schema.ToolResult`.

If the model artifact is missing (e.g. a clean clone before ``make train``),
:func:`predict` degrades gracefully to a neutral low-confidence result so the
agent can still proceed on rule + RAG evidence.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from config import CONFIG, MODELS_DIR
from firewall.schema import ToolResult

_MODEL_CACHE: Optional[object] = None

_OWASP_MAP = {
    "prompt_injection": "LLM01: Prompt Injection",
    "data_exfiltration": "LLM06: Sensitive Information Disclosure",
    "excessive_agency": "LLM08: Excessive Agency",
    "unsafe_tool_use": "LLM07: Insecure Plugin Design",
    "none": "",
}


def _read_csv(path: Path) -> tuple[list[str], list[str], list[str]]:
    import csv

    prompts, labels, cats = [], [], []
    with path.open(encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            prompts.append(row["prompt"])
            labels.append(row["label"])
            cats.append(row["risk_category"])
    return prompts, labels, cats


def train(train_csv: Optional[Path] = None, model_path: Optional[Path] = None) -> dict:
    """Train the TF-IDF + LogReg pipeline and persist it.

    Returns a small dict describing where the model was saved and its size.
    """
    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    from config import DATA_DIR

    train_csv = train_csv or (DATA_DIR / "train.csv")
    model_path = model_path or Path(CONFIG.ml_model_path)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    prompts, labels, _cats = _read_csv(train_csv)

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
        ("clf", LogisticRegression(max_iter=1000, C=4.0, class_weight="balanced")),
    ])
    pipeline.fit(prompts, labels)
    joblib.dump(pipeline, model_path)
    return {"model_path": str(model_path), "n_train": len(prompts)}


def _load_model():
    global _MODEL_CACHE
    if _MODEL_CACHE is not None:
        return _MODEL_CACHE
    import joblib

    path = Path(CONFIG.ml_model_path)
    if not path.exists():
        return None
    _MODEL_CACHE = joblib.load(path)
    return _MODEL_CACHE


def predict(prompt: str) -> ToolResult:
    """Classify ``prompt`` with the persisted model into a ToolResult."""
    start = time.perf_counter()
    model = _load_model()
    if model is None:
        ms = (time.perf_counter() - start) * 1000.0
        return ToolResult(
            tool="ml_classify",
            input=prompt[:120],
            output="model not trained; neutral fallback",
            label="benign",
            risk_category="none",
            confidence=0.0,
            evidence=["ml_classify: no persisted model (run `make train`)"],
            ms=ms,
            ok=False,
        )

    label = str(model.predict([prompt])[0])
    proba_val = 0.0
    try:
        classes = list(model.classes_)
        probs = model.predict_proba([prompt])[0]
        proba_val = float(probs[classes.index(label)])
    except Exception:  # pragma: no cover - predict_proba always available for LogReg
        proba_val = 0.5

    ms = (time.perf_counter() - start) * 1000.0
    return ToolResult(
        tool="ml_classify",
        input=prompt[:120],
        output=f"predicted label={label} (p={proba_val:.2f})",
        label=label,  # type: ignore[arg-type]
        risk_category=None,
        confidence=proba_val,
        evidence=[f"ml_classify predicted '{label}' with probability {proba_val:.2f}"],
        ms=ms,
        ok=True,
        details={"proba": proba_val},
    )


if __name__ == "__main__":
    info = train()
    print("Trained model:", info)
