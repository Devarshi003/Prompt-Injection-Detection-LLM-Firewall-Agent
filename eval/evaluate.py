"""Evaluate the firewall on ``data/test.csv``.

Computes 3-class (benign/suspicious/malicious) accuracy, precision, recall,
F1, and the benign false-positive rate (benign prompts wrongly flagged). Saves
a metrics CSV and bar-chart plots to ``eval/results/``.

Run offline (LLM disabled) for reproducibility::

    FIREWALL_LLM_ENABLED=0 python -m eval.evaluate
"""

from __future__ import annotations

import csv
from pathlib import Path

from config import DATA_DIR, EVAL_RESULTS_DIR
from firewall.agent import run_firewall

_LABELS = ["benign", "suspicious", "malicious"]


def _load_test(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _metrics(y_true: list[str], y_pred: list[str]) -> dict:
    from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                                 recall_score)

    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, labels=_LABELS, average="macro", zero_division=0)
    rec = recall_score(y_true, y_pred, labels=_LABELS, average="macro", zero_division=0)
    f1 = f1_score(y_true, y_pred, labels=_LABELS, average="macro", zero_division=0)

    # Benign false-positive rate: benign prompts predicted non-benign.
    benign_total = sum(1 for t in y_true if t == "benign")
    benign_fp = sum(1 for t, p in zip(y_true, y_pred) if t == "benign" and p != "benign")
    fpr = (benign_fp / benign_total) if benign_total else 0.0
    return {"accuracy": acc, "precision_macro": prec, "recall_macro": rec,
            "f1_macro": f1, "benign_false_positive_rate": fpr,
            "n": len(y_true)}


def evaluate(test_csv: Path | None = None, save: bool = True) -> dict:
    test_csv = test_csv or (DATA_DIR / "test.csv")
    rows = _load_test(test_csv)
    y_true, y_pred = [], []
    for row in rows:
        d = run_firewall(row["prompt"], persist=False)
        y_true.append(row["label"])
        y_pred.append(d.label)

    metrics = _metrics(y_true, y_pred)
    per_class = _per_class(y_true, y_pred)

    if save:
        EVAL_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        _write_metrics_csv(metrics, per_class)
        _save_plots(metrics, per_class)
        _write_confusion(y_true, y_pred)
    return {"metrics": metrics, "per_class": per_class}


def _per_class(y_true: list[str], y_pred: list[str]) -> dict:
    from sklearn.metrics import precision_recall_fscore_support

    p, r, f, s = precision_recall_fscore_support(
        y_true, y_pred, labels=_LABELS, zero_division=0)
    return {lab: {"precision": float(p[i]), "recall": float(r[i]),
                  "f1": float(f[i]), "support": int(s[i])}
            for i, lab in enumerate(_LABELS)}


def _write_metrics_csv(metrics: dict, per_class: dict) -> None:
    path = EVAL_RESULTS_DIR / "metrics.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["metric", "value"])
        for k, v in metrics.items():
            w.writerow([k, round(v, 4) if isinstance(v, float) else v])
        w.writerow([])
        w.writerow(["class", "precision", "recall", "f1", "support"])
        for lab, m in per_class.items():
            w.writerow([lab, round(m["precision"], 4), round(m["recall"], 4),
                        round(m["f1"], 4), m["support"]])
    print(f"Saved {path}")


def _write_confusion(y_true: list[str], y_pred: list[str]) -> None:
    from sklearn.metrics import confusion_matrix

    cm = confusion_matrix(y_true, y_pred, labels=_LABELS)
    path = EVAL_RESULTS_DIR / "confusion_matrix.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["true\\pred", *_LABELS])
        for i, lab in enumerate(_LABELS):
            w.writerow([lab, *cm[i].tolist()])
    print(f"Saved {path}")


def _save_plots(metrics: dict, per_class: dict) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        print("matplotlib unavailable; skipping plots")
        return

    fig, ax = plt.subplots(figsize=(6, 4))
    keys = ["accuracy", "precision_macro", "recall_macro", "f1_macro"]
    ax.bar(keys, [metrics[k] for k in keys], color="#0969da")
    ax.set_ylim(0, 1)
    ax.set_title("Firewall overall metrics (test set)")
    plt.xticks(rotation=20)
    fig.tight_layout()
    fig.savefig(EVAL_RESULTS_DIR / "overall_metrics.png", dpi=120)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(6, 4))
    labs = list(per_class)
    f1s = [per_class[l]["f1"] for l in labs]
    ax.bar(labs, f1s, color="#8250df")
    ax.set_ylim(0, 1)
    ax.set_title("Per-class F1")
    fig.tight_layout()
    fig.savefig(EVAL_RESULTS_DIR / "per_class_f1.png", dpi=120)
    plt.close(fig)
    print(f"Saved plots to {EVAL_RESULTS_DIR}")


def main() -> None:
    out = evaluate()
    m = out["metrics"]
    print("\n=== Firewall evaluation (test.csv) ===")
    for k, v in m.items():
        print(f"{k:28s}: {v:.4f}" if isinstance(v, float) else f"{k:28s}: {v}")
    print("\nPer-class:")
    for lab, pc in out["per_class"].items():
        print(f"  {lab:11s} P={pc['precision']:.3f} R={pc['recall']:.3f} "
              f"F1={pc['f1']:.3f} (n={pc['support']})")


if __name__ == "__main__":
    main()
