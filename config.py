"""Central configuration for the LLM Firewall Agent.

All settings are read from environment variables with safe defaults so the
project runs fully locally and offline out of the box. A tiny ``.env`` loader
is included so no third-party dependency (python-dotenv) is required.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
ROOT_DIR: Path = Path(__file__).resolve().parent
DATA_DIR: Path = ROOT_DIR / "data"
OWASP_DIR: Path = DATA_DIR / "owasp"
MODELS_DIR: Path = ROOT_DIR / "firewall" / "models"
EVAL_RESULTS_DIR: Path = ROOT_DIR / "eval" / "results"
CHROMA_DIR: Path = ROOT_DIR / "firewall" / ".chroma"


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader (KEY=VALUE lines). Does not override real env vars."""
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv(ROOT_DIR / ".env")


def _get(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _get_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _get_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _get_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Config:
    """Immutable runtime configuration snapshot."""

    # LLM / Ollama
    ollama_url: str = field(default_factory=lambda: _get("FIREWALL_OLLAMA_URL", "http://localhost:11434"))
    llm_model: str = field(default_factory=lambda: _get("FIREWALL_LLM_MODEL", "llama3.1:8b"))
    llm_enabled: bool = field(default_factory=lambda: _get_bool("FIREWALL_LLM_ENABLED", True))
    llm_timeout: int = field(default_factory=lambda: _get_int("FIREWALL_LLM_TIMEOUT", 20))
    llama_guard_model: str = field(default_factory=lambda: _get("FIREWALL_LLAMA_GUARD_MODEL", ""))

    # RAG
    embed_model: str = field(default_factory=lambda: _get("FIREWALL_EMBED_MODEL", "all-MiniLM-L6-v2"))
    rag_top_k: int = field(default_factory=lambda: _get_int("FIREWALL_RAG_TOP_K", 3))
    force_numpy_rag: bool = field(default_factory=lambda: _get_bool("FIREWALL_FORCE_NUMPY_RAG", False))

    # Policy thresholds
    block_threshold: float = field(default_factory=lambda: _get_float("FIREWALL_BLOCK_THRESHOLD", 0.70))
    review_threshold: float = field(default_factory=lambda: _get_float("FIREWALL_REVIEW_THRESHOLD", 0.40))

    # Storage
    db_path: str = field(default_factory=lambda: _get("FIREWALL_DB_PATH", str(ROOT_DIR / "firewall_log.sqlite")))
    csv_path: str = field(default_factory=lambda: _get("FIREWALL_CSV_PATH", str(ROOT_DIR / "firewall_log.csv")))

    # App
    app_host: str = field(default_factory=lambda: _get("FIREWALL_APP_HOST", "0.0.0.0"))
    app_port: int = field(default_factory=lambda: _get_int("FIREWALL_APP_PORT", 7860))

    # Model artifact path (derived)
    ml_model_path: str = field(default_factory=lambda: str(MODELS_DIR / "tfidf_logreg.joblib"))


# A module-level singleton used across the codebase.
CONFIG = Config()


def ensure_dirs() -> None:
    """Create directories needed for artifacts (idempotent)."""
    for d in (DATA_DIR, OWASP_DIR, MODELS_DIR, EVAL_RESULTS_DIR):
        d.mkdir(parents=True, exist_ok=True)
