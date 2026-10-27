"""Pytest configuration: ensure project root on path and force offline mode.

Tests must pass fully offline, so we disable the LLM tool and route storage to
a temporary database before any firewall module is imported.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Deterministic, offline test environment.
os.environ.setdefault("FIREWALL_LLM_ENABLED", "0")
_tmp = Path(tempfile.gettempdir())
os.environ.setdefault("FIREWALL_DB_PATH", str(_tmp / "firewall_test_log.sqlite"))
os.environ.setdefault("FIREWALL_CSV_PATH", str(_tmp / "firewall_test_log.csv"))
