"""Shim delegating to backend/verify_nexora_model.py (canonical verifier v2.0)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
from verify_nexora_model import main, verify_all_paths, validate_model_integrity, bfs_path  # noqa: F401

if __name__ == "__main__":
    sys.exit(main())
