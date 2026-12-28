"""Lightweight secret & sensitive-file scanner for Nexora repository CI and local QA."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_EXTS = {".vdi", ".vmdk", ".vhd", ".vhdx", ".iso", ".sav", ".dmp", ".mem", ".kirbi", ".ccache", ".hashes", ".pfx", ".p12", ".key"}
SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{20,}\b")),
]
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "backups", "deliverables"}


def scan() -> dict:
    findings: list[dict[str, str]] = []
    files_scanned = 0
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        rel = path.relative_to(ROOT).as_posix()
        files_scanned += 1
        if path.suffix.lower() in FORBIDDEN_EXTS:
            findings.append({"file": rel, "rule": "forbidden_binary_or_key_ext", "detail": path.suffix})
            continue
        if path.suffix.lower() in {".pdf", ".png", ".jpg", ".jpeg", ".zip"}:
            continue
        if rel == "scripts/security_scan.py":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for rule, pat in SECRET_PATTERNS:
            if pat.search(text):
                findings.append({"file": rel, "rule": rule, "detail": "Pattern match detected"})
        if rel.endswith(".ps1") and "Invoke-Expression" in text:
            findings.append({"file": rel, "rule": "unsafe_powershell_iex", "detail": "Invoke-Expression found"})
    return {"files_scanned": files_scanned, "issues_found": len(findings), "findings": findings}


if __name__ == "__main__":
    import json
    result = scan()
    print(json.dumps(result, indent=2))
    sys.exit(1 if result["issues_found"] > 0 else 0)
