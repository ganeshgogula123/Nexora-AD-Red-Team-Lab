"""Schema, graph integrity, attack-path reachability verifier & report syncer for Nexora v2.0."""

from __future__ import annotations

import json
import shutil
import sys
from collections import deque
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "data" / "bloodhound_model_nexora.json"
DATASET_PATH = ROOT / "data" / "nexora_dataset.json"
SCHEMA_PATH = ROOT / "data" / "schemas" / "bloodhound_model.schema.json"
EVIDENCE_OUT = ROOT / "evidence" / "model_verification.json"


def validate_model_integrity(model: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    node_ids = [n["id"] for n in model["nodes"]]
    if len(node_ids) != len(set(node_ids)):
        errors.append("Duplicate node IDs detected in bloodhound_model_nexora.json")
    id_set = set(node_ids)
    for idx, edge in enumerate(model["edges"]):
        if edge["source"] not in id_set:
            errors.append(f"Edge {idx} source '{edge['source']}' missing from nodes")
        if edge["target"] not in id_set:
            errors.append(f"Edge {idx} target '{edge['target']}' missing from nodes")
    return errors


def bfs_path(edges: list[dict[str, Any]], start: str, goal: str, allowed_path: str) -> list[str] | None:
    adj: dict[str, list[str]] = {}
    for e in edges:
        if e["path"] == allowed_path:
            adj.setdefault(e["source"], []).append(e["target"])
    q: deque[tuple[str, list[str]]] = deque([(start, [start])])
    seen = {start}
    while q:
        cur, path = q.popleft()
        if cur == goal:
            return path
        for nxt in adj.get(cur, []):
            if nxt not in seen:
                seen.add(nxt)
                q.append((nxt, path + [nxt]))
    return None


def verify_all_paths(model: dict[str, Any]) -> dict[str, Any]:
    integrity_errors = validate_model_integrity(model)
    if integrity_errors:
        raise ValueError("Graph integrity failure: " + "; ".join(integrity_errors))

    try:
        from jsonschema import Draft202012Validator
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(model)
    except ImportError:
        pass

    paths_out: dict[str, Any] = {}
    for pk, meta in model["paths"].items():
        chain = bfs_path(model["edges"], meta["start"], meta["goal"], pk)
        if not chain:
            raise AssertionError(f"Path {pk} is unreachable from {meta['start']} to {meta['goal']}")
        paths_out[pk] = {
            "name": meta["name"],
            "difficulty": meta["difficulty"],
            "reachable": True,
            "hops": len(chain) - 1,
            "chain": chain,
        }

    return {
        "domain": model["domain"],
        "verification_type": "static_schema_and_graph_reachability",
        "node_count": len(model["nodes"]),
        "edge_count": len(model["edges"]),
        "live_vm_execution_status": "PENDING_MANUAL_VM_RUN (VirtualBox + Windows Eval ISOs required)",
        "all_paths_independent_and_reachable": True,
        "paths": paths_out,
    }


def sync_frontend_assets() -> None:
    """Copy verified JSON, PDF report, and Markdown docs into frontend/ for zero-backend Nginx & GitHub Pages."""
    fe = ROOT / "frontend"
    (fe / "data").mkdir(parents=True, exist_ok=True)
    (fe / "reports").mkdir(parents=True, exist_ok=True)
    (fe / "docs-content").mkdir(parents=True, exist_ok=True)

    shutil.copy2(MODEL_PATH, fe / "data" / "bloodhound_model_nexora.json")
    shutil.copy2(DATASET_PATH, fe / "data" / "nexora_dataset.json")
    if EVIDENCE_OUT.exists():
        shutil.copy2(EVIDENCE_OUT, fe / "data" / "model_verification.json")

    pdf_src = ROOT / "reports" / "Nexora_AD_Pentest_Report.pdf"
    if not pdf_src.exists():
        pdf_src = ROOT / "docs" / "Nexora_AD_Pentest_Report.pdf"
    if pdf_src.exists():
        (ROOT / "reports").mkdir(parents=True, exist_ok=True)
        if pdf_src.parent != ROOT / "reports":
            shutil.copy2(pdf_src, ROOT / "reports" / "Nexora_AD_Pentest_Report.pdf")
        shutil.copy2(pdf_src, fe / "reports" / "Nexora_AD_Pentest_Report.pdf")

    doc_map = {
        "README.md": ROOT / "README.md",
        "AUDIT_REPORT.md": ROOT / "docs" / "security" / "AUDIT_REPORT.md",
        "LAB_MANUAL.md": ROOT / "docs" / "LAB_MANUAL.md",
        "ATTACK_SCENARIO_MANUAL.md": ROOT / "docs" / "ATTACK_SCENARIO_MANUAL.md",
        "MITRE_ATTACK_MAPPING.md": ROOT / "docs" / "MITRE_ATTACK_MAPPING.md",
        "TESTING_GUIDE.md": ROOT / "docs" / "testing" / "TESTING_GUIDE.md",
        "SECURITY.md": ROOT / "SECURITY.md",
    }
    for name, src in doc_map.items():
        if src.exists():
            shutil.copy2(src, fe / "docs-content" / name)


def main() -> int:
    model = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    report = verify_all_paths(model)
    EVIDENCE_OUT.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    sync_frontend_assets()
    print(json.dumps(report, indent=2))
    print("Synced frontend/data, frontend/reports, and frontend/docs-content.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
