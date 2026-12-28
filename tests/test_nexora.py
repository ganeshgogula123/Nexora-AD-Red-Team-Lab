"""Automated QA & security test suite for Nexora AD Red Team Simulation Lab."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "backend"))

import security_scan
import verify_nexora_model


def test_bloodhound_model_integrity_and_paths() -> None:
    model = json.loads((ROOT / "data" / "bloodhound_model_nexora.json").read_text(encoding="utf-8"))
    report = verify_nexora_model.verify_all_paths(model)
    assert report["all_paths_independent_and_reachable"] is True
    assert set(report["paths"].keys()) == {"A", "B", "C"}
    assert report["paths"]["A"]["hops"] == 6
    assert report["paths"]["B"]["hops"] == 5
    assert report["paths"]["C"]["hops"] == 6


def test_nexora_dataset_consistency() -> None:
    ds = json.loads((ROOT / "data" / "nexora_dataset.json").read_text(encoding="utf-8"))
    assert len(ds["attack_paths"]) == 3
    assert len(ds["hardware_profiles"]) == 3
    assert any(p["id"] == "lite-16gb" for p in ds["hardware_profiles"])
    assert len(ds["findings"]) >= 5
    assert len(ds["mitre_mapping"]) == 7
    assert ds["kpis"]["users_count"] == 24
    assert ds["kpis"]["critical_findings"] == sum(1 for f in ds["findings"] if f["severity"] == "Critical")
    assert ds["kpis"]["high_findings"] == sum(1 for f in ds["findings"] if f["severity"] == "High")
    assert ds["kpis"]["medium_findings"] == sum(1 for f in ds["findings"] if f["severity"] == "Medium")


def test_security_scan_passes_clean() -> None:
    res = security_scan.scan()
    assert res["issues_found"] == 0, f"Security issues found: {res['findings']}"


def test_powershell_scripts_hardened() -> None:
    ps_files = sorted((ROOT / "scripts").glob("*.ps1"))
    assert len(ps_files) == 4
    for ps in ps_files:
        text = ps.read_text(encoding="utf-8")
        assert "Invoke-Expression" not in text, f"Unsafe Invoke-Expression in {ps.name}"
    build_ps = (ROOT / "scripts" / "01-Build-AD-NexoraDomain.ps1").read_text(encoding="utf-8")
    assert "ConfirmIsolatedLab" in build_ps
    snap_ps = (ROOT / "scripts" / "03-Snapshot-And-Reset.ps1").read_text(encoding="utf-8")
    assert "SupportsShouldProcess" in snap_ps


def test_docker_hardening_configuration() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "cap_drop:" in compose
    assert "127.0.0.1:8080:8080" in compose
    assert "docker.sock" not in compose
    assert "privileged: true" not in compose

    fe_df = (ROOT / "frontend" / "Dockerfile").read_text(encoding="utf-8")
    assert "nginx-unprivileged" in fe_df
    assert "USER 101" in fe_df
    assert "HEALTHCHECK" in fe_df


def test_frontend_assets_and_doc_links_exist() -> None:
    fe = ROOT / "frontend"
    assert (fe / "index.html").exists()
    assert (fe / "css" / "styles.css").exists()
    assert (fe / "js" / "app.js").exists()
    assert (fe / "data" / "nexora_dataset.json").exists()
    assert (fe / "data" / "bloodhound_model_nexora.json").exists()
    ds = json.loads((fe / "data" / "nexora_dataset.json").read_text(encoding="utf-8"))
    for doc in ds["docs_index"]:
        assert (fe / doc["path"]).exists(), f"Missing synced doc: {doc['path']}"
    for rep in ds["reports_index"]:
        assert (fe / rep["url"]).exists(), f"Missing synced report: {rep['url']}"
