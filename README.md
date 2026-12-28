# Nexora Systems — Active Directory Red Team Simulation Lab

[![CI Validation](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Docker](https://img.shields.io/badge/Docker-Non--Root%20Nginx-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![Security](https://img.shields.io/badge/Lab%20Network-Isolated%20Internal--Only-22c55e)](SECURITY.md)

**Nexora Systems (`nexora.local`)** is a reproducible Active Directory Red Team simulation lab and interactive 15-module cybersecurity dashboard designed for hands-on offensive security education, attack-path modeling, MITRE ATT&CK mapping, and remediation engineering — built strictly with **free, open-source tooling**.

---

## 1. Problem Statement & Objectives

Security engineers often understand credential exposure, Kerberoasting, and ACL abuse theoretically, yet rarely practice chaining them end-to-end inside a realistic enterprise-style Active Directory domain. Nexora provides:

- An **isolated, resettable Active Directory lab** (`nexora.local`) with 3 independent escalation paths.
- A **hardened, non-root Dockerized cybersecurity dashboard** (no mandatory Flask backend).
- **Automated Python verification**, schema validation, secret scanning, and GitHub Actions CI.
- **Honest evidence separation** distinguishing static/simulated checks from live VM captures.

## 2. Key Features

- **15-Module Responsive Dashboard** (`frontend/`): Executive Overview, Project Architecture, AD Lab Architecture, Interactive Attack-Path Visualizer (with step-by-step playback & node drawer), Path A/B/C walkthroughs, MITRE ATT&CK Mapping, Searchable Findings, CVSS Risk Assessment, Remediation Roadmap, Evidence & Verification, Offline Markdown Documentation Reader, Reports, and About Nexora.
- **Dark & Light Theme** (`color-scheme` + `localStorage` FOUC-free toggle), mobile drawer, container-query responsive tables, keyboard & ARIA accessibility.
- **Hardened PowerShell Lab Automation** (`scripts/`): `-ConfirmIsolatedLab` guard, zero `Invoke-Expression`, `-WhatIf` / `SupportsShouldProcess`, idempotent `GenericAll` ACL setup, and hardware profiles for **8 GB**, **16 GB RAM laptops**, and **Standard 5-VM** builds.
- **Zero-Backend Docker Architecture**: Unprivileged Nginx (`UID 101`, read-only rootfs, `cap_drop: [ALL]`, `127.0.0.1:8080`) + optional on-demand Python verifier profile (`--profile verify`).

## 3. Architecture

```mermaid
flowchart LR
    subgraph ZoneA["Zone A: Docker Application Stack (Read-Only)"]
        NGX["Unprivileged Nginx\n127.0.0.1:8080"]
        PY["Python Verifier\n(on-demand --profile verify)"]
        DATA["Verified JSON / MD / PDF"]
        NGX --> DATA
        PY --> DATA
    end
    subgraph ZoneB["Zone B: VirtualBox Isolated AD Lab (nexora-isolated)"]
        DC["DC01 (10.10.20.10)\nAD DS · DNS · Deploy$"]
        APP["SRV-APP01 (.20)\nUnconstrained Delegation"]
        WS["WS01 / HR / DEV\nFootholds"]
        KALI["Kali / Attack Host\n(No NAT / No Bridge)"]
    end
    ZoneA -. "AIR-GAP / NO ROUTE" .- ZoneB
```

## 4. Directory Structure

```text
Nexora-AD-Red-Team-Lab/
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
├── .gitignore
├── .dockerignore
├── .env.example
├── docker-compose.yml
├── frontend/               # Nginx unprivileged container + 15-module HTML/CSS/JS/SVG dashboard
├── backend/                # On-demand Python verifier Dockerfile + verify_nexora_model.py
├── scripts/                # Hardened PowerShell AD/VirtualBox/reset scripts + security_scan.py
├── data/                   # Unified nexora_dataset.json, BloodHound model, JSON Schema
├── docs/                   # architecture/, installation/, testing/, security/, manuals
├── reports/                # Client-ready Nexora_AD_Pentest_Report.pdf
├── evidence/               # Verified model_verification.json & real dashboard screenshots
├── tests/                  # Automated pytest suite
└── .github/workflows/      # GitHub Actions CI (Python, Security Scan, PS AST, Compose)
```

## 5. Quick Start — Dashboard (Docker or Local Python)

```bash
# Option A: Docker Compose (or Podman Compose)
docker compose up --build -d
# Open http://127.0.0.1:8080

# Run verification suite in Docker
docker compose --profile verify run --rm verifier

# Stop & clean up
docker compose down --remove-orphans

# Option B: Zero-Docker local preview (Python 3.12 stdlib)
python backend/verify_nexora_model.py
python -m http.server 8080 --bind 127.0.0.1 --directory frontend
```

See [docs/installation/INSTALLATION.md](docs/installation/INSTALLATION.md) for VirtualBox `Lite16GB`, `Lite8GB`, and `Standard` AD lab setup and Docker Desktop licensing alternatives (Podman Desktop / Rancher Desktop / Colima).

## 6. Attack Paths & MITRE ATT&CK Summary

| Path | Difficulty | Theme | Hops | Key Techniques |
|---|---|---|---|---|
| **Path A** | Intermediate | Cleartext credentials in `\\DC01\Deploy$\deploy.config` | 6 | `T1087`, `T1069`, `T1552`, `T1078`, `T1021` |
| **Path B** | Advanced | Kerberoasting weak SPN `svc_sql` → `SRV-APP01` | 5 | `T1087`, `T1069`, `T1558.003`, `T1078`, `T1021` |
| **Path C** | Expert | Delegated `GenericAll` ACL abuse (`Helpdesk` → `adm_srvops`) | 6 | `T1087`, `T1069`, `T1098`, `T1078`, `T1021` |

## 7. Security Findings & Remediation

| ID | Finding | Severity | CVSS | Priority |
|---|---|---|---|---|
| `NX-03` | Over-broad `GenericAll` ACL (`Helpdesk` → `adm_srvops`) | Critical | 9.3 | P0 (0–7 days) |
| `NX-04` | Unconstrained Kerberos Delegation on `SRV-APP01` | Critical | 9.6 | P1 (7–30 days) |
| `NX-01` | Cleartext `svc_deploy` credentials on `\\DC01\Deploy$` | High | 8.1 | P0 (0–7 days) |
| `NX-02` | Kerberoastable weak SPN (`svc_sql`) | High | 7.8 | P1 (7–30 days) |
| `NX-05` | Reused local administrator password on workstations | High | 7.5 | P2 (30–60 days) |
| `NX-06` | `PasswordNeverExpires` on lab service/user accounts | Medium | 5.9 | P2 (30–60 days) |

## 8. Dashboard Screenshots

Real headless Chrome captures stored in `evidence/screenshots/` (captured locally against the live served `frontend/` app):
- `evidence/screenshots/dashboard-overview-dark.png`
- `evidence/screenshots/dashboard-graph-dark.png`
- `evidence/screenshots/dashboard-architecture.png`

## 9. Testing & Known Limitations

- **Verified:** PowerShell AST (0 errors, 0 `Invoke-Expression`), JSON Schema & BFS reachability (`6/5/6` hops), `pytest` suite, secret/binary scan (`0` issues), Docker Compose config, live dashboard rendering & screenshots.
- **Pending Live Lab:** Booting Windows Server/10 Evaluation VMs in VirtualBox and capturing real SharpHound/Kerberoasting outputs requires installing VirtualBox and free Microsoft Eval ISOs on the operator host. No live VM captures have been fabricated.

## 10. Security Disclaimer

All offensive workflows are strictly for **authorized educational testing** inside the isolated `nexora-isolated` virtual network. This project is an independent educational simulation completed during a virtual traineeship and does not represent employment, affiliation, or endorsement by any external organization. See [SECURITY.md](SECURITY.md).

## 11. Roadmap

- Optional BloodHound CE live import adapter
- Automated Terraform/Vagrant lab provisioning option
- Detection rules pack (Sigma / Windows Event IDs `4769`, `4662`, `5140`)

## 12. License

Released under the [MIT License](LICENSE).
