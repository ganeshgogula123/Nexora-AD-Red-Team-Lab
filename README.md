# Nexora Systems — Active Directory Red Team Simulation Lab

**Internmo Project Code:** `PROJ-NEXO-260918` (ID `4066`) · **Target Domain:** `nexora.local`

## Contents

- `scripts/01-Build-AD-NexoraDomain.ps1` — Complete automated AD DS builder (OUs, 7 groups, 24 users, 3 SPNs, 2 admins, Paths A/B/C vulnerabilities)
- `scripts/02-Create-VirtualBox-Lab.ps1` — Zero-cost VirtualBox VM creator (**Standard 5-VM** & **Lite 2-VM** builds on isolated `nexora-isolated` internal network)
- `scripts/03-Snapshot-And-Reset.ps1` — Baseline snapshot creation & clean reset workflow
- `scripts/04-Validate-AD-State.ps1` — Post-build / post-reset AD verification checks
- `scripts/verify_nexora_model.py` — Graph reachability verifier & PDF report generator
- `data/bloodhound_model_nexora.json` — BloodHound-compatible attack graph model
- `viewer/attack_paths.html` — Interactive SVG visualizer for Paths A, B, and C
- `docs/LAB_MANUAL.md` — Setup, isolation, and reset guide
- `docs/ATTACK_SCENARIO_MANUAL.md` — Full command walkthrough for Paths A, B, and C
- `docs/MITRE_ATTACK_MAPPING.md` — Complete technique mapping table
- `docs/Nexora_AD_Pentest_Report.pdf` — Client-ready internal penetration test report
- `evidence/model_verification.json` — Automated graph reachability proof

## Honest Blocker Disclosure

`VBoxManage` and Microsoft Windows Evaluation ISOs are **not installed** on this host machine. Every script, configuration, graph model, manual, visualizer, and report has been built and validated statically (PowerShell AST syntax parsing + graph BFS reachability verification + PDF generation). **Live VM execution screenshots, real Kerberoasting ticket captures, and a live screen-recorded demo were NOT fabricated** and remain clearly marked as pending manual execution on a VirtualBox host.
