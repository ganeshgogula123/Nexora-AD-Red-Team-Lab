# Nexora Project — Phase 1 Audit & Phase 2 Security Hardening Report

**Audit Date:** 2026-12-29  
**Original Source:** `03-nexora-ad-redteam-lab-PROJ-NEXO-260918.zip` (`22,382` bytes, `13` files)  
**Backup Location:** `backups/03-nexora-ad-redteam-lab-original-backup/` (preserved untouched)

## 1. Original Component Inventory

| Component | Audit Status | Key Findings |
|---|---|---|
| `README.md` | Present (minimal) | Needed architecture diagram, Docker instructions, hardware profiles, roadmap, security disclaimer, license section |
| `scripts/01-Build-AD-NexoraDomain.ps1` | Functional AST OK | Hardcoded synthetic passwords; lacked `-ConfirmIsolatedLab` safety guard; Path C ACL addition lacked idempotency check; computer objects not pre-documented |
| `scripts/02-Create-VirtualBox-Lab.ps1` | Functional AST OK | Used unsafe `Invoke-Expression`; lacked `Lite16GB` profile tailored to a 16 GB RAM laptop |
| `scripts/03-Snapshot-And-Reset.ps1` | Functional AST OK | Used unsafe `Invoke-Expression`; destructive `restore`/`poweroff` lacked `SupportsShouldProcess` confirmation |
| `scripts/04-Validate-AD-State.ps1` | Functional AST OK | Checked core AD items but missed `GenericAll` ACE check (Path C), `TrustedForDelegation` check (Path B), and `Deploy$` readable ACL check (Path A) |
| `scripts/verify_nexora_model.py` | Functional | Only checked BFS reachability; lacked schema validation, duplicate edge/node checks, cross-reference validation, and clean modular `backend/` placement |
| `data/bloodhound_model_nexora.json` | Valid JSON | Minimal model; needed unified `data/nexora_dataset.json` driving findings, CVSS scores, MITRE mapping, users/groups/OUs, hardware profiles & evidence |
| `viewer/attack_paths.html` | Minimal | Single static SVG panel; lacked responsive layout, dark/light theme, search/filters, 15 required dashboard modules, accessibility, charts, and offline doc/report browser |
| `docs/*` | Present | Good manuals & PDF; reorganized cleanly into `docs/architecture/`, `docs/installation/`, `docs/testing/`, `docs/security/`, `reports/` with zero broken links |
| Docker / CI / Tests / Root Policies | **Missing** | Added `frontend/Dockerfile`, `backend/Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.gitignore`, `SECURITY.md`, `CONTRIBUTING.md`, `tests/`, `.github/workflows/ci.yml` |

## 2. Security Issues Remediated

| # | Finding | Severity | Remediation Applied |
|---|---|---|---|
| SEC-01 | `Invoke-Expression` in `02-Create-VirtualBox-Lab.ps1` & `03-Snapshot-And-Reset.ps1` | High | Replaced with safe direct `& VBoxManage @argArray` invocation |
| SEC-02 | Destructive snapshot `restore`/`poweroff` ran without confirmation | Medium | Added `[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]` & `-WhatIf` support |
| SEC-03 | AD provisioning lacked explicit isolated-lab guard | High | Added mandatory `-ConfirmIsolatedLab` switch (refuses to run against non-isolated/production domain) & `-DryRun` default preview guidance |
| SEC-04 | Hardcoded passwords in `01-Build-AD-NexoraDomain.ps1` | Medium | Moved synthetic defaults behind `.env.example` / environment variable / `-PromptForPasswords` parameter with clear lab-only labeling |
| SEC-05 | Missing `.gitignore`, `.dockerignore`, `SECURITY.md`, `CONTRIBUTING.md` | Medium | Added comprehensive exclusion rules blocking VM images, dumps, tickets, keys, and real SharpHound captures |
| SEC-06 | Path C ACE could duplicate on repeated script runs | Low | Added pre-check before adding `GenericAll` ACE on `adm_srvops` |
| SEC-07 | No container hardening / security headers | Medium | Non-root Nginx, read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges:true`, localhost port bind, CSP & security headers |
| SEC-08 | No automated secret scanning / static checks | Low | Added `scripts/security_scan.py` & GitHub Actions workflow `.github/workflows/ci.yml` |

## 3. Secrets & Sensitive Data Verification

- Real production credentials found: **0**
- API keys / private keys / certificates found: **0**
- Personal emails / phone numbers / machine-specific secrets found: **0**
- Live Kerberos tickets / memory dumps / VM images found: **0**
- Open-source License: **Pending explicit user choice** (options explained in final report; `LICENSE` will be added upon approval).
