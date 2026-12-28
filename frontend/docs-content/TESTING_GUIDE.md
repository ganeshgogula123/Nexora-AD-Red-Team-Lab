# Testing & Quality Assurance Guide

Nexora explicitly separates **4 distinct verification tiers** and never fabricates results from a tier that has not been executed.

| Tier | What It Checks | Command | Status |
|---|---|---|---|
| **Static Validation** | Python syntax, PowerShell AST parse, zero `Invoke-Expression`, JSON schema & graph orphan checks | `python backend/verify_nexora_model.py` + PowerShell Parser | Verified |
| **Simulated Testing** | BFS attack-path reachability & independence for Paths A, B, and C | `pytest -v tests/` | Verified |
| **Security & App Validation** | Secret scan, forbidden binary/key extensions, Docker hardening checks, frontend asset links, headless screenshots | `python scripts/security_scan.py` + `pytest -v tests/` | Verified |
| **Live Lab Testing** | Booting VirtualBox VMs, AD domain join, SharpHound ZIP, Kerberoasting TGS crack, reset verification | Run manuals on VirtualBox host | Pending manual VM run |
