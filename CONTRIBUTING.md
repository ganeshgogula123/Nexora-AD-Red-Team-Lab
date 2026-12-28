# Contributing to Nexora AD Red Team Lab

Thank you for contributing to Nexora! Please follow these guidelines to keep the lab safe, reproducible, and verifiable.

## Ground Rules

1. **Lab Safety First:** Never add real credentials, live exploits, malware, or destructive scripts without explicit `-WhatIf` / confirmation safeguards.
2. **Zero-Cost Default:** Prefer free, open-source tooling (VirtualBox, Python standard library, Nginx, BloodHound CE, Impacket, GitHub Actions free tier).
3. **No Fabricated Evidence:** Never commit synthetic "screenshots" presented as real VM captures. Clearly label design-time/model outputs vs. live-lab captures.
4. **No Binaries / VM Images:** Never commit `.iso`, `.vdi`, `.vmdk`, `.sav`, `.dmp`, `.kirbi`, `.ccache`, or `.hashes` files.

## Development Workflow

1. Fork or branch from `main` using a descriptive branch name (`feat/...`, `fix/...`, `docs/...`).
2. Keep changes focused and modular.
3. Run the local test and validation suite before opening a PR:
   ```bash
   python -m pytest -v
   python backend/verify_nexora_model.py
   python scripts/security_scan.py
   ```
4. For PowerShell changes, run AST syntax validation and ensure zero unsafe `Invoke-Expression` usage:
   ```powershell
   Get-ChildItem scripts\*.ps1 | ForEach-Object {
       $t=$null; $e=$null
       [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$t, [ref]$e) | Out-Null
       if ($e.Count) { throw "Parse error in $($_.Name): $e" }
   }
   ```
5. Verify Docker Compose syntax:
   ```bash
   docker compose config
   ```
6. Open a Pull Request describing *what changed*, *why*, and *how it was tested*.
