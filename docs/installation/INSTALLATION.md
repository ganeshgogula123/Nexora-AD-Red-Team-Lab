# Installation & Deployment Guide

## 1. Docker Dashboard (Recommended — Zero Paid Services)

### Docker Licensing Check (Important)
- **Docker Desktop** is free for personal/educational use and small businesses (<250 employees and <\$10M annual revenue).
- Free, 100% open-source alternatives if you prefer avoiding Docker Desktop:
  - **Podman Desktop** (`podman compose up --build`)
  - **Rancher Desktop** (free, Apache-2.0)
  - **Colima** (macOS/Linux)

### Commands

```bash
# Build & start dashboard on http://127.0.0.1:8080
docker compose up --build -d

# Check container health & status
docker compose ps

# View logs
docker compose logs -f dashboard

# Run automated Python verification suite inside Docker
docker compose --profile verify run --rm verifier

# Restart / stop / clean up
docker compose restart
docker compose down --remove-orphans
```

## 2. Running Locally Without Docker (Python Stdlib)

```bash
python backend/verify_nexora_model.py
python -m http.server 8080 --bind 127.0.0.1 --directory frontend
# Open http://127.0.0.1:8080
```

## 3. Isolated Active Directory Lab (VirtualBox — 16 GB RAM Laptop Profile)

1. Install **VirtualBox** (free, GPLv2/open-source) and download free **Windows Server 2022 Evaluation** + **Windows 10/11 Enterprise Evaluation** ISOs (and optionally **Kali Linux**).
2. Preview and create VMs (isolated internal network `nexora-isolated`, NO internet route):
   ```powershell
   .\scripts\02-Create-VirtualBox-Lab.ps1 -Profile Lite16GB -DryRun
   .\scripts\02-Create-VirtualBox-Lab.ps1 -Profile Lite16GB
   ```
   *(Also supports `-Profile Lite8GB` for 8 GB RAM and `-Profile Standard` for 5 VMs.)*
3. Promote `Nexora-DC01` to `nexora.local` (`10.10.20.10/24`, no gateway).
4. Copy `scripts\01-Build-AD-NexoraDomain.ps1` and `04-Validate-AD-State.ps1` onto `DC01`:
   ```powershell
   .\01-Build-AD-NexoraDomain.ps1 -DryRun
   .\01-Build-AD-NexoraDomain.ps1 -ConfirmIsolatedLab
   .\04-Validate-AD-State.ps1
   ```
5. Snapshot clean baseline & reset between paths:
   ```powershell
   .\scripts\03-Snapshot-And-Reset.ps1 -Action snapshot -SnapshotName clean-baseline
   .\scripts\03-Snapshot-And-Reset.ps1 -Action restore -SnapshotName clean-baseline -WhatIf
   ```
