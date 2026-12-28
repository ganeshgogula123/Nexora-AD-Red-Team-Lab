# Nexora Systems (`nexora.local`) — Lab Manual

## 1. Prerequisites (Zero Cost)

- Host machine: **8 GB RAM minimum**, 4-core CPU with VT-x/AMD-V, 60–80 GB free disk.
- Free software:
  - [VirtualBox](https://www.virtualbox.org/) (open-source hypervisor)
  - Microsoft **Windows Server 2022 Evaluation** ISO (180-day free trial) — use *Server Core* for Lite Build
  - Microsoft **Windows 10/11 Enterprise Evaluation** ISO (90-day free trial)
  - Optional (Standard Build): [Kali Linux](https://www.kali.org/) VM ISO

## 2. Network Isolation (Mandatory)

All lab VMs connect exclusively to VirtualBox internal network **`nexora-isolated`**:
- `--nic1 intnet --intnet1 nexora-isolated`
- `--nic2 none` (NO NAT, NO Bridged, NO route to internet or host LAN)
- `--clipboard-mode disabled --drag-and-drop disabled`

## 3. Automated VM Provisioning

```powershell
# Preview Lite Build (8 GB RAM: DC01-Core + WS01)
.\scripts\02-Create-VirtualBox-Lab.ps1 -Profile Lite -DryRun

# Create Lite Build VMs
.\scripts\02-Create-VirtualBox-Lab.ps1 -Profile Lite

# Or Standard Build (16+ GB RAM: DC01 + SRV-APP01 + WS-HR01 + WS-DEV01 + Kali)
.\scripts\02-Create-VirtualBox-Lab.ps1 -Profile Standard
```

## 4. Domain Promotion & Automated AD Population

1. Boot `DC01`, set static IP `10.10.20.10/24` (no gateway!).
2. Promote to Forest Root Domain **`nexora.local`** (`Install-ADDSForest -DomainName "nexora.local" -DomainNetbiosName "NEXORA"`).
3. Reboot, copy `scripts\01-Build-AD-NexoraDomain.ps1` into `DC01`, and run:
   ```powershell
   .\01-Build-AD-NexoraDomain.ps1 -DryRun   # preview first
   .\01-Build-AD-NexoraDomain.ps1           # apply
   .\04-Validate-AD-State.ps1               # verify clean state
   ```
4. Join `WS01` (or `WS-HR01`, `WS-DEV01`, `SRV-APP01`) with DNS set to `10.10.20.10`.
5. Configure **Windows LAPS** *disabled* and assign a synthetic reused local admin password across `WS-HR01` & `WS-DEV01` for the lateral movement exercise.

## 5. Clean Baseline Snapshot & Reset Workflow

```powershell
# Take baseline snapshot BEFORE executing any attack path
.\scripts\03-Snapshot-And-Reset.ps1 -Action snapshot -SnapshotName clean-baseline

# Reset between Path A, Path B, and Path C runs
.\scripts\03-Snapshot-And-Reset.ps1 -Action restore -SnapshotName clean-baseline
```

After every restore, run `.\scripts\04-Validate-AD-State.ps1` on `DC01` and confirm all checks output `[PASS]`.
