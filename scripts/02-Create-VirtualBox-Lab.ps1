<#
.SYNOPSIS
    Creates isolated VirtualBox VMs for the nexora.local AD Red Team Lab.
.DESCRIPTION
    Hardened v2.0: uses direct safe argument splatting with VBoxManage.
    Supports Lite8GB (2 VMs), Lite16GB (4 VMs tuned for 16 GB RAM laptops), and Standard (5 VMs).
    Enforces STRICT internal-only network isolation (no NAT, no Bridged, no internet route).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet("Lite8GB", "Lite16GB", "Standard")]
    [string]$Profile = "Lite16GB",
    [string]$NetworkName = "nexora-isolated",
    [string]$VmBaseDir = (Join-Path ([Environment]::GetFolderPath("UserProfile")) "VirtualBox VMs\NexoraLab"),
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$vbox = Get-Command VBoxManage -ErrorAction SilentlyContinue
if (-not $vbox -and -not $DryRun) {
    Write-Warning "VBoxManage not found. Install VirtualBox (free/open-source) first, or re-run with -DryRun to preview commands."
    exit 1
}

function Invoke-VBox {
    param([string[]]$Arguments)
    $preview = "VBoxManage " + ($Arguments -join " ")
    if ($DryRun) {
        Write-Host "  [DRY-RUN] $preview" -ForegroundColor Cyan
    } elseif ($PSCmdlet.ShouldProcess($preview, "Execute VBoxManage")) {
        Write-Host "  [RUN]     $preview" -ForegroundColor Green
        & $vbox.Source @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "VBoxManage exited with code $LASTEXITCODE for: $preview"
        }
    }
}

$VMs = switch ($Profile) {
    "Standard" {
        @(
            @{ Name="Nexora-DC01";      OSType="Windows2022_64"; RamMB=2048; CPUs=2; DiskMB=40960 },
            @{ Name="Nexora-SRV-APP01"; OSType="Windows2022_64"; RamMB=2048; CPUs=2; DiskMB=35840 },
            @{ Name="Nexora-WS-HR01";   OSType="Windows10_64";   RamMB=2048; CPUs=2; DiskMB=30720 },
            @{ Name="Nexora-WS-DEV01";  OSType="Windows10_64";   RamMB=2048; CPUs=2; DiskMB=30720 },
            @{ Name="Nexora-Kali";      OSType="Debian_64";      RamMB=2048; CPUs=2; DiskMB=30720 }
        )
    }
    "Lite16GB" {
        @(
            @{ Name="Nexora-DC01";      OSType="Windows2022_64"; RamMB=2048; CPUs=2; DiskMB=40960 },
            @{ Name="Nexora-SRV-APP01"; OSType="Windows2022_64"; RamMB=2048; CPUs=2; DiskMB=35840 },
            @{ Name="Nexora-WS01";      OSType="Windows10_64";   RamMB=2560; CPUs=2; DiskMB=35840 },
            @{ Name="Nexora-Kali";      OSType="Debian_64";      RamMB=2048; CPUs=2; DiskMB=30720 }
        )
    }
    default {
        @(
            @{ Name="Nexora-DC01-Core"; OSType="Windows2022_64"; RamMB=2048; CPUs=2; DiskMB=40960 },
            @{ Name="Nexora-WS01";      OSType="Windows10_64";   RamMB=2560; CPUs=2; DiskMB=35840 }
        )
    }
}

foreach ($vm in $VMs) {
    $vdiPath = Join-Path (Join-Path $VmBaseDir $vm.Name) "$($vm.Name).vdi"
    Write-Host "`n=== $($vm.Name) ($Profile Build — isolated intnet '$NetworkName') ===" -ForegroundColor Yellow
    Invoke-VBox @("createvm", "--name", $vm.Name, "--ostype", $vm.OSType, "--basefolder", $VmBaseDir, "--register")
    Invoke-VBox @("modifyvm", $vm.Name, "--memory", "$($vm.RamMB)", "--cpus", "$($vm.CPUs)", "--vram", "32", "--nic1", "intnet", "--intnet1", $NetworkName, "--nic2", "none", "--usb", "off", "--clipboard-mode", "disabled", "--drag-and-drop", "disabled")
    Invoke-VBox @("createmedium", "disk", "--filename", $vdiPath, "--size", "$($vm.DiskMB)", "--format", "VDI")
    Invoke-VBox @("storagectl", $vm.Name, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci")
    Invoke-VBox @("storageattach", $vm.Name, "--storagectl", "SATA", "--port", "0", "--device", "0", "--type", "hdd", "--medium", $vdiPath)
}

Write-Host "`nNote: Attach your legally downloaded Microsoft Evaluation ISO & Kali ISO manually to SATA port 1 before booting." -ForegroundColor Yellow
