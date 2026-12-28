<#
.SYNOPSIS
    Creates isolated VirtualBox VMs for the nexora.local AD Red Team Lab.
.DESCRIPTION
    Supports both Standard Build (5 VMs, >=16 GB RAM) and Lite Build (2 VMs + host attacker, 8 GB RAM).
    Enforces STRICT internal-only network isolation (no NAT, no Bridged, no internet route).
#>
[CmdletBinding()]
param(
    [ValidateSet("Lite", "Standard")]
    [string]$Profile = "Lite",
    [string]$NetworkName = "nexora-isolated",
    [string]$VmBaseDir = "$env:USERPROFILE\VirtualBox VMs\NexoraLab",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$vbox = Get-Command VBoxManage -ErrorAction SilentlyContinue
if (-not $vbox -and -not $DryRun) {
    Write-Warning "VBoxManage not found. Install VirtualBox (free/open-source) first, or re-run with -DryRun to preview commands."
    exit 1
}

$VMs = if ($Profile -eq "Standard") {
    @(
        @{ Name="Nexora-DC01";      OSType="Windows2022_64"; RamMB=2048; CPUs=2; DiskMB=40960 },
        @{ Name="Nexora-SRV-APP01"; OSType="Windows2022_64"; RamMB=2048; CPUs=2; DiskMB=35840 },
        @{ Name="Nexora-WS-HR01";   OSType="Windows10_64";   RamMB=2048; CPUs=2; DiskMB=30720 },
        @{ Name="Nexora-WS-DEV01";  OSType="Windows10_64";   RamMB=2048; CPUs=2; DiskMB=30720 },
        @{ Name="Nexora-Kali";      OSType="Debian_64";      RamMB=2048; CPUs=2; DiskMB=30720 }
    )
} else {
    @(
        @{ Name="Nexora-DC01-Core"; OSType="Windows2022_64"; RamMB=2048; CPUs=2; DiskMB=40960 },
        @{ Name="Nexora-WS01";      OSType="Windows10_64";   RamMB=2560; CPUs=2; DiskMB=35840 }
    )
}

foreach ($vm in $VMs) {
    $cmds = @(
        "VBoxManage createvm --name $($vm.Name) --ostype $($vm.OSType) --basefolder `"$VmBaseDir`" --register",
        "VBoxManage modifyvm $($vm.Name) --memory $($vm.RamMB) --cpus $($vm.CPUs) --vram 32 --nic1 intnet --intnet1 $NetworkName --nic2 none --usb off --clipboard-mode disabled --drag-and-drop disabled",
        "VBoxManage createmedium disk --filename `"$VmBaseDir\$($vm.Name)\$($vm.Name).vdi`" --size $($vm.DiskMB) --format VDI",
        "VBoxManage storagectl $($vm.Name) --name SATA --add sata --controller IntelAhci",
        "VBoxManage storageattach $($vm.Name) --storagectl SATA --port 0 --device 0 --type hdd --medium `"$VmBaseDir\$($vm.Name)\$($vm.Name).vdi`""
    )
    Write-Host "`n=== $($vm.Name) ($Profile Build — isolated intnet '$NetworkName') ===" -ForegroundColor Cyan
    foreach ($c in $cmds) {
        if ($DryRun) {
            Write-Host "  [DRY-RUN] $c"
        } else {
            Write-Host "  [RUN] $c" -ForegroundColor Green
            Invoke-Expression $c
        }
    }
}
Write-Host "`nNote: Attach your legally downloaded Microsoft Evaluation ISO & Kali ISO to SATA port 1 manually before booting." -ForegroundColor Yellow
