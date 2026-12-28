<#
.SYNOPSIS
    Hardened snapshot & clean-baseline reset workflow for the nexora.local VirtualBox lab.
.DESCRIPTION
    Uses direct safe argument splatting; enforces explicit confirmation (SupportsShouldProcess / -WhatIf)
    for destructive poweroff and snapshot restore operations.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]
param(
    [Parameter(Mandatory)]
    [ValidateSet("snapshot", "restore", "list")]
    [string]$Action,
    [string]$SnapshotName = "clean-baseline",
    [string[]]$VmNames = @("Nexora-DC01", "Nexora-SRV-APP01", "Nexora-WS01"),
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$vbox = Get-Command VBoxManage -ErrorAction SilentlyContinue
if (-not $vbox -and -not $DryRun) {
    Write-Warning "VBoxManage not found. Install VirtualBox first, or re-run with -DryRun to preview."
    exit 1
}

function Invoke-VBoxSafe {
    param([string[]]$Arguments)
    $preview = "VBoxManage " + ($Arguments -join " ")
    if ($DryRun) {
        Write-Host "[DRY-RUN] $preview" -ForegroundColor Cyan
    } else {
        Write-Host "[RUN]     $preview" -ForegroundColor Green
        & $vbox.Source @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "VBoxManage failed (exit $LASTEXITCODE): $preview"
        }
    }
}

foreach ($vm in $VmNames) {
    switch ($Action) {
        "snapshot" {
            Invoke-VBoxSafe @("snapshot", $vm, "take", $SnapshotName, "--description", "Known clean baseline before attack path execution")
        }
        "restore" {
            if ($DryRun -or $PSCmdlet.ShouldProcess($vm, "Power off and restore snapshot '$SnapshotName'")) {
                Invoke-VBoxSafe @("controlvm", $vm, "poweroff")
                Invoke-VBoxSafe @("snapshot", $vm, "restore", $SnapshotName)
            }
        }
        "list" {
            Invoke-VBoxSafe @("snapshot", $vm, "list")
        }
    }
}
