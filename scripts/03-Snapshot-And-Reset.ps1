<#
.SYNOPSIS
    Snapshot & clean-baseline reset workflow for the nexora.local VirtualBox lab.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet("snapshot", "restore", "list")]
    [string]$Action,
    [string]$SnapshotName = "clean-baseline",
    [string[]]$VmNames = @("Nexora-DC01-Core", "Nexora-WS01"),
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

foreach ($vm in $VmNames) {
    switch ($Action) {
        "snapshot" {
            $cmd = "VBoxManage snapshot `"$vm`" take `"$SnapshotName`" --description `"Known clean baseline before attack path execution`""
        }
        "restore" {
            $cmd = "VBoxManage controlvm `"$vm`" poweroff; VBoxManage snapshot `"$vm`" restore `"$SnapshotName`""
        }
        "list" {
            $cmd = "VBoxManage snapshot `"$vm`" list"
        }
    }
    if ($DryRun) {
        Write-Host "[DRY-RUN] $cmd" -ForegroundColor Cyan
    } else {
        Write-Host "[RUN]     $cmd" -ForegroundColor Green
        Invoke-Expression $cmd
    }
}
