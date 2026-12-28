<#
.SYNOPSIS
    Validates that nexora.local matches the expected clean baseline state before/after resets.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory

$checks = [ordered]@{
    Domain          = (Get-ADDomain).DNSRoot -eq "nexora.local"
    UserCountGe20   = (Get-ADUser -Filter * -SearchBase "OU=CorpUsers,DC=nexora,DC=local").Count -ge 20
    SpnCountGe2     = (Get-ADUser -Filter "ServicePrincipalName -like '*'" -SearchBase "OU=Service Accounts,DC=nexora,DC=local").Count -ge 2
    GroupsPresent   = (@("IT Support","Finance Team","Developers","Server Operators","Helpdesk") | ForEach-Object {
        [bool](Get-ADGroup -Filter "Name -eq '$_'" -ErrorAction SilentlyContinue)
    }) -notcontains $false
    DeployShareUp   = [bool](Get-SmbShare -Name "Deploy$" -ErrorAction SilentlyContinue)
    BreakGlassDA    = [bool](Get-ADGroupMember "Domain Admins" | Where-Object { $_.SamAccountName -eq "adm_breakglass" })
}

$checks.GetEnumerator() | ForEach-Object {
    $status = if ($_.Value) { "PASS" } else { "FAIL" }
    Write-Host ("[{0}] {1}" -f $status, $_.Key)
}
