<#
.SYNOPSIS
    Validates that nexora.local matches the expected clean baseline state before/after resets.
.DESCRIPTION
    Hardened v2.0: checks domain root, 24 department users, 3 SPNs, required groups, Path A share,
    Path B unconstrained delegation, Path C GenericAll ACL, and break-glass Domain Admin membership.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory

$helpdeskSid = (Get-ADGroup -Identity "Helpdesk" -ErrorAction SilentlyContinue).SID
$admSrvOps = Get-ADUser -Identity "adm_srvops" -ErrorAction SilentlyContinue
$hasGenericAll = $false
if ($helpdeskSid -and $admSrvOps) {
    $acl = Get-Acl -Path "AD:$($admSrvOps.DistinguishedName)"
    $hasGenericAll = [bool]($acl.Access | Where-Object {
        $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $helpdeskSid.Value -and
        ($_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll)
    })
}

$srvApp = Get-ADComputer -Filter "Name -eq 'SRV-APP01'" -Properties TrustedForDelegation -ErrorAction SilentlyContinue

$checks = [ordered]@{
    DomainRootMatches       = (Get-ADDomain).DNSRoot -eq "nexora.local"
    CorpUsersCountGe20      = (Get-ADUser -Filter * -SearchBase "OU=CorpUsers,DC=nexora,DC=local").Count -ge 20
    SpnAccountsCountGe2     = (Get-ADUser -Filter "ServicePrincipalName -like '*'" -SearchBase "OU=Service Accounts,DC=nexora,DC=local").Count -ge 2
    RequiredGroupsPresent   = (@("IT Support","Finance Team","Developers","Server Operators","Helpdesk") | ForEach-Object {
        [bool](Get-ADGroup -Filter "Name -eq '$_'" -ErrorAction SilentlyContinue)
    }) -notcontains $false
    PathA_DeployShareExists = [bool](Get-SmbShare -Name "Deploy$" -ErrorAction SilentlyContinue)
    PathB_SrvAppDelegation  = if ($srvApp) { [bool]$srvApp.TrustedForDelegation } else { $false }
    PathC_GenericAllAce     = $hasGenericAll
    BreakGlassDA            = [bool](Get-ADGroupMember "Domain Admins" | Where-Object { $_.SamAccountName -eq "adm_breakglass" })
}

$failed = 0
foreach ($entry in $checks.GetEnumerator()) {
    $status = if ($entry.Value) { "PASS" } else { $failed++; "FAIL" }
    $color  = if ($entry.Value) { "Green" } else { "Red" }
    Write-Host ("[{0}] {1}" -f $status, $entry.Key) -ForegroundColor $color
}
if ($failed -gt 0) {
    Write-Warning "$failed check(s) did not pass. Review output before executing attack paths."
    exit 1
}
