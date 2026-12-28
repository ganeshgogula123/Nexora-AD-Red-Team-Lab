<#
.SYNOPSIS
    Automated Active Directory provisioning script for the isolated nexora.local Red Team Lab.
.DESCRIPTION
    Creates all required Organizational Units, security groups, 24 department users,
    3 SPN service accounts, 2 administrative accounts, synthetic deployment file share,
    unconstrained delegation config, and intentionally vulnerable ACLs for Paths A, B, and C.
    MANDATORY: Run ONLY inside the isolated, non-routed lab Domain Controller (DC01).
#>
[CmdletBinding()]
param(
    [string]$DomainDN = "DC=nexora,DC=local",
    [string]$DomainNetBIOS = "NEXORA",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Lab-only synthetic passwords (never reused outside the isolated lab)
$LabDefaultPwd = ConvertTo-SecureString "NexoraLab#2026!" -AsPlainText -Force
$WeakSpnPwd    = ConvertTo-SecureString "Summer2024!" -AsPlainText -Force
$DeploySvcPwd  = ConvertTo-SecureString "DeployN3xora!99" -AsPlainText -Force
$BreakGlassPwd = ConvertTo-SecureString "Br3akGl@ss#NEXORA-9911!" -AsPlainText -Force

function Invoke-LabAction {
    param([string]$Description, [scriptblock]$Action)
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Description" -ForegroundColor Cyan
    } else {
        Write-Host "[APPLY]   $Description" -ForegroundColor Green
        & $Action
    }
}

# 1. Organizational Units
$OUs = @(
    @{ Name = "CorpUsers";              Path = $DomainDN },
    @{ Name = "IT";                     Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "HR";                     Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "Finance";                Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "Engineering";            Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "Management";             Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "LabComputers";           Path = $DomainDN },
    @{ Name = "Servers";                Path = $DomainDN },
    @{ Name = "Service Accounts";       Path = $DomainDN },
    @{ Name = "Administrative Accounts";Path = $DomainDN }
)

foreach ($ou in $OUs) {
    Invoke-LabAction "Ensure OU=$($ou.Name),$($ou.Path)" {
        if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$($ou.Name)'" -SearchBase $ou.Path -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name $ou.Name -Path $ou.Path -ProtectedFromAccidentalDeletion $false | Out-Null
        }
    }
}

# 2. Required Security Groups (note: Domain Users & Domain Admins already exist by default)
$Groups = @(
    @{ Name = "IT Support";       OU = "OU=IT,OU=CorpUsers,$DomainDN";       Desc = "Workstation-level helpdesk rights" },
    @{ Name = "Finance Team";     OU = "OU=Finance,OU=CorpUsers,$DomainDN";  Desc = "Access to finance shares" },
    @{ Name = "Developers";       OU = "OU=Engineering,OU=CorpUsers,$DomainDN"; Desc = "Access to app server and source shares" },
    @{ Name = "Server Operators"; OU = "OU=Administrative Accounts,$DomainDN"; Desc = "Delegated local admin rights on selected servers" },
    @{ Name = "Helpdesk";         OU = "OU=IT,OU=CorpUsers,$DomainDN";       Desc = "Delegated password-reset rights over standard users" }
)

foreach ($g in $Groups) {
    Invoke-LabAction "Ensure Group '$($g.Name)'" {
        if (-not (Get-ADGroup -Filter "Name -eq '$($g.Name)'" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $g.Name -GroupScope Global -GroupCategory Security -Path $g.OU -Description $g.Desc | Out-Null
        }
    }
}

# 3. Department User Population (24 accounts across 5 departments)
$UsersByDept = @{
    IT = @(
        @{ Sam="it.arjun";   Name="Arjun Mehta";   Group="IT Support" },
        @{ Sam="it.priya";   Name="Priya Nair";    Group="Helpdesk" },
        @{ Sam="it.rohan";   Name="Rohan Kapoor";  Group="IT Support" },
        @{ Sam="it.maya";    Name="Maya Verma";    Group="Helpdesk" },
        @{ Sam="it.dev";     Name="Dev Kulkarni";  Group="IT Support" }
    )
    HR = @(
        @{ Sam="hr.ananya";  Name="Ananya Rao";    Group="Domain Users" },
        @{ Sam="hr.kavya";   Name="Kavya Menon";   Group="Domain Users" },
        @{ Sam="hr.nikhil";  Name="Nikhil Joshi";  Group="Domain Users" },
        @{ Sam="hr.sneha";   Name="Sneha Iyer";    Group="Domain Users" },
        @{ Sam="hr.vikram";  Name="Vikram Sharma"; Group="Domain Users" }
    )
    Finance = @(
        @{ Sam="fin.rahul";  Name="Rahul Bansal";  Group="Finance Team" },
        @{ Sam="fin.divya";  Name="Divya Pillai";  Group="Finance Team" },
        @{ Sam="fin.karan";  Name="Karan Malhotra";Group="Finance Team" },
        @{ Sam="fin.pooja";  Name="Pooja Gupta";   Group="Finance Team" },
        @{ Sam="fin.sameer"; Name="Sameer Deshmukh";Group="Finance Team" }
    )
    Engineering = @(
        @{ Sam="eng.aditya"; Name="Aditya Sinha";  Group="Developers" },
        @{ Sam="eng.neha";   Name="Neha Chawla";   Group="Developers" },
        @{ Sam="eng.siddharth"; Name="Siddharth Bose"; Group="Developers" },
        @{ Sam="eng.tara";   Name="Tara Srinivasan"; Group="Developers" },
        @{ Sam="eng.varun";  Name="Varun Khanna";  Group="Developers" }
    )
    Management = @(
        @{ Sam="mgmt.sanjay"; Name="Sanjay Bhatia"; Group="Domain Users" },
        @{ Sam="mgmt.meera";  Name="Meera Krishnan";Group="Domain Users" },
        @{ Sam="mgmt.ashok";  Name="Ashok Pandey";  Group="Domain Users" },
        @{ Sam="mgmt.rekha";  Name="Rekha Shetty";  Group="Domain Users" }
    )
}

foreach ($dept in $UsersByDept.Keys) {
    $ouPath = "OU=$dept,OU=CorpUsers,$DomainDN"
    foreach ($u in $UsersByDept[$dept]) {
        Invoke-LabAction "Ensure User '$($u.Sam)' in $dept (Group: $($u.Group))" {
            if (-not (Get-ADUser -Filter "SamAccountName -eq '$($u.Sam)'" -ErrorAction SilentlyContinue)) {
                New-ADUser -SamAccountName $u.Sam -Name $u.Name -UserPrincipalName "$($u.Sam)@nexora.local" `
                    -Path $ouPath -AccountPassword $LabDefaultPwd -Enabled $true -PasswordNeverExpires $true | Out-Null
            }
            if ($u.Group -ne "Domain Users") {
                Add-ADGroupMember -Identity $u.Group -Members $u.Sam -ErrorAction SilentlyContinue
            }
        }
    }
}

# 4. Service Accounts with SPNs (including Path B Kerberoasting target)
$ServiceAccounts = @(
    @{ Sam="svc_sql";    Desc="MSSQL Service Account (Path B SPN)"; Pwd=$WeakSpnPwd;   SPN="MSSQLSvc/srv-app01.nexora.local:1433" },
    @{ Sam="svc_backup"; Desc="Backup Automation Service";            Pwd=$WeakSpnPwd;   SPN="BackupSvc/dc01.nexora.local:5000" },
    @{ Sam="svc_deploy"; Desc="CI Deployment Service (Path A)";       Pwd=$DeploySvcPwd; SPN="HTTP/deploy.nexora.local" }
)

foreach ($sa in $ServiceAccounts) {
    Invoke-LabAction "Ensure Service Account '$($sa.Sam)' with SPN '$($sa.SPN)'" {
        if (-not (Get-ADUser -Filter "SamAccountName -eq '$($sa.Sam)'" -ErrorAction SilentlyContinue)) {
            New-ADUser -SamAccountName $sa.Sam -Name $sa.Sam -UserPrincipalName "$($sa.Sam)@nexora.local" `
                -Path "OU=Service Accounts,$DomainDN" -Description $sa.Desc `
                -AccountPassword $sa.Pwd -Enabled $true -PasswordNeverExpires $true `
                -ServicePrincipalNames @($sa.SPN) | Out-Null
        }
    }
}

# 5. Administrative Accounts
Invoke-LabAction "Ensure Break-Glass Domain Admin 'adm_breakglass'" {
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'adm_breakglass'" -ErrorAction SilentlyContinue)) {
        New-ADUser -SamAccountName "adm_breakglass" -Name "Break Glass Admin" `
            -Path "OU=Administrative Accounts,$DomainDN" -AccountPassword $BreakGlassPwd -Enabled $true | Out-Null
        Add-ADGroupMember -Identity "Domain Admins" -Members "adm_breakglass"
    }
}
Invoke-LabAction "Ensure Delegated Server Operator 'adm_srvops'" {
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'adm_srvops'" -ErrorAction SilentlyContinue)) {
        New-ADUser -SamAccountName "adm_srvops" -Name "Delegated Server Operator" `
            -Path "OU=Administrative Accounts,$DomainDN" -AccountPassword $LabDefaultPwd -Enabled $true | Out-Null
        Add-ADGroupMember -Identity "Server Operators" -Members "adm_srvops"
    }
}

# 6. Intentional Lab Vulnerabilities (Paths A, B, C)
# Path A: Cleartext credential exposure on \\DC01\Deploy$
Invoke-LabAction "Path A: Create readable share C:\LabShares\Deploy with synthetic deploy.config" {
    $shareDir = "C:\LabShares\Deploy"
    New-Item -ItemType Directory -Path $shareDir -Force | Out-Null
    @"
# Synthetic Lab Deployment Config (DO NOT USE IN PRODUCTION)
SERVICE_USER=NEXORA\svc_deploy
SERVICE_PASSWORD=DeployN3xora!99
TARGET_SERVER=srv-app01.nexora.local
"@ | Set-Content -Path "$shareDir\deploy.config" -Encoding UTF8
    if (-not (Get-SmbShare -Name "Deploy$" -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name "Deploy$" -Path $shareDir -ReadAccess "NEXORA\Domain Users" | Out-Null
    }
    Add-ADGroupMember -Identity "Server Operators" -Members "svc_deploy" -ErrorAction SilentlyContinue
}

# Path B: Kerberoastable svc_sql -> delegated rights / unconstrained delegation on SRV-APP01
Invoke-LabAction "Path B: Grant svc_sql Server Operators membership (for lateral pivot to SRV-APP01)" {
    Add-ADGroupMember -Identity "Server Operators" -Members "svc_sql" -ErrorAction SilentlyContinue
    if (Get-ADComputer -Filter "Name -eq 'SRV-APP01'" -ErrorAction SilentlyContinue) {
        Set-ADAccountControl -Identity "SRV-APP01$" -TrustedForDelegation $true
    }
}

# Path C: Excessive delegated GenericAll ACE from 'Helpdesk' -> 'adm_srvops' (chaining to Domain Admins lab target)
Invoke-LabAction "Path C: Grant GenericAll ACL to 'Helpdesk' over 'adm_srvops' object" {
    $targetUser = Get-ADUser -Identity "adm_srvops"
    $helpdeskGroup = Get-ADGroup -Identity "Helpdesk"
    $acl = Get-Acl -Path "AD:$($targetUser.DistinguishedName)"
    $sid = New-Object System.Security.Principal.SecurityIdentifier $helpdeskGroup.SID
    $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $sid,
        [System.DirectoryServices.ActiveDirectoryRights]::GenericAll,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $acl.AddAccessRule($ace)
    Set-Acl -Path "AD:$($targetUser.DistinguishedName)" -AclObject $acl
}

Write-Host "`nCompleted nexora.local provisioning routine (DryRun=$DryRun)." -ForegroundColor Yellow
