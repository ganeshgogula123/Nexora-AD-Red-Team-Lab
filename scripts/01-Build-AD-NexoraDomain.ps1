<#
.SYNOPSIS
    Automated Active Directory provisioning script for the isolated nexora.local Red Team Lab.
.DESCRIPTION
    Hardened v2.0: requires -ConfirmIsolatedLab before making changes (use -DryRun to preview safely),
    reads optional passwords from environment variables or prompt, and ensures idempotent Path C ACEs.
    MANDATORY: Run ONLY inside the isolated, non-routed lab Domain Controller (DC01).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$DomainDN = "DC=nexora,DC=local",
    [string]$DomainNetBIOS = "NEXORA",
    [switch]$DryRun,
    [switch]$ConfirmIsolatedLab,
    [switch]$PromptForPasswords
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $DryRun -and -not $ConfirmIsolatedLab) {
    Write-Warning "Safety guard: pass -DryRun to preview or -ConfirmIsolatedLab to confirm this is an isolated lab DC with NO internet/production route."
    exit 1
}

function Get-LabSecurePassword {
    param([string]$EnvName, [string]$FallbackPlain, [string]$Label)
    if ($PromptForPasswords) {
        return (Read-Host -AsSecureString -Prompt "Enter lab-only password for $Label")
    }
    $envVal = [Environment]::GetEnvironmentVariable($EnvName)
    $raw = if ([string]::IsNullOrWhiteSpace($envVal)) { $FallbackPlain } else { $envVal }
    return (ConvertTo-SecureString $raw -AsPlainText -Force)
}

# Synthetic lab-only defaults (never reused outside disposable local lab VMs)
$LabDefaultPwd = Get-LabSecurePassword "NEXORA_LAB_DEFAULT_PWD" "NexoraLab#2026!" "standard lab users"
$WeakSpnPwd    = Get-LabSecurePassword "NEXORA_WEAK_SPN_PWD"    "Summer2024!"     "svc_sql/svc_backup (Path B weak SPN)"
$DeploySvcPwd  = Get-LabSecurePassword "NEXORA_DEPLOY_SVC_PWD"  "DeployN3xora!99" "svc_deploy (Path A)"
$BreakGlassPwd = Get-LabSecurePassword "NEXORA_BREAKGLASS_PWD"  "Br3akGl@ss#NEXORA-9911!" "adm_breakglass"

function Invoke-LabAction {
    param([string]$Description, [scriptblock]$Action)
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Description" -ForegroundColor Cyan
    } elseif ($PSCmdlet.ShouldProcess($DomainDN, $Description)) {
        Write-Host "[APPLY]   $Description" -ForegroundColor Green
        & $Action
    }
}

# 1. Organizational Units (note: AD creates CN=Users as a container, so CorpUsers is a true OU)
$OUs = @(
    @{ Name = "CorpUsers";               Path = $DomainDN },
    @{ Name = "IT";                      Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "HR";                      Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "Finance";                 Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "Engineering";             Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "Management";              Path = "OU=CorpUsers,$DomainDN" },
    @{ Name = "LabComputers";            Path = $DomainDN },
    @{ Name = "Servers";                 Path = $DomainDN },
    @{ Name = "Service Accounts";        Path = $DomainDN },
    @{ Name = "Administrative Accounts"; Path = $DomainDN }
)

foreach ($ou in $OUs) {
    Invoke-LabAction "Ensure OU=$($ou.Name),$($ou.Path)" {
        if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$($ou.Name)'" -SearchBase $ou.Path -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name $ou.Name -Path $ou.Path -ProtectedFromAccidentalDeletion $false | Out-Null
        }
    }
}

# 2. Required Security Groups (Domain Users & Domain Admins exist by default)
$Groups = @(
    @{ Name = "IT Support";       OU = "OU=IT,OU=CorpUsers,$DomainDN";             Desc = "Workstation-level helpdesk rights" },
    @{ Name = "Finance Team";     OU = "OU=Finance,OU=CorpUsers,$DomainDN";        Desc = "Access to finance shares" },
    @{ Name = "Developers";       OU = "OU=Engineering,OU=CorpUsers,$DomainDN";    Desc = "Access to app server and source shares" },
    @{ Name = "Server Operators"; OU = "OU=Administrative Accounts,$DomainDN";     Desc = "Delegated local admin rights on selected servers" },
    @{ Name = "Helpdesk";         OU = "OU=IT,OU=CorpUsers,$DomainDN";             Desc = "Delegated password-reset rights over standard users" }
)

foreach ($g in $Groups) {
    Invoke-LabAction "Ensure Group '$($g.Name)'" {
        if (-not (Get-ADGroup -Filter "Name -eq '$($g.Name)'" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $g.Name -GroupScope Global -GroupCategory Security -Path $g.OU -Description $g.Desc | Out-Null
        }
    }
}

# 3. Department User Population (24 synthetic accounts across 5 departments)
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
        @{ Sam="eng.aditya";    Name="Aditya Sinha";    Group="Developers" },
        @{ Sam="eng.neha";      Name="Neha Chawla";     Group="Developers" },
        @{ Sam="eng.siddharth"; Name="Siddharth Bose";  Group="Developers" },
        @{ Sam="eng.tara";      Name="Tara Srinivasan"; Group="Developers" },
        @{ Sam="eng.varun";     Name="Varun Khanna";    Group="Developers" }
    )
    Management = @(
        @{ Sam="mgmt.sanjay"; Name="Sanjay Bhatia";  Group="Domain Users" },
        @{ Sam="mgmt.meera";  Name="Meera Krishnan"; Group="Domain Users" },
        @{ Sam="mgmt.ashok";  Name="Ashok Pandey";   Group="Domain Users" },
        @{ Sam="mgmt.rekha";  Name="Rekha Shetty";   Group="Domain Users" }
    )
}

foreach ($dept in ($UsersByDept.Keys | Sort-Object)) {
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

# 4. Service Accounts with SPNs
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
Invoke-LabAction "Path A: Create readable share C:\LabShares\Deploy with synthetic deploy.config" {
    $shareDir = "C:\LabShares\Deploy"
    $deployEnv = [Environment]::GetEnvironmentVariable("NEXORA_DEPLOY_SVC_PWD")
    $cfgPwd = if ([string]::IsNullOrWhiteSpace($deployEnv)) { "DeployN3xora!99" } else { $deployEnv }
    New-Item -ItemType Directory -Path $shareDir -Force | Out-Null
    @(
        "# Synthetic Lab Deployment Config (DO NOT USE IN PRODUCTION)",
        "SERVICE_USER=$DomainNetBIOS\svc_deploy",
        "SERVICE_PASSWORD=$cfgPwd",
        "TARGET_SERVER=srv-app01.nexora.local"
    ) | Set-Content -Path "$shareDir\deploy.config" -Encoding UTF8
    if (-not (Get-SmbShare -Name "Deploy$" -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name "Deploy$" -Path $shareDir -ReadAccess "$DomainNetBIOS\Domain Users" | Out-Null
    }
    Add-ADGroupMember -Identity "Server Operators" -Members "svc_deploy" -ErrorAction SilentlyContinue
}

Invoke-LabAction "Path B: Grant svc_sql Server Operators membership & enable Unconstrained Delegation on SRV-APP01$" {
    Add-ADGroupMember -Identity "Server Operators" -Members "svc_sql" -ErrorAction SilentlyContinue
    if (Get-ADComputer -Filter "Name -eq 'SRV-APP01'" -ErrorAction SilentlyContinue) {
        Set-ADAccountControl -Identity "SRV-APP01$" -TrustedForDelegation $true
    }
}

Invoke-LabAction "Path C: Ensure idempotent GenericAll ACL from 'Helpdesk' over 'adm_srvops'" {
    $targetUser = Get-ADUser -Identity "adm_srvops"
    $helpdeskGroup = Get-ADGroup -Identity "Helpdesk"
    $acl = Get-Acl -Path "AD:$($targetUser.DistinguishedName)"
    $sid = New-Object System.Security.Principal.SecurityIdentifier $helpdeskGroup.SID
    $existing = $acl.Access | Where-Object {
        $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $sid.Value -and
        $_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
    }
    if (-not $existing) {
        $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $sid,
            [System.DirectoryServices.ActiveDirectoryRights]::GenericAll,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($ace)
        Set-Acl -Path "AD:$($targetUser.DistinguishedName)" -AclObject $acl
    }
}

Write-Host "`nCompleted nexora.local provisioning routine (DryRun=$DryRun)." -ForegroundColor Yellow
