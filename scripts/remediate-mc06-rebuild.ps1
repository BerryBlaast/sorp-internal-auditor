#Requires -Version 5.1
<#
.SYNOPSIS
  SORP Phase 7 pre-step: rebuild the documented MC-06 misconfiguration on fs01.

.DESCRIPTION
  Run locally on fs01 as Administrator with RSAT ActiveDirectory PowerShell.
  The documented B.2 build is DL_HR_Managers containing GG_Sales_Staff and an
  HR_Shared NTFS ACE naming DL_HR_Managers. The real lab artifact inverted the
  group direction and omitted the ACE; this pre-step restores the documented
  misconfiguration so MC-06 becomes the 8th finding for the before-pass.

  The operator supplies CORP\it.admin credentials via
  $env:SORP_CRED_IT_ADMIN_PASSWORD (or the Read-Host -AsSecureString fallback).
  No password is embedded. No remote execution is performed.

  Each step is a no-op when its target state is already present, so the script
  can be re-run safely. A snapshot is captured into snapshots/pre-rebuild
  before the first change; remediation-rollback.ps1 -IncludeRebuild restores it.

.PARAMETER WhatIf
  Preview the rebuild without changing AD or NTFS.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string]$AdminUser = 'CORP\it.admin',
    [SecureString]$AdminPassword,
    [string]$SnapshotsDir = (Join-Path $PSScriptRoot 'snapshots\pre-rebuild'),
    [switch]$SkipSnapshot,
    [switch]$ForceSnapshot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# R4 rebuild commands (documented misconfiguration):
#   Remove-ADGroupMember -Identity GG_Sales_Staff -Members DL_HR_Managers
#   Add-ADGroupMember -Identity DL_HR_Managers -Members GG_Sales_Staff
#   icacls "C:\Shares\HR" /grant "CORP\DL_HR_Managers:(OI)(CI)M"

function Get-SorpShortName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    if ($Name -match '\\') { return ($Name -split '\\')[-1] }
    return $Name
}

function Get-SorpAdminCredential {
    param(
        [string]$User = 'CORP\it.admin',
        [SecureString]$Password
    )
    if (-not $Password) {
        $plain = $env:SORP_CRED_IT_ADMIN_PASSWORD
        if ($plain) {
            $Password = ConvertTo-SecureString $plain -AsPlainText -Force
        } else {
            $Password = Read-Host -AsSecureString "Enter password for $User"
        }
    }
    return New-Object System.Management.Automation.PSCredential($User, $Password)
}

function Get-SorpDomainName {
    if ($env:USERDNSDOMAIN) { return $env:USERDNSDOMAIN.ToLowerInvariant() }
    return 'corp.local'
}

function Get-SorpGroupMembers {
    param([string]$Group)
    try {
        return @(Get-ADGroupMember -Identity $Group -Credential $AdminCredential -Server $Domain -ErrorAction Stop)
    } catch {
        throw "Cannot query AD group '$Group': $($_.Exception.Message)"
    }
}

function Test-SorpGroupMember {
    param(
        [string]$Group,
        [string]$Member
    )
    $short = Get-SorpShortName $Member
    foreach ($entry in Get-SorpGroupMembers -Group $Group) {
        $name = if ($entry.SamAccountName) { $entry.SamAccountName } else { $entry.Name }
        if ($name -ieq $short -or $entry.Name -ieq $short) { return $true }
    }
    return $false
}

function Test-SorpHrManagersAce {
    $acl = Get-Acl -LiteralPath 'C:\Shares\HR'
    foreach ($rule in $acl.Access) {
        if ($rule.IsInherited) { continue }
        $name = Get-SorpShortName $rule.IdentityReference.Value
        if ($name -ieq 'DL_HR_Managers') { return $true }
    }
    return $false
}

$AdminCredential = Get-SorpAdminCredential -User $AdminUser -Password $AdminPassword
$Domain = Get-SorpDomainName

if ($env:COMPUTERNAME -and ($env:COMPUTERNAME -ine 'FS01')) {
    Write-Warning "This pre-step targets fs01; current host is $env:COMPUTERNAME."
}
if (-not (Test-Path -LiteralPath 'C:\Shares\HR')) {
    throw 'Required path not found: C:\Shares\HR'
}

# ---- Pre-rebuild snapshot ---------------------------------------------------
$snapshotMarker = Join-Path $SnapshotsDir 'snapshot.json'
if ($SkipSnapshot) {
    Write-Host '[skip] snapshot capture disabled by -SkipSnapshot'
} elseif ((Test-Path -LiteralPath $snapshotMarker) -and -not $ForceSnapshot) {
    Write-Host "[skip] pre-rebuild snapshot already exists: $SnapshotsDir"
} else {
    New-Item -ItemType Directory -Force -Path $SnapshotsDir | Out-Null
    Write-Host "[snapshot] capturing pre-rebuild state into $SnapshotsDir"
    & icacls 'C:\Shares\HR' /save (Join-Path $SnapshotsDir 'ntfs-hr_shared.acl') /t /c | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls /save failed for C:\Shares\HR (exit $LASTEXITCODE)"
    }
    Get-Acl -LiteralPath 'C:\Shares\HR' | Export-Clixml -Path (Join-Path $SnapshotsDir 'ntfs-hr_shared.acl.xml')
    Get-SmbShareAccess -Name 'HR_Shared' | Export-Csv -Path (Join-Path $SnapshotsDir 'share-HR_Shared.csv') -NoTypeInformation -Encoding UTF8
    Get-SmbShare -Name 'HR_Shared' | Export-Clixml -Path (Join-Path $SnapshotsDir 'share-HR_Shared.xml')
    Get-ADGroupMember -Identity 'DL_HR_Managers' -Credential $AdminCredential -Server $Domain |
        Select-Object SamAccountName, Name, ObjectGUID |
        Export-Csv -Path (Join-Path $SnapshotsDir 'ad-DL_HR_Managers.csv') -NoTypeInformation -Encoding UTF8
    Get-ADGroupMember -Identity 'GG_Sales_Staff' -Credential $AdminCredential -Server $Domain |
        Select-Object SamAccountName, Name, ObjectGUID |
        Export-Csv -Path (Join-Path $SnapshotsDir 'ad-GG_Sales_Staff.csv') -NoTypeInformation -Encoding UTF8
    $snapshotMeta = [ordered]@{
        schema_version = '1.0'
        kind = 'pre-rebuild'
        host = $env:COMPUTERNAME
        user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        captured_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        paths = @('C:\Shares\HR')
        shares = @('HR_Shared')
        groups = @('DL_HR_Managers', 'GG_Sales_Staff')
    }
    $snapshotMeta | ConvertTo-Json -Depth 5 | Set-Content -Path $snapshotMarker -Encoding UTF8
    Write-Host '[snapshot] complete'
}

# ---- Step 1: remove the inverse nesting ------------------------------------
if (Test-SorpGroupMember -Group 'GG_Sales_Staff' -Member 'DL_HR_Managers') {
    if ($PSCmdlet.ShouldProcess('GG_Sales_Staff', 'Remove DL_HR_Managers (inverse nesting)')) {
        Remove-ADGroupMember -Identity GG_Sales_Staff -Members DL_HR_Managers -Credential $AdminCredential -Server $Domain -Confirm:$false
        Write-Host '[ok] removed DL_HR_Managers from GG_Sales_Staff'
    }
} else {
    Write-Host '[skip] DL_HR_Managers is not a member of GG_Sales_Staff'
}

# ---- Step 2: add the documented nesting ------------------------------------
if (-not (Test-SorpGroupMember -Group 'DL_HR_Managers' -Member 'GG_Sales_Staff')) {
    if ($PSCmdlet.ShouldProcess('DL_HR_Managers', 'Add GG_Sales_Staff (documented nesting)')) {
        Add-ADGroupMember -Identity DL_HR_Managers -Members GG_Sales_Staff -Credential $AdminCredential -Server $Domain
        Write-Host '[ok] added GG_Sales_Staff to DL_HR_Managers'
    }
} else {
    Write-Host '[skip] GG_Sales_Staff is already a member of DL_HR_Managers'
}

# ---- Step 3: grant the DL_HR_Managers ACE ----------------------------------
if (-not (Test-SorpHrManagersAce)) {
    if ($PSCmdlet.ShouldProcess('C:\Shares\HR', 'Grant CORP\DL_HR_Managers:(OI)(CI)M')) {
        & icacls "C:\Shares\HR" /grant "CORP\DL_HR_Managers:(OI)(CI)M" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "icacls /grant failed for C:\Shares\HR (exit $LASTEXITCODE)"
        }
        Write-Host '[ok] granted CORP\DL_HR_Managers:(OI)(CI)M on C:\Shares\HR'
    }
} else {
    Write-Host '[skip] DL_HR_Managers ACE already present on C:\Shares\HR'
}

Write-Host '[done] MC-06 rebuild pre-step complete; run the before-pass verify next.'
