<#
.SYNOPSIS
  Network stack tuning script for squiz-archive Windows nodes.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1
  powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Firewall -Port 7878
  powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Wifi -WifiAdapter "Wi-Fi"
  powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Jumbo "Ethernet"
  powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Revert -Firewall
  powershell -ExecutionPolicy Bypass -File .\scripts\tune-windows.ps1 -Status
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Status,
    [switch]$Revert,
    [switch]$Wifi,
    [string]$WifiAdapter = "Wi-Fi",
    [string]$Jumbo = "",
    [switch]$Firewall,
    [ValidateRange(1, 65535)]
    [int]$Port = 7878
)

$ErrorActionPreference = "Stop"

function Invoke-Netsh {
    param([string[]]$Arguments)
    & netsh @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "netsh $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Invoke-NetshStatus {
    param([string[]]$Arguments)
    & netsh @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "netsh $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

if ($Status) {
    Invoke-NetshStatus -Arguments @("int", "tcp", "show", "global")
    Invoke-NetshStatus -Arguments @("int", "ipv4", "show", "subinterfaces")
    exit 0
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Run this script from an elevated (Administrator) PowerShell prompt."
    exit 1
}

$ruleName = "squiz-archive-tcp-$Port"
$stateDir = Join-Path $env:ProgramData "crushgrid"
$stateFile = Join-Path $stateDir "tune-state.json"
$stateBackupFile = Join-Path $stateDir "tune-state.json.bak"

function New-AdminOnlyDirAcl {
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($adminsSid)
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($systemSid, $full, $inherit, $prop, $allow))
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($adminsSid, $full, $inherit, $prop, $allow))
    return $acl
}

function New-AdminOnlyFileAcl {
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $acl = [System.Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($adminsSid)
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($systemSid, $full, $inherit, $prop, $allow))
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($adminsSid, $full, $inherit, $prop, $allow))
    return $acl
}

function Get-SingleNetAdapter([string]$AdapterName) {
    if ([string]::IsNullOrWhiteSpace($AdapterName)) {
        throw "Adapter name must not be empty."
    }
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Name -ieq $AdapterName })
    if ($adapters.Count -ne 1) {
        throw "Expected exactly one network adapter matching '$AdapterName', found $($adapters.Count)."
    }
    $adapter = $adapters[0]
    $guid = [string]$adapter.InterfaceGuid
    if ([string]::IsNullOrWhiteSpace($guid)) {
        throw "Unable to determine stable InterfaceGuid for network adapter '$AdapterName'."
    }
    return @{
        Adapter = $adapter
        Name = [string]$adapter.Name
        Guid = $guid.Trim().ToLowerInvariant()
    }
}

function Get-NetAdapterByGuid([string]$ExpectedGuid) {
    $normGuid = $ExpectedGuid.Trim().ToLowerInvariant()
    $matches = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
        -not [string]::IsNullOrWhiteSpace([string]$_.InterfaceGuid) -and
        ([string]$_.InterfaceGuid).Trim().ToLowerInvariant() -eq $normGuid
    })
    if ($matches.Count -ne 1) {
        throw "Expected exactly one network adapter with InterfaceGuid '$normGuid', found $($matches.Count)."
    }
    return $matches[0]
}

function Test-AdvancedPropMatchesGuid($Prop, [string]$ExpectedGuid, [string]$RegistryKeyword) {
    if ($null -eq $Prop) {
        return $false
    }
    if ($Prop.PSObject.Properties["RegistryKeyword"] -and ([string]$Prop.RegistryKeyword -ne $RegistryKeyword)) {
        return $false
    }
    $normGuid = $ExpectedGuid.Trim().ToLowerInvariant()
    $bareGuid = $normGuid.Trim('{', '}')
    if ($Prop.PSObject.Properties["InterfaceGuid"] -and -not [string]::IsNullOrWhiteSpace([string]$Prop.InterfaceGuid)) {
        return ([string]$Prop.InterfaceGuid).Trim().ToLowerInvariant() -eq $normGuid
    }
    if ($Prop.PSObject.Properties["DeviceID"] -and -not [string]::IsNullOrWhiteSpace([string]$Prop.DeviceID)) {
        return ([string]$Prop.DeviceID).Trim().ToLowerInvariant().Trim('{', '}') -eq $bareGuid
    }
    if ($Prop.PSObject.Properties["InstanceID"] -and -not [string]::IsNullOrWhiteSpace([string]$Prop.InstanceID)) {
        $instLow = ([string]$Prop.InstanceID).Trim().ToLowerInvariant()
        return ($instLow -match ("^\{?" + [regex]::Escape($bareGuid) + "\}?(?:[:\\]|$)"))
    }
    return $false
}

function Get-VerifiedNetAdapterAdvancedProperty {
    param(
        [Parameter(Mandatory = $true)][string]$ExpectedGuid,
        [Parameter(Mandatory = $true)][string]$RegistryKeyword,
        [switch]$Optional
    )
    $normGuid = $ExpectedGuid.Trim().ToLowerInvariant()
    $liveAdapter = Get-NetAdapterByGuid $normGuid
    $allProps = @()
    try {
        $allProps = @(Get-NetAdapterAdvancedProperty -Name "*" -IncludeHidden -RegistryKeyword $RegistryKeyword -ErrorAction Stop)
    } catch {
        $isNotFound = (
            $_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound -and
            $_.FullyQualifiedErrorId -match 'CmdletizationQuery_NotFound'
        )
        if (-not $isNotFound) {
            throw "Failed querying advanced property '$RegistryKeyword' for adapter InterfaceGuid '$normGuid' ('$($liveAdapter.Name)'): $($_.Exception.Message)"
        }
        $allProps = @()
    }
    $props = @($allProps | Where-Object {
        Test-AdvancedPropMatchesGuid $_ $normGuid $RegistryKeyword
    })
    if ($props.Count -eq 0) {
        if ($Optional) {
            return $null
        }
        throw "Unable to resolve advanced property '$RegistryKeyword' bound to adapter InterfaceGuid '$normGuid' ('$($liveAdapter.Name)')."
    }
    if ($props.Count -ne 1) {
        throw "Expected exactly one '$RegistryKeyword' property bound to adapter InterfaceGuid '$normGuid', found $($props.Count)."
    }
    $prop = $props[0]
    $liveAdapterAfter = Get-NetAdapterByGuid $normGuid
    if (([string]$liveAdapterAfter.InterfaceGuid).Trim().ToLowerInvariant() -ne $normGuid) {
        throw "Adapter identity changed for InterfaceGuid '$normGuid' while reading '$RegistryKeyword'."
    }
    return $prop
}

function Assert-AdvancedPropAndAdapterGuid($Prop, [string]$ExpectedGuid, [string]$RegistryKeyword) {
    $normGuid = $ExpectedGuid.Trim().ToLowerInvariant()
    if (-not (Test-AdvancedPropMatchesGuid $Prop $normGuid $RegistryKeyword)) {
        throw "Refusing to modify '$RegistryKeyword': property object is not bound to adapter InterfaceGuid '$normGuid'."
    }
    $null = Get-NetAdapterByGuid $normGuid
}

function Test-TrustedAdminOwner([System.Security.AccessControl.FileSystemSecurity]$Acl) {
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $ownerSid = $Acl.GetOwner([System.Security.Principal.SecurityIdentifier])
    return ($ownerSid -eq $systemSid -or $ownerSid -eq $adminsSid)
}

function Assert-SafeStateDir([switch]$CreateIfMissing) {
    if ([System.IO.File]::Exists($stateDir)) {
        throw "Refusing to use '$stateDir': path exists as a regular file instead of a directory."
    }
    $secureAcl = New-AdminOnlyDirAcl
    if (-not [System.IO.Directory]::Exists($stateDir)) {
        if (-not $CreateIfMissing) {
            return $false
        }
        $aclExtType = "System.IO.FileSystemAclExtensions" -as [type]
        if ($null -ne $aclExtType -and $null -ne $aclExtType.GetMethod("CreateDirectory")) {
            [System.IO.FileSystemAclExtensions]::CreateDirectory($secureAcl, $stateDir) | Out-Null
        } else {
            [System.IO.Directory]::CreateDirectory($stateDir, $secureAcl) | Out-Null
        }
    }
    $dirInfo = [System.IO.DirectoryInfo]::new($stateDir)
    if (($dirInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to use '$stateDir': directory is a reparse point (junction/symlink)."
    }
    $curAcl = Get-Acl -LiteralPath $stateDir -ErrorAction Stop
    if (-not (Test-TrustedAdminOwner $curAcl)) {
        throw "Refusing to use '$stateDir': directory is not owned by SYSTEM or Administrators."
    }
    # Ensure ACL has inheritance disabled and grants access exclusively to SYSTEM and Administrators.
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $needsTighten = -not $curAcl.AreAccessRulesProtected
    if (-not $needsTighten) {
        foreach ($rule in $curAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            $id = $rule.IdentityReference
            if ($id -ne $systemSid -and $id -ne $adminsSid) {
                $needsTighten = $true
                break
            }
        }
    }
    if ($needsTighten) {
        if (-not $CreateIfMissing) {
            throw "Refusing to use '$stateDir': directory ACL grants access beyond SYSTEM and Administrators."
        }
        Set-Acl -LiteralPath $stateDir -AclObject $secureAcl -ErrorAction Stop
    }
    return $true
}

function Assert-SafeLockFile([string]$LockPath) {
    if ([System.IO.Directory]::Exists($LockPath)) {
        throw "Refusing to use lock path '$LockPath': path is a directory."
    }
    if (-not [System.IO.File]::Exists($LockPath)) {
        return
    }
    $lockInfo = [System.IO.FileInfo]::new($LockPath)
    if (($lockInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to use lock path '$LockPath': file is a reparse point (symlink)."
    }
    $lockAcl = Get-Acl -LiteralPath $LockPath -ErrorAction Stop
    if (-not (Test-TrustedAdminOwner $lockAcl)) {
        throw "Refusing to use lock path '$LockPath': file is not owned by SYSTEM or Administrators."
    }
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    foreach ($rule in $lockAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $id = $rule.IdentityReference
        if ($id -ne $systemSid -and $id -ne $adminsSid) {
            throw "Refusing to use lock path '$LockPath': file ACL grants access to untrusted identity '$id'."
        }
    }
}

function Assert-SafeStateFile([string]$Path = $stateFile) {
    if ([System.IO.Directory]::Exists($Path)) {
        throw "Refusing to access '$Path': path is a directory."
    }
    if (-not [System.IO.File]::Exists($Path)) {
        return $false
    }
    $fileInfo = [System.IO.FileInfo]::new($Path)
    if (($fileInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to access '$Path': file is a reparse point (symlink)."
    }
    $fileAcl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not (Test-TrustedAdminOwner $fileAcl)) {
        throw "Refusing to access '$Path': file is not owned by SYSTEM or Administrators."
    }
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminsSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $untrustedWriteMask = (
        [System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::WriteData -bor
        [System.Security.AccessControl.FileSystemRights]::AppendData -bor
        [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
        [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership -bor
        [System.Security.AccessControl.FileSystemRights]::Modify -bor
        [System.Security.AccessControl.FileSystemRights]::FullControl
    )
    foreach ($rule in $fileAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $id = $rule.IdentityReference
        if ($id -ne $systemSid -and $id -ne $adminsSid -and (($rule.FileSystemRights -band $untrustedWriteMask) -ne 0)) {
            throw "Refusing to access '$Path': file ACL grants write access to untrusted identity '$id'."
        }
    }
    return $true
}

function Read-TuneState {
    if (-not (Assert-SafeStateDir)) {
        return @{}
    }
    $hasPrimary = Assert-SafeStateFile $stateFile
    $hasBackup = Assert-SafeStateFile $stateBackupFile
    $readPath = $stateFile
    if (-not $hasPrimary) {
        if (-not $hasBackup) {
            return @{}
        }
        if ($isWhatIf) {
            $readPath = $stateBackupFile
        } else {
            [System.IO.File]::Move($stateBackupFile, $stateFile)
            $readPath = $stateFile
        }
    }
    $raw = Get-Content -LiteralPath $readPath -Raw -Encoding UTF8 -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return @{}
    }
    $obj = $raw | ConvertFrom-Json
    $map = @{}
    foreach ($p in $obj.PSObject.Properties) {
        $map[$p.Name] = $p.Value
    }
    return $map
}

function Get-StateMapKeys($MapObj) {
    if ($null -eq $MapObj) {
        return @()
    }
    if ($MapObj -is [System.Collections.IDictionary]) {
        return @($MapObj.Keys | ForEach-Object { [string]$_ })
    }
    return @($MapObj.PSObject.Properties | ForEach-Object { [string]$_.Name })
}

function Write-TuneState([hashtable]$State) {
    if ($State.Count -eq 1 -and $State.ContainsKey("jumboReverted")) {
        # Once no active rollback baselines (tcp/firewall/jumbo/jumboNoop/wifi) remain,
        # drop transient jumboReverted tracking so tune-state.json is deleted cleanly.
        $State.Remove("jumboReverted")
    }
    if ($State.Count -eq 0) {
        if (Assert-SafeStateDir) {
            # Delete obsolete backup BEFORE removing primary state so a partial failure can never
            # cause a subsequent run to promote the stale backup over reverted state.
            if (Assert-SafeStateFile $stateBackupFile) {
                [System.IO.File]::Delete($stateBackupFile)
            }
            if (Assert-SafeStateFile $stateFile) {
                [System.IO.File]::Delete($stateFile)
            }
        }
        return
    }
    Assert-SafeStateDir -CreateIfMissing | Out-Null
    $hadExisting = Assert-SafeStateFile $stateFile
    $null = Assert-SafeStateFile $stateBackupFile
    $tmpFile = Join-Path $stateDir (".tune-state-" + [System.Guid]::NewGuid().ToString("N") + ".tmp")
    $json = ($State | ConvertTo-Json -Depth 6)
    try {
        [System.IO.File]::WriteAllText($tmpFile, $json, [System.Text.UTF8Encoding]::new($false))
        $fileAcl = New-AdminOnlyFileAcl
        Set-Acl -LiteralPath $tmpFile -AclObject $fileAcl -Confirm:$false -ErrorAction Stop
        $verifiedAcl = Get-Acl -LiteralPath $tmpFile -ErrorAction Stop
        if (-not (Test-TrustedAdminOwner $verifiedAcl)) {
            throw "Refusing to publish '$tmpFile': owner is not SYSTEM or Administrators."
        }
        if ($hadExisting -or (Assert-SafeStateFile $stateFile)) {
            [System.IO.File]::Replace($tmpFile, $stateFile, $stateBackupFile)
            if ((Assert-SafeStateFile $stateFile) -and (Assert-SafeStateFile $stateBackupFile)) {
                try { [System.IO.File]::Delete($stateBackupFile) } catch {}
            }
        } else {
            [System.IO.File]::Move($tmpFile, $stateFile)
            if (Assert-SafeStateFile $stateBackupFile) {
                try { [System.IO.File]::Delete($stateBackupFile) } catch {}
            }
        }
    } catch {
        if ((-not [System.IO.File]::Exists($stateFile)) -and (Assert-SafeStateFile $stateBackupFile)) {
            try { [System.IO.File]::Move($stateBackupFile, $stateFile) } catch {}
        }
        if ([System.IO.File]::Exists($tmpFile)) {
            try { [System.IO.File]::Delete($tmpFile) } catch {}
        }
        throw
    }
}

function Test-FirewallRuleMatchesToken($Rule, [string]$TagKind, [string]$ExpectedToken, [string]$ExpectedInstanceId = "") {
    if ($null -eq $Rule -or [string]::IsNullOrWhiteSpace($ExpectedToken)) {
        return $false
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedInstanceId)) {
        $curInst = if ($Rule.PSObject.Properties["InstanceID"] -and $null -ne $Rule.InstanceID) { [string]$Rule.InstanceID } else { "" }
        if ($curInst -ne $ExpectedInstanceId) {
            return $false
        }
    }
    $desc = if ($Rule.PSObject.Properties["Description"] -and $null -ne $Rule.Description) { [string]$Rule.Description } else { "" }
    $marker = "[crushgrid-$TagKind=$ExpectedToken]"
    return $desc.Contains($marker)
}

function Test-FirewallRuleScopePermitsCrushGrid($existing, [int]$ExpectedPort) {
    $addrFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $existing -ErrorAction Stop
    $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $existing -ErrorAction Stop
    $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $existing -ErrorAction Stop
    $svcFilter = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $existing -ErrorAction Stop
    $ifFilter = Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $existing -ErrorAction Stop
    $ifTypeFilter = Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $existing -ErrorAction Stop
    $secFilter = Get-NetFirewallSecurityFilter -AssociatedNetFirewallRule $existing -ErrorAction Stop
    $addrs = @($addrFilter.RemoteAddress)
    $localAddrs = @($addrFilter.LocalAddress)
    $appProg = if ($null -ne $appFilter.Program) { [string]$appFilter.Program } else { "" }
    $appPkg = if ($null -ne $appFilter.Package) { [string]$appFilter.Package } else { "" }
    $cgCmd = Get-Command "crushgrid.exe" -ErrorAction SilentlyContinue
    $cgExePath = if ($cgCmd -and $cgCmd.Source) { [string]$cgCmd.Source } else { "" }
    $appPermitsCrushGrid = (
        ([string]::IsNullOrEmpty($appProg) -or $appProg -eq "Any" -or ($cgExePath -ne "" -and $appProg -ieq $cgExePath)) -and
        ([string]::IsNullOrEmpty($appPkg) -or $appPkg -eq "Any")
    )
    $svcName = if ($null -ne $svcFilter.Service) { [string]$svcFilter.Service } else { "" }
    $svcPermitsCrushGrid = ([string]::IsNullOrEmpty($svcName) -or $svcName -eq "Any")
    $ifAliases = @($ifFilter.InterfaceAlias)
    $ifPermitsAll = (
        ($ifAliases.Count -eq 0 -or ($ifAliases.Count -eq 1 -and ([string]::IsNullOrEmpty([string]$ifAliases[0]) -or [string]$ifAliases[0] -eq "Any"))) -and
        ([string]::IsNullOrEmpty([string]$ifTypeFilter.InterfaceType) -or [string]$ifTypeFilter.InterfaceType -eq "Any")
    )
    $secAuth = if ($null -ne $secFilter.Authentication) { [string]$secFilter.Authentication } else { "" }
    $secPermitsPlainTcp = ([string]::IsNullOrEmpty($secAuth) -or $secAuth -eq "NotRequired")
    $remotePorts = @($portFilter.RemotePort)
    $remotePortAny = ($remotePorts.Count -eq 0 -or ($remotePorts.Count -eq 1 -and ([string]::IsNullOrEmpty([string]$remotePorts[0]) -or [string]$remotePorts[0] -eq "Any")))
    $localAddrAny = ($localAddrs.Count -eq 0 -or ($localAddrs.Count -eq 1 -and ([string]::IsNullOrEmpty([string]$localAddrs[0]) -or [string]$localAddrs[0] -eq "Any")))
    $profileStr = if ($null -ne $existing.Profile) { [string]$existing.Profile } else { "Any" }
    $profilePermits = ([string]::IsNullOrEmpty($profileStr) -or $profileStr -eq "Any")
    return (
        $existing.Direction -eq "Inbound" -and
        $existing.Action -eq "Allow" -and
        $portFilter.Protocol -eq "TCP" -and
        [string]$portFilter.LocalPort -eq [string]$ExpectedPort -and
        $remotePortAny -and
        $localAddrAny -and
        $addrs.Count -eq 1 -and
        $addrs[0] -eq "LocalSubnet" -and
        $profilePermits -and
        $appPermitsCrushGrid -and
        $svcPermitsCrushGrid -and
        $ifPermitsAll -and
        $secPermitsPlainTcp
    )
}

function Get-ExistingFirewallRule([string]$Name) {
    try {
        return Get-NetFirewallRule -Name $Name -ErrorAction Stop
    } catch {
        # Treat ONLY a confirmed NetSecurity CIM/CDXML ObjectNotFound lookup as rule absence
        # (`CmdletizationQuery_NotFound_Name,Get-NetFirewallRule` / `ObjectNotFound`).
        # Rethrow any provider, WMI/CIM, permission, or service error so callers never clear
        # saved ownership or restore records on an uncertain lookup.
        $cat = if ($_.CategoryInfo) { $_.CategoryInfo.Category } else { $null }
        $fqid = if ($_.FullyQualifiedErrorId) { [string]$_.FullyQualifiedErrorId } else { "" }
        if ($cat -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound -and $fqid -like 'CmdletizationQuery_NotFound_*') {
            return $null
        }
        throw
    }
}

function Get-CurrentTcpGlobals {
    $validAuto = @("disabled", "highlyrestricted", "restricted", "normal", "experimental")
    $validTs = @("disabled", "enabled", "default")
    $validHeur = @("disabled", "enabled", "default")
    $autoLevel = $null
    $timestamps = $null
    $heuristics = $null

    # 1. Parse the global netsh values first so a template value never overrides the global setting that apply overwrites.
    $global:LASTEXITCODE = 0
    $globalLines = & netsh int tcp show global 2>$null
    if ($LASTEXITCODE -eq 0) {
        foreach ($ln in $globalLines) {
            if (-not $autoLevel -and $ln -match "^\s*Receive\s+Window\s+Auto-Tuning\s+Level\s*:\s*(disabled|highlyrestricted|restricted|normal|experimental)\s*$") {
                $autoLevel = $Matches[1].ToLowerInvariant()
            }
            if (-not $timestamps -and $ln -match "RFC\s*1323[^:]*:\s*(disabled|enabled|allowed|default)\s*$") {
                $rawTs = $Matches[1].ToLowerInvariant()
                $timestamps = if ($rawTs -eq "allowed") { "default" } else { $rawTs }
            }
        }
    }

    $global:LASTEXITCODE = 0
    $heurLines = & netsh int tcp show heuristics 2>$null
    if ($LASTEXITCODE -eq 0) {
        foreach ($ln in $heurLines) {
            if ($ln -match "^\s*Window\s+Scaling\s+heuristics\s*:\s*(disabled|enabled|default)\s*$") {
                $heuristics = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }

    # Never substitute per-template CIM ScalingHeuristics (`InternetCustom`/`Internet`) as the
    # machine-wide `netsh int tcp set heuristics` baseline; leave `$heuristics` unset when netsh
    # output cannot be parsed so apply skips heuristics tuning and revert does not write it.
    if (-not $autoLevel -and -not $timestamps -and -not $heuristics) {
        throw "Unable to determine any current Windows TCP global settings via netsh."
    }
    $result = @{}
    if ($autoLevel) { $result["autotuning"] = $autoLevel }
    if ($timestamps) { $result["timestamps"] = $timestamps }
    if ($heuristics) { $result["heuristics"] = $heuristics }
    return $result
}

$isWhatIf = [bool]$WhatIfPreference
$lockStream = $null
if ($isWhatIf) {
    # Read-only preview: validate existing state directory if present without creating it, mutating ACLs, or creating tune.lock.
    Assert-SafeStateDir | Out-Null
} else {
    Assert-SafeStateDir -CreateIfMissing | Out-Null
    $lockFile = Join-Path $stateDir "tune.lock"
    Assert-SafeLockFile $lockFile
}
$lockDeadline = [DateTime]::UtcNow.AddSeconds(30)
try {
    if (-not $isWhatIf) {
        while ($null -eq $lockStream) {
            Assert-SafeLockFile $lockFile
            try {
                $lockStream = [System.IO.File]::Open(
                    $lockFile,
                    [System.IO.FileMode]::OpenOrCreate,
                    [System.IO.FileAccess]::ReadWrite,
                    [System.IO.FileShare]::None
                )
            } catch [System.IO.IOException] {
                if ([DateTime]::UtcNow -ge $lockDeadline) {
                    throw "Timed out waiting for CrushGrid tuning lock '$lockFile'; another tune-windows.ps1 instance is running."
                }
                Start-Sleep -Milliseconds 200
            }
        }
    }

if ($Revert) {
    $state = Read-TuneState
    $revertFailed = $false
    $revertIncomplete = $false
    $tcpDeclinedIncomplete = $false
    $firewallDeclinedIncomplete = $false
    $jumboDeclinedIncomplete = $false
    $wifiDeclinedIncomplete = $false
    $wifiRestartIncomplete = $false
    $prevAuto = $null
    $prevTimestamps = $null
    $prevHeuristics = $null
    if ($state.ContainsKey("tcp") -and $state["tcp"]) {
        if ($state["tcp"].PSObject.Properties["autotuning"] -and $null -ne $state["tcp"].autotuning) {
            $autoVal = ([string]$state["tcp"].autotuning).Trim().ToLowerInvariant()
            if ($autoVal -in @("disabled", "highlyrestricted", "restricted", "normal", "experimental")) {
                $prevAuto = $autoVal
            }
        }
        if ($state["tcp"].PSObject.Properties["timestamps"] -and $null -ne $state["tcp"].timestamps) {
            $tsVal = ([string]$state["tcp"].timestamps).Trim().ToLowerInvariant()
            if ($tsVal -in @("disabled", "enabled", "default")) {
                $prevTimestamps = $tsVal
            }
        }
        if ($state["tcp"].PSObject.Properties["heuristics"] -and $null -ne $state["tcp"].heuristics) {
            $hVal = ([string]$state["tcp"].heuristics).Trim().ToLowerInvariant()
            if ($hVal -in @("disabled", "enabled", "default")) {
                $prevHeuristics = $hVal
            }
        }
    }
    $restoreParts = @()
    if ($prevTimestamps) { $restoreParts += "timestamps=$prevTimestamps" }
    if ($prevAuto) { $restoreParts += "autotuninglevel=$prevAuto" }
    if ($prevHeuristics) { $restoreParts += "heuristics=$prevHeuristics" }
    if ($restoreParts.Count -gt 0) {
        if ($PSCmdlet.ShouldProcess("Windows TCP stack", "Restore $($restoreParts -join ', ')")) {
            $tcpRemaining = @{}
            if ($prevTimestamps) { $tcpRemaining["timestamps"] = $prevTimestamps }
            if ($prevAuto) { $tcpRemaining["autotuning"] = $prevAuto }
            if ($prevHeuristics) { $tcpRemaining["heuristics"] = $prevHeuristics }
            $persistTcpRemaining = {
                if ($tcpRemaining.Count -eq 0) {
                    $state.Remove("tcp")
                } else {
                    $state["tcp"] = $tcpRemaining
                }
                Write-TuneState $state
            }
            if ($prevTimestamps) {
                try {
                    Invoke-Netsh @("int", "tcp", "set", "global", "timestamps=$prevTimestamps")
                    $tcpRemaining.Remove("timestamps")
                    & $persistTcpRemaining
                } catch {
                    $revertFailed = $true
                    Write-Warning "Failed restoring Windows TCP timestamps=$prevTimestamps ($($_.Exception.Message)); retaining unfinished TCP baseline and continuing remaining rollback steps."
                }
            }
            if ($prevAuto) {
                try {
                    Invoke-Netsh @("int", "tcp", "set", "global", "autotuninglevel=$prevAuto")
                    $tcpRemaining.Remove("autotuning")
                    & $persistTcpRemaining
                } catch {
                    $revertFailed = $true
                    Write-Warning "Failed restoring Windows TCP autotuninglevel=$prevAuto ($($_.Exception.Message)); retaining unfinished TCP baseline and continuing remaining rollback steps."
                }
            }
            if ($prevHeuristics) {
                try {
                    Invoke-Netsh @("int", "tcp", "set", "heuristics", $prevHeuristics)
                    $tcpRemaining.Remove("heuristics")
                    & $persistTcpRemaining
                } catch {
                    $revertFailed = $true
                    Write-Warning "Failed restoring Windows TCP heuristics=$prevHeuristics ($($_.Exception.Message)); retaining unfinished TCP baseline and continuing remaining rollback steps."
                }
            }
        } else {
            if (-not $isWhatIf) {
                $revertIncomplete = $true
                $tcpDeclinedIncomplete = $true
            }
            Write-Warning "Windows TCP stack rollback was declined; kept saved TCP baseline in '$stateFile' for retry."
        }
    } else {
        Write-Host "No saved TCP baseline found in '$stateFile'; leaving Windows TCP globals unchanged."
    }
    if ($Firewall) {
        $fwMap = @{}
        if ($state.ContainsKey("firewall") -and $state["firewall"]) {
            foreach ($p in $state["firewall"].PSObject.Properties) {
                $fwMap[$p.Name] = $p.Value
            }
        }
        $existing = Get-ExistingFirewallRule $ruleName
        if ($fwMap.ContainsKey($ruleName) -and $fwMap[$ruleName]) {
            $fwEntry = $fwMap[$ruleName]
            $createdByScript = [bool]($fwEntry.PSObject.Properties["createdByScript"] -and $fwEntry.createdByScript)
            $pendingCreate = [bool]($fwEntry.PSObject.Properties["pendingCreate"] -and $fwEntry.pendingCreate)
            $prevEnabled = if ($fwEntry.PSObject.Properties["prevEnabled"] -and $null -ne $fwEntry.prevEnabled) { [string]$fwEntry.prevEnabled } else { "" }
            $savedToken = if ($fwEntry.PSObject.Properties["ownerToken"] -and $null -ne $fwEntry.ownerToken) { [string]$fwEntry.ownerToken } else { "" }
            $savedInstId = if ($fwEntry.PSObject.Properties["instanceId"] -and $null -ne $fwEntry.instanceId) { [string]$fwEntry.instanceId } else { "" }
            $savedPrevDesc = if ($fwEntry.PSObject.Properties["prevDescription"] -and $null -ne $fwEntry.prevDescription) { [string]$fwEntry.prevDescription } else { "" }
            if ($createdByScript -or $pendingCreate) {
                if (-not $existing) {
                    if ($PSCmdlet.ShouldProcess($stateFile, "Clear stale firewall rule ownership entry for '$ruleName'")) {
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                    } else {
                        if (-not $isWhatIf) {
                            $revertIncomplete = $true
                            $firewallDeclinedIncomplete = $true
                        }
                        Write-Warning "Clearing stale firewall ownership record for '$ruleName' was declined; kept record in '$stateFile' for retry."
                    }
                } elseif (-not (Test-FirewallRuleMatchesToken $existing "owner" $savedToken $savedInstId)) {
                    Write-Warning "Firewall rule '$ruleName' no longer matches the recorded script-created rule identity; refusing to delete replacement rule and clearing stale ownership entry."
                    if ($PSCmdlet.ShouldProcess($stateFile, "Clear mismatched firewall rule ownership entry for '$ruleName'")) {
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                    } else {
                        if (-not $isWhatIf) {
                            $revertIncomplete = $true
                            $firewallDeclinedIncomplete = $true
                        }
                        Write-Warning "Clearing mismatched firewall ownership record for '$ruleName' was declined; kept record in '$stateFile' for retry."
                    }
                } elseif ($PSCmdlet.ShouldProcess($ruleName, "Remove script-created firewall rule")) {
                    $recheckedRule = Get-ExistingFirewallRule $ruleName
                    if (-not $recheckedRule) {
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                        Write-Host "Firewall rule '$ruleName' was already removed; cleared ownership record."
                    } elseif (-not (Test-FirewallRuleMatchesToken $recheckedRule "owner" $savedToken $savedInstId)) {
                        Write-Warning "Firewall rule '$ruleName' changed during confirmation and no longer matches the recorded script-created rule identity; refusing to delete replacement rule and clearing stale ownership entry."
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                    } else {
                        Remove-NetFirewallRule -InputObject $recheckedRule -Confirm:$false
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                        Write-Host "Removed script-created firewall rule '$ruleName'."
                    }
                } else {
                    if (-not $isWhatIf) {
                        $revertIncomplete = $true
                        $firewallDeclinedIncomplete = $true
                    }
                    Write-Warning "Removal of script-created firewall rule '$ruleName' was declined; kept ownership record in '$stateFile' for retry."
                }
            } elseif ($prevEnabled -eq "False") {
                if (-not $existing) {
                    if ($PSCmdlet.ShouldProcess($stateFile, "Clear stale firewall restore entry for '$ruleName'")) {
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                    } else {
                        if (-not $isWhatIf) {
                            $revertIncomplete = $true
                            $firewallDeclinedIncomplete = $true
                        }
                        Write-Warning "Clearing stale firewall restore record for '$ruleName' was declined; kept record in '$stateFile' for retry."
                    }
                } elseif (-not (Test-FirewallRuleMatchesToken $existing "managed-enable" $savedToken $savedInstId)) {
                    Write-Warning "Firewall rule '$ruleName' no longer matches the recorded pre-existing rule identity; refusing to disable replacement rule and clearing stale restore entry."
                    if ($PSCmdlet.ShouldProcess($stateFile, "Clear mismatched firewall restore entry for '$ruleName'")) {
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                    } else {
                        if (-not $isWhatIf) {
                            $revertIncomplete = $true
                            $firewallDeclinedIncomplete = $true
                        }
                        Write-Warning "Clearing mismatched firewall restore record for '$ruleName' was declined; kept record in '$stateFile' for retry."
                    }
                } elseif ($PSCmdlet.ShouldProcess($ruleName, "Restore pre-existing firewall rule to disabled state")) {
                    $recheckedRule = Get-ExistingFirewallRule $ruleName
                    if (-not $recheckedRule) {
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                        Write-Host "Firewall rule '$ruleName' no longer exists; cleared restore record."
                    } elseif (-not (Test-FirewallRuleMatchesToken $recheckedRule "managed-enable" $savedToken $savedInstId)) {
                        Write-Warning "Firewall rule '$ruleName' changed during confirmation and no longer matches the recorded pre-existing rule identity; refusing to disable replacement rule and clearing stale restore entry."
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                    } else {
                        Set-NetFirewallRule -InputObject $recheckedRule -Description $savedPrevDesc -Enabled False -Confirm:$false
                        $fwMap.Remove($ruleName)
                        if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                        Write-TuneState $state
                        Write-Host "Restored pre-existing firewall rule '$ruleName' to disabled state."
                    }
                } else {
                    if (-not $isWhatIf) {
                        $revertIncomplete = $true
                        $firewallDeclinedIncomplete = $true
                    }
                    Write-Warning "Restoring pre-existing firewall rule '$ruleName' to disabled state was declined; kept saved baseline in '$stateFile' for retry."
                }
            } else {
                Write-Host "Firewall rule '$ruleName' has no script-owned changes recorded; leaving unchanged."
            }
        } elseif ($existing) {
            Write-Host "Firewall rule '$ruleName' was not created by tune-windows.ps1 (no ownership entry in '$stateFile'); leaving administrator rule unchanged."
        }
    }
    $jumboMissingMsg = $null
    if ($Jumbo -ne "") {
        $jumboInfo = Get-SingleNetAdapter $Jumbo
        $jumboName = $jumboInfo.Name
        $jumboKey = $jumboInfo.Guid
        $jumboMap = @{}
        if ($state.ContainsKey("jumbo") -and $state["jumbo"]) {
            foreach ($p in $state["jumbo"].PSObject.Properties) {
                $jumboMap[$p.Name] = $p.Value
            }
        }
        $jumboRevertedMap = @{}
        if ($state.ContainsKey("jumboReverted") -and $state["jumboReverted"]) {
            foreach ($p in $state["jumboReverted"].PSObject.Properties) {
                $jumboRevertedMap[$p.Name] = [bool]$p.Value
            }
        }
        $jumboNoopMap = @{}
        if ($state.ContainsKey("jumboNoop") -and $state["jumboNoop"]) {
            foreach ($p in $state["jumboNoop"].PSObject.Properties) {
                $jumboNoopMap[$p.Name] = [bool]$p.Value
            }
        }
        if (-not $jumboMap.ContainsKey($jumboKey) -or $null -eq $jumboMap[$jumboKey]) {
            if ($jumboNoopMap.ContainsKey($jumboKey) -and $jumboNoopMap[$jumboKey]) {
                if ($PSCmdlet.ShouldProcess($stateFile, "Clear no-change *JumboPacket record for '$jumboName' ($jumboKey)")) {
                    $jumboNoopMap.Remove($jumboKey)
                    if ($jumboNoopMap.Count -eq 0) { $state.Remove("jumboNoop") } else { $state["jumboNoop"] = $jumboNoopMap }
                    $jumboRevertedMap[$jumboKey] = $true
                    $state["jumboReverted"] = $jumboRevertedMap
                    Write-TuneState $state
                    Write-Host "*JumboPacket on '$jumboName' ($jumboKey) was already at its advertised maximum during tune (no change made); leaving adapter unchanged."
                } else {
                    if (-not $isWhatIf) {
                        $revertIncomplete = $true
                        $jumboDeclinedIncomplete = $true
                    }
                    Write-Warning "Clearing no-change *JumboPacket record for '$jumboName' ($jumboKey) was declined; kept record in '$stateFile' for retry."
                }
            } elseif ($jumboRevertedMap.ContainsKey($jumboKey) -and $jumboRevertedMap[$jumboKey]) {
                Write-Host "*JumboPacket on '$jumboName' ($jumboKey) was already reverted; leaving adapter unchanged."
            } else {
                # Do not throw before reaching pending -Wifi rollback on retries; warn with manual
                # recovery guidance for legacy tunes with no saved baseline and continue.
                $jumboMissingMsg = "No saved *JumboPacket baseline found for '$jumboName' ($jumboKey) in '$stateFile'; automatic rollback is unavailable (if tuned by an earlier release, reset manually with: Set-NetAdapterAdvancedProperty -Name '$jumboName' -RegistryKeyword '*JumboPacket' -RegistryValue 1514)."
                Write-Warning $jumboMissingMsg
            }
        } else {
            $rawSavedJumbo = [string]$jumboMap[$jumboKey]
            if ($rawSavedJumbo -notmatch '^\d+$') {
                throw "Refusing to restore invalid saved *JumboPacket value '$rawSavedJumbo' for '$jumboName' ($jumboKey) from '$stateFile'."
            }
            $savedJumbo = [int]$rawSavedJumbo
            $jumboProp = Get-VerifiedNetAdapterAdvancedProperty -ExpectedGuid $jumboKey -RegistryKeyword "*JumboPacket"
            $jumboValid = $false
            if ($null -ne $jumboProp.ValidRegistryValues -and @($jumboProp.ValidRegistryValues).Count -gt 0) {
                $allowedJumbo = @($jumboProp.ValidRegistryValues | ForEach-Object { [int]$_ })
                $jumboValid = ($savedJumbo -in $allowedJumbo)
            } elseif ($null -ne $jumboProp.NumericParameterMinValue -and $null -ne $jumboProp.NumericParameterMaxValue -and "$($jumboProp.NumericParameterMinValue)" -ne "" -and "$($jumboProp.NumericParameterMaxValue)" -ne "") {
                $minJ = [int]$jumboProp.NumericParameterMinValue
                $maxJ = [int]$jumboProp.NumericParameterMaxValue
                $stepJ = if ($null -ne $jumboProp.NumericParameterStepValue -and "$($jumboProp.NumericParameterStepValue)" -ne "" -and [int]$jumboProp.NumericParameterStepValue -gt 0) { [int]$jumboProp.NumericParameterStepValue } else { 1 }
                $jumboValid = ($savedJumbo -ge $minJ -and $savedJumbo -le $maxJ -and (($savedJumbo - $minJ) % $stepJ -eq 0))
            } else {
                $jumboValid = ($savedJumbo -ge 1514 -and $savedJumbo -le 16384)
            }
            if (-not $jumboValid) {
                throw "Refusing to restore saved *JumboPacket value '$savedJumbo' for '$jumboName': value is not supported by the adapter."
            }
            if ($PSCmdlet.ShouldProcess($jumboName, "Restore *JumboPacket to saved baseline $savedJumbo")) {
                Assert-AdvancedPropAndAdapterGuid $jumboProp $jumboKey "*JumboPacket"
                Set-NetAdapterAdvancedProperty -InputObject $jumboProp -RegistryValue $savedJumbo -Confirm:$false
                $verifyJumboProp = Get-VerifiedNetAdapterAdvancedProperty -ExpectedGuid $jumboKey -RegistryKeyword "*JumboPacket"
                $actualJumbo = [int]($verifyJumboProp.RegistryValue | Select-Object -First 1)
                if ($actualJumbo -ne $savedJumbo) {
                    throw "Expected *JumboPacket on '$jumboName' to be restored to $savedJumbo, but adapter still reports $actualJumbo; kept saved baseline in '$stateFile'."
                }
                $jumboMap.Remove($jumboKey)
                if ($jumboMap.Count -eq 0) {
                    $state.Remove("jumbo")
                } else {
                    $state["jumbo"] = $jumboMap
                }
                $jumboRevertedMap[$jumboKey] = $true
                $state["jumboReverted"] = $jumboRevertedMap
                Write-TuneState $state
                Write-Host "Restored *JumboPacket on '$jumboName' to saved baseline $savedJumbo."
            } else {
                if (-not $isWhatIf) {
                    $revertIncomplete = $true
                    $jumboDeclinedIncomplete = $true
                }
                Write-Warning "Restoring *JumboPacket on '$jumboName' to saved baseline $savedJumbo was declined; kept saved baseline in '$stateFile' for retry."
            }
        }
    }
    if ($Wifi) {
        $wifiInfo = Get-SingleNetAdapter $WifiAdapter
        $wifiName = $wifiInfo.Name
        $wifiKey = $wifiInfo.Guid
        $wifiMap = @{}
        if ($state.ContainsKey("wifi") -and $state["wifi"]) {
            foreach ($p in $state["wifi"].PSObject.Properties) {
                $wifiMap[$p.Name] = $p.Value
            }
        }
        if (-not $wifiMap.ContainsKey($wifiKey)) {
            Write-Host "No saved Wi-Fi driver changes found for '$wifiName' ($wifiKey) in '$stateFile'; leaving adapter unchanged."
        } else {
            $savedWifi = $wifiMap[$wifiKey]
            $wifiChanged = $false
            $wifiPending = $false
            $wifiDeclined = $false
            $wifiVerifyFailed = $false
            if ($savedWifi.PSObject.Properties["pendingRevertRestart"] -and [bool]$savedWifi.pendingRevertRestart) {
                $wifiPending = $true
            }
            foreach ($pair in @(
                @{ Key = "ThroughputBoosterEnabled"; Field = "throughputBooster" },
                @{ Key = "MIMOPowerSaveMode"; Field = "mimoPowerSave" }
            )) {
                $propName = $pair.Field
                if ($savedWifi.PSObject.Properties[$propName] -and $null -ne $savedWifi.$propName) {
                    $curProp = Get-VerifiedNetAdapterAdvancedProperty -ExpectedGuid $wifiKey -RegistryKeyword $pair.Key -Optional
                    $targetVal = [int]$savedWifi.$propName
                    if (-not $curProp) {
                        Write-Warning "Advanced property '$($pair.Key)' is not available on '$wifiName' ($wifiKey); skipping its restore and continuing remaining Wi-Fi rollback steps."
                        $wifiVerifyFailed = $true
                        continue
                    }
                    if (([int]($curProp.RegistryValue | Select-Object -First 1)) -ne $targetVal) {
                        if ($PSCmdlet.ShouldProcess($wifiName, "Restore $($pair.Key)=$targetVal")) {
                            Assert-AdvancedPropAndAdapterGuid $curProp $wifiKey $pair.Key
                            if (-not $wifiPending) {
                                $savedWifi | Add-Member -NotePropertyName "pendingRevertRestart" -NotePropertyValue $true -Force
                                $wifiMap[$wifiKey] = $savedWifi
                                $state["wifi"] = $wifiMap
                                Write-TuneState $state
                                $wifiPending = $true
                            }
                            Set-NetAdapterAdvancedProperty -InputObject $curProp -RegistryValue $targetVal -NoRestart -Confirm:$false
                            $verifyWifiProp = Get-VerifiedNetAdapterAdvancedProperty -ExpectedGuid $wifiKey -RegistryKeyword $pair.Key -Optional
                            if (-not $verifyWifiProp) {
                                Write-Warning "$($pair.Key) on '$wifiName' could not be re-queried after write; keeping saved baseline in '$stateFile'."
                                $wifiVerifyFailed = $true
                            } else {
                                $actualWifiVal = [int]($verifyWifiProp.RegistryValue | Select-Object -First 1)
                                if ($actualWifiVal -ne $targetVal) {
                                    Write-Warning "$($pair.Key) on '$wifiName' remained $actualWifiVal instead of $targetVal; keeping saved baseline in '$stateFile'."
                                    $wifiVerifyFailed = $true
                                } else {
                                    $wifiChanged = $true
                                }
                            }
                        } else {
                            $wifiDeclined = $true
                        }
                    }
                }
            }
            $restartSucceeded = -not ($wifiChanged -or $wifiPending)
            if ($wifiChanged -or $wifiPending) {
                if ($PSCmdlet.ShouldProcess($wifiName, "Restart adapter to complete Wi-Fi rollback")) {
                    $liveWifiAdapter = Get-NetAdapterByGuid $wifiKey
                    $savedWifi | Add-Member -NotePropertyName "pendingRevertRestart" -NotePropertyValue $true -Force
                    $wifiMap[$wifiKey] = $savedWifi
                    $state["wifi"] = $wifiMap
                    Write-TuneState $state
                    Restart-NetAdapter -InputObject $liveWifiAdapter -Confirm:$false
                    $savedWifi | Add-Member -NotePropertyName "pendingRevertRestart" -NotePropertyValue $false -Force
                    $wifiMap[$wifiKey] = $savedWifi
                    $state["wifi"] = $wifiMap
                    Write-TuneState $state
                    $wifiPending = $false
                    $restartSucceeded = $true
                }
            }
            $revertCompleted = (-not $wifiDeclined) -and (-not $wifiVerifyFailed) -and $restartSucceeded
            if ($revertCompleted) {
                if ($PSCmdlet.ShouldProcess($stateFile, "Clear saved Wi-Fi baseline for '$wifiName' ($wifiKey)")) {
                    $wifiMap.Remove($wifiKey)
                    if ($wifiMap.Count -eq 0) {
                        $state.Remove("wifi")
                    } else {
                        $state["wifi"] = $wifiMap
                    }
                    Write-TuneState $state
                    Write-Host "Restored saved Wi-Fi driver settings on '$wifiName'."
                } else {
                    if (-not $isWhatIf) {
                        $revertIncomplete = $true
                        $wifiDeclinedIncomplete = $true
                    }
                    Write-Warning "Clearing saved Wi-Fi baseline for '$wifiName' ($wifiKey) was declined; kept saved baseline in '$stateFile' for retry."
                }
            } elseif ($wifiVerifyFailed) {
                $revertFailed = $true
                Write-Warning "One or more Wi-Fi driver properties on '$wifiName' were unavailable or did not match saved baseline values after write; kept saved baseline in '$stateFile'."
            } elseif ($wifiDeclined -and $restartSucceeded) {
                if (-not $isWhatIf) {
                    $revertIncomplete = $true
                    $wifiDeclinedIncomplete = $true
                }
                Write-Warning "One or more Wi-Fi driver property restorations on '$wifiName' were declined; kept saved baseline in '$stateFile' for retry."
            } else {
                if (-not $isWhatIf) {
                    $revertIncomplete = $true
                    $wifiRestartIncomplete = $true
                }
                Write-Warning "Wi-Fi driver properties on '$wifiName' await adapter restart; kept saved baseline in '$stateFile'."
            }
        }
    }
    if (-not $isWhatIf -and $state.Count -eq 1 -and $state.ContainsKey("jumboReverted")) {
        $state.Remove("jumboReverted")
        Write-TuneState $state
    }
    $remFwKeys = if ($state.ContainsKey("firewall")) { Get-StateMapKeys $state["firewall"] } else { @() }
    $unreqFwKeys = @($remFwKeys | Where-Object { -not $Firewall -or $_ -ne $ruleName })
    $remJumboKeys = @(
        $(if ($state.ContainsKey("jumbo")) { Get-StateMapKeys $state["jumbo"] } else { @() }) +
        $(if ($state.ContainsKey("jumboNoop")) { Get-StateMapKeys $state["jumboNoop"] } else { @() })
    ) | Select-Object -Unique
    $reqJumboGuid = if ($Jumbo -ne "") { $jumboKey } else { "" }
    $unreqJumboKeys = @($remJumboKeys | Where-Object { $reqJumboGuid -eq "" -or $_ -ne $reqJumboGuid })
    $remWifiKeys = if ($state.ContainsKey("wifi")) { Get-StateMapKeys $state["wifi"] } else { @() }
    $reqWifiGuid = if ($Wifi) { $wifiKey } else { "" }
    $unreqWifiKeys = @($remWifiKeys | Where-Object { $reqWifiGuid -eq "" -or $_ -ne $reqWifiGuid })
    $unreqCategories = @()
    $unreqFlagHints = @()
    if ($unreqFwKeys.Count -gt 0) {
        $unreqCategories += "firewall"
        $unreqFlagHints += "-Firewall"
    }
    if ($unreqJumboKeys.Count -gt 0) {
        $unreqCategories += "jumbo"
        $unreqFlagHints += "-Jumbo <Adapter>"
    }
    if ($unreqWifiKeys.Count -gt 0) {
        $unreqCategories += "wifi"
        $unreqFlagHints += "-Wifi"
    }
    if ($unreqCategories.Count -gt 0) {
        Write-Warning "Unreverted $($unreqCategories -join '/') baseline(s) still remain in '$stateFile'; run with -Revert $($unreqFlagHints -join ' ') to roll them back completely."
    }
    $incompleteReasons = @()
    if ($tcpDeclinedIncomplete) {
        $incompleteReasons += "Windows TCP stack rollback was declined"
    }
    if ($firewallDeclinedIncomplete) {
        $incompleteReasons += "firewall rollback was declined"
    }
    if ($jumboDeclinedIncomplete) {
        $incompleteReasons += "*JumboPacket rollback was declined"
    }
    if ($wifiDeclinedIncomplete) {
        $incompleteReasons += "one or more Wi-Fi driver property restorations were declined"
    }
    if ($wifiRestartIncomplete) {
        $incompleteReasons += "Wi-Fi adapter restart is still pending (preserved pendingRevertRestart marker)"
    }
    $incompleteMsg = if ($incompleteReasons.Count -gt 0) {
        "Windows rollback is incomplete: $($incompleteReasons -join '; '); kept saved baseline in '$stateFile' for retry."
    } else {
        "Windows rollback is incomplete; kept saved baseline in '$stateFile' for retry."
    }
    if ($jumboMissingMsg) {
        if ($revertFailed) {
            Write-Error "Failed to verify rollback of one or more Windows settings; kept saved baselines in '$stateFile'."
        }
        if ($revertIncomplete) {
            Write-Error $incompleteMsg
        }
        Write-Error $jumboMissingMsg
        exit 1
    }
    if ($revertFailed) {
        Write-Error "Failed to verify rollback of one or more Windows settings; kept saved baselines in '$stateFile'."
        exit 1
    }
    if ($revertIncomplete) {
        Write-Error $incompleteMsg
        exit 1
    }
    Write-Host "Reverted requested Windows settings."
    exit 0
}

$state = Read-TuneState
$hasIndependentOps = $Firewall -or ($Jumbo -ne "") -or $Wifi
$persistedTcp = @{}
if ($state.ContainsKey("tcp") -and $state["tcp"]) {
    foreach ($p in $state["tcp"].PSObject.Properties) {
        if ($null -ne $p.Value -and "$($p.Value)" -ne "") {
            $persistedTcp[$p.Name] = [string]$p.Value
        }
    }
}
$tcpBaseline = @{}
foreach ($k in $persistedTcp.Keys) {
    $tcpBaseline[$k] = $persistedTcp[$k]
}
$needTcpCapture = (-not $tcpBaseline.ContainsKey("autotuning")) -or (-not $tcpBaseline.ContainsKey("timestamps")) -or (-not $tcpBaseline.ContainsKey("heuristics"))
if ($needTcpCapture) {
    try {
        $capturedTcp = Get-CurrentTcpGlobals
        foreach ($k in @("autotuning", "timestamps", "heuristics")) {
            if (-not $tcpBaseline.ContainsKey($k) -and $capturedTcp.ContainsKey($k) -and $capturedTcp[$k]) {
                $tcpBaseline[$k] = $capturedTcp[$k]
            }
        }
    } catch {
        if ($tcpBaseline.Count -eq 0 -and -not $hasIndependentOps) {
            throw
        }
        Write-Warning "Skipping uncaptured Windows TCP global settings because current TCP globals could not be captured: $($_.Exception.Message)"
    }
}
$tcpActions = @()
if ($tcpBaseline.ContainsKey("timestamps")) { $tcpActions += "timestamps=enabled" }
if ($tcpBaseline.ContainsKey("autotuning")) { $tcpActions += "autotuning=normal" }
if ($tcpBaseline.ContainsKey("heuristics")) { $tcpActions += "heuristics=disabled" }
if (-not $tcpBaseline.ContainsKey("timestamps") -and $tcpActions.Count -gt 0) {
    Write-Warning "Skipping RFC 1323 timestamps tuning because current global timestamps mode could not be captured via netsh (e.g. localized netsh output); applying remaining independent TCP settings."
}
if (-not $tcpBaseline.ContainsKey("autotuning") -and $tcpActions.Count -gt 0) {
    Write-Warning "Skipping Receive Window Auto-Tuning Level tuning because current global autotuning level could not be captured via netsh (e.g. localized netsh output); applying remaining independent TCP settings."
}
if ($tcpActions.Count -gt 0 -and $PSCmdlet.ShouldProcess("Windows TCP stack", "Apply $($tcpActions -join ', ')")) {
    # Persist each individual TCP baseline key immediately before its own netsh write so an
    # earlier netsh failure never records untouched TCP settings for -Revert to overwrite.
    if ($tcpBaseline.ContainsKey("timestamps")) {
        if (-not $persistedTcp.ContainsKey("timestamps")) {
            $persistedTcp["timestamps"] = $tcpBaseline["timestamps"]
            $state["tcp"] = $persistedTcp
            Write-TuneState $state
        }
        Invoke-Netsh @("int", "tcp", "set", "global", "timestamps=enabled")
    }
    if ($tcpBaseline.ContainsKey("autotuning")) {
        if (-not $persistedTcp.ContainsKey("autotuning")) {
            $persistedTcp["autotuning"] = $tcpBaseline["autotuning"]
            $state["tcp"] = $persistedTcp
            Write-TuneState $state
        }
        Invoke-Netsh @("int", "tcp", "set", "global", "autotuninglevel=normal")
    }
    if ($tcpBaseline.ContainsKey("heuristics")) {
        if (-not $persistedTcp.ContainsKey("heuristics")) {
            $persistedTcp["heuristics"] = $tcpBaseline["heuristics"]
            $state["tcp"] = $persistedTcp
            Write-TuneState $state
        }
        Invoke-Netsh @("int", "tcp", "set", "heuristics", "disabled")
    }
    Write-Host "Applied Windows TCP globals ($($tcpActions -join ', '))."
} elseif ($tcpActions.Count -eq 0 -and -not $hasIndependentOps) {
    throw "Unable to capture any Windows TCP global baseline before tuning."
}

if ($Firewall) {
    $fwMap = @{}
    if ($state.ContainsKey("firewall") -and $state["firewall"]) {
        foreach ($p in $state["firewall"].PSObject.Properties) {
            $fwMap[$p.Name] = $p.Value
        }
    }
    $existing = Get-ExistingFirewallRule $ruleName
    if (-not $existing) {
        if ($PSCmdlet.ShouldProcess($ruleName, "Create inbound LocalSubnet TCP/$Port rule")) {
            $ownerToken = [System.Guid]::NewGuid().ToString("N")
            $ruleDesc = "CrushGrid LAN TCP/$Port rule [crushgrid-owner=$ownerToken]"
            # Persist a pending creation record tied to `$ownerToken` BEFORE adding the rule so an
            # interruption between New-NetFirewallRule and state finalization remains recoverable.
            $fwMap[$ruleName] = @{
                createdByScript = $false
                pendingCreate = $true
                ownerToken = $ownerToken
                port = $Port
            }
            $state["firewall"] = $fwMap
            Write-TuneState $state
            $createdRule = $null
            try {
                $createdRule = New-NetFirewallRule -Name $ruleName -DisplayName "squiz-archive LAN (TCP $Port)" -Description $ruleDesc -Direction Inbound -Protocol TCP -LocalPort $Port -RemoteAddress LocalSubnet -Action Allow -Confirm:$false
            } catch {
                $createErr = $_
                $confirmedAbsent = $false
                try {
                    if (-not (Get-ExistingFirewallRule $ruleName)) {
                        $confirmedAbsent = $true
                    }
                } catch {
                    $confirmedAbsent = $false
                }
                if ($confirmedAbsent) {
                    $fwMap.Remove($ruleName)
                    if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                    try { Write-TuneState $state } catch {}
                }
                throw $createErr
            }
            $createdInstId = if ($createdRule -and $createdRule.PSObject.Properties["InstanceID"] -and $null -ne $createdRule.InstanceID) { [string]$createdRule.InstanceID } else { $ruleName }
            try {
                $fwMap[$ruleName] = @{
                    createdByScript = $true
                    pendingCreate = $false
                    ownerToken = $ownerToken
                    instanceId = $createdInstId
                    port = $Port
                }
                $state["firewall"] = $fwMap
                Write-TuneState $state
            } catch {
                $persistErr = $_
                $confirmedRemovedOrAbsent = $false
                try {
                    $liveRule = Get-ExistingFirewallRule $ruleName
                    if (-not $liveRule) {
                        $confirmedRemovedOrAbsent = $true
                    } elseif (Test-FirewallRuleMatchesToken $liveRule "owner" $ownerToken $createdInstId) {
                        Remove-NetFirewallRule -Name $ruleName -Confirm:$false -ErrorAction Stop
                        if (-not (Get-ExistingFirewallRule $ruleName)) {
                            $confirmedRemovedOrAbsent = $true
                        }
                    }
                } catch {
                    $confirmedRemovedOrAbsent = $false
                }
                if ($confirmedRemovedOrAbsent) {
                    $fwMap.Remove($ruleName)
                    if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                    try { Write-TuneState $state } catch {}
                } else {
                    Write-Warning "Failed finalizing firewall state for '$ruleName' and could not confirm rule removal; retaining pending ownership token in '$stateFile' for -Revert."
                }
                throw $persistErr
            }
            Write-Host "Created Windows Firewall inbound rule '$ruleName' (LocalSubnet -> TCP/$Port)."
        }
    } else {
        $fwEntry = if ($fwMap.ContainsKey($ruleName)) { $fwMap[$ruleName] } else { $null }
        $savedToken = if ($fwEntry -and $fwEntry.PSObject.Properties["ownerToken"] -and $null -ne $fwEntry.ownerToken) { [string]$fwEntry.ownerToken } else { "" }
        $savedInstId = if ($fwEntry -and $fwEntry.PSObject.Properties["instanceId"] -and $null -ne $fwEntry.instanceId) { [string]$fwEntry.instanceId } else { "" }
        $hasCreatedFlag = [bool]($fwEntry -and $fwEntry.PSObject.Properties["createdByScript"] -and $fwEntry.createdByScript)
        $hasPendingCreate = [bool]($fwEntry -and $fwEntry.PSObject.Properties["pendingCreate"] -and $fwEntry.pendingCreate)
        $isScriptOwned = $false
        if ($hasCreatedFlag -and (Test-FirewallRuleMatchesToken $existing "owner" $savedToken $savedInstId)) {
            $isScriptOwned = $true
        } elseif ($hasPendingCreate -and (Test-FirewallRuleMatchesToken $existing "owner" $savedToken)) {
            $isScriptOwned = $true
            if (-not $isWhatIf) {
                $recoveredInstId = if ($existing.PSObject.Properties["InstanceID"] -and $null -ne $existing.InstanceID) { [string]$existing.InstanceID } else { $ruleName }
                $fwMap[$ruleName] = @{
                    createdByScript = $true
                    pendingCreate = $false
                    ownerToken = $savedToken
                    instanceId = $recoveredInstId
                    port = $Port
                }
                $state["firewall"] = $fwMap
                Write-TuneState $state
            }
        } elseif ($fwEntry -and ($hasCreatedFlag -or $hasPendingCreate)) {
            # Existing rule no longer carries our creation token (replaced by an administrator);
            # drop the stale script-ownership record so it is treated as a pre-existing admin rule.
            if (-not $isWhatIf) {
                $fwMap.Remove($ruleName)
                if ($fwMap.Count -eq 0) { $state.Remove("firewall") } else { $state["firewall"] = $fwMap }
                Write-TuneState $state
            }
        }
        $scopeMatches = Test-FirewallRuleScopePermitsCrushGrid $existing $Port
        $isEnabled = ([string]$existing.Enabled -eq "True")
        if (-not $scopeMatches) {
            if (-not $isScriptOwned) {
                throw "Refusing to modify pre-existing Windows Firewall rule '$ruleName': its policy or application/interface/security restrictions do not permit the CrushGrid listener on Inbound Allow TCP/$Port from LocalSubnet and it was not created by tune-windows.ps1 (original restrictions cannot be restored on rollback). Remove or rename '$ruleName', or use a different -Port."
            }
            if ($PSCmdlet.ShouldProcess($ruleName, "Reconcile script-created firewall rule scope to Inbound LocalSubnet TCP/$Port and enable")) {
                Set-NetFirewallRule -Name $ruleName -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port -RemotePort Any -LocalAddress Any -RemoteAddress LocalSubnet -Program Any -Package Any -Service Any -Profile Any -InterfaceAlias Any -InterfaceType Any -Authentication NotRequired -Enabled True -Confirm:$false
                $repairedRule = Get-ExistingFirewallRule $ruleName
                if (-not $repairedRule -or -not (Test-FirewallRuleScopePermitsCrushGrid $repairedRule $Port) -or ([string]$repairedRule.Enabled -ne "True")) {
                    throw "Failed to verify repaired scope/enabled state on script-created firewall rule '$ruleName' after Set-NetFirewallRule."
                }
                Write-Host "Reconciled script-created firewall rule '$ruleName' to Inbound LocalSubnet TCP/$Port and enabled it."
            }
        } elseif (-not $isEnabled) {
            if ($PSCmdlet.ShouldProcess($ruleName, "Enable existing firewall rule")) {
                if ($isScriptOwned) {
                    Enable-NetFirewallRule -Name $ruleName -Confirm:$false
                } else {
                    $enableToken = [System.Guid]::NewGuid().ToString("N")
                    $origDesc = if ($existing.PSObject.Properties["Description"] -and $null -ne $existing.Description) { [string]$existing.Description } else { "" }
                    $taggedDesc = if ([string]::IsNullOrEmpty($origDesc)) { "[crushgrid-managed-enable=$enableToken]" } else { "$origDesc [crushgrid-managed-enable=$enableToken]" }
                    $instId = if ($existing.PSObject.Properties["InstanceID"] -and $null -ne $existing.InstanceID) { [string]$existing.InstanceID } else { $ruleName }
                    $fwMap[$ruleName] = @{
                        createdByScript = $false
                        prevEnabled = "False"
                        prevDescription = $origDesc
                        ownerToken = $enableToken
                        instanceId = $instId
                        port = $Port
                    }
                    $state["firewall"] = $fwMap
                    Write-TuneState $state
                    Set-NetFirewallRule -Name $ruleName -Description $taggedDesc -Enabled True -Confirm:$false
                }
                Write-Host "Enabled existing firewall rule '$ruleName' (LocalSubnet -> TCP/$Port)."
            }
        } else {
            Write-Host "Firewall rule '$ruleName' already exists with LocalSubnet scope and is enabled (unchanged)."
        }
    }
}

if ($Jumbo -ne "") {
    $jumboInfo = Get-SingleNetAdapter $Jumbo
    $jumboName = $jumboInfo.Name
    $jumboKey = $jumboInfo.Guid
    $prop = Get-VerifiedNetAdapterAdvancedProperty -ExpectedGuid $jumboKey -RegistryKeyword "*JumboPacket"
    $maxVal = $null
    if ($null -ne $prop.ValidRegistryValues -and @($prop.ValidRegistryValues).Count -gt 0) {
        $maxVal = ($prop.ValidRegistryValues | ForEach-Object { [int]$_ } | Measure-Object -Maximum).Maximum
    } elseif ($null -ne $prop.NumericParameterMaxValue -and "$($prop.NumericParameterMaxValue)" -ne "") {
        $maxVal = [int]$prop.NumericParameterMaxValue
    }
    if (-not $maxVal -or $maxVal -le 1514) {
        throw "Adapter '$jumboName' does not advertise jumbo frame values above 1514."
    }
    $curJumboRaw = $prop.RegistryValue | Select-Object -First 1
    if ($null -eq $curJumboRaw -or "$curJumboRaw" -eq "") {
        throw "Unable to read current *JumboPacket value on adapter '$jumboName'."
    }
    $curJumbo = [int]$curJumboRaw
    if ($curJumbo -eq $maxVal) {
        if (-not $isWhatIf) {
            $jumboMap = @{}
            if ($state.ContainsKey("jumbo") -and $state["jumbo"]) {
                foreach ($p in $state["jumbo"].PSObject.Properties) {
                    $jumboMap[$p.Name] = $p.Value
                }
            }
            if (-not $jumboMap.ContainsKey($jumboKey)) {
                $jumboNoopMap = @{}
                if ($state.ContainsKey("jumboNoop") -and $state["jumboNoop"]) {
                    foreach ($p in $state["jumboNoop"].PSObject.Properties) {
                        $jumboNoopMap[$p.Name] = [bool]$p.Value
                    }
                }
                $jumboNoopMap[$jumboKey] = $true
                $state["jumboNoop"] = $jumboNoopMap
                if ($state.ContainsKey("jumboReverted") -and $state["jumboReverted"]) {
                    $jrMap = @{}
                    foreach ($p in $state["jumboReverted"].PSObject.Properties) {
                        if ($p.Name -ne $jumboKey) { $jrMap[$p.Name] = [bool]$p.Value }
                    }
                    if ($jrMap.Count -eq 0) { $state.Remove("jumboReverted") } else { $state["jumboReverted"] = $jrMap }
                }
                Write-TuneState $state
            }
        }
        Write-Host "*JumboPacket on '$jumboName' is already $maxVal (unchanged)."
    } elseif ($PSCmdlet.ShouldProcess($jumboName, "Set *JumboPacket to $maxVal")) {
        Assert-AdvancedPropAndAdapterGuid $prop $jumboKey "*JumboPacket"
        $jumboMap = @{}
        if ($state.ContainsKey("jumbo") -and $state["jumbo"]) {
            foreach ($p in $state["jumbo"].PSObject.Properties) {
                $jumboMap[$p.Name] = $p.Value
            }
        }
        if (-not $jumboMap.ContainsKey($jumboKey)) {
            $jumboMap[$jumboKey] = $curJumbo
            $state["jumbo"] = $jumboMap
            if ($state.ContainsKey("jumboNoop") -and $state["jumboNoop"]) {
                $jnMap = @{}
                foreach ($p in $state["jumboNoop"].PSObject.Properties) {
                    if ($p.Name -ne $jumboKey) { $jnMap[$p.Name] = [bool]$p.Value }
                }
                if ($jnMap.Count -eq 0) { $state.Remove("jumboNoop") } else { $state["jumboNoop"] = $jnMap }
            }
            if ($state.ContainsKey("jumboReverted") -and $state["jumboReverted"]) {
                $jrMap = @{}
                foreach ($p in $state["jumboReverted"].PSObject.Properties) {
                    if ($p.Name -ne $jumboKey) { $jrMap[$p.Name] = [bool]$p.Value }
                }
                if ($jrMap.Count -eq 0) { $state.Remove("jumboReverted") } else { $state["jumboReverted"] = $jrMap }
            }
            Write-TuneState $state
        }
        Set-NetAdapterAdvancedProperty -InputObject $prop -RegistryValue $maxVal -Confirm:$false
        Write-Host "Set *JumboPacket=$maxVal on '$jumboName' (ensure switch and peers match)."
    }
}

$applyIncomplete = $false
$wifiApplyRestartIncomplete = $false
if ($Wifi) {
    $wifiInfo = Get-SingleNetAdapter $WifiAdapter
    $wifiName = $wifiInfo.Name
    $wifiKey = $wifiInfo.Guid
    $wifiMap = @{}
    if ($state.ContainsKey("wifi") -and $state["wifi"]) {
        foreach ($p in $state["wifi"].PSObject.Properties) {
            $wifiMap[$p.Name] = $p.Value
        }
    }
    $wifiEntry = @{}
    if ($wifiMap.ContainsKey($wifiKey) -and $wifiMap[$wifiKey]) {
        foreach ($p in $wifiMap[$wifiKey].PSObject.Properties) {
            $wifiEntry[$p.Name] = $p.Value
        }
    }
    $pendingRestart = [bool]($wifiEntry.ContainsKey("pendingRestart") -and $wifiEntry["pendingRestart"])
    $changed = $false
    $savePendingWifi = {
        $wifiEntry["pendingRestart"] = $true
        $wifiMap[$wifiKey] = $wifiEntry
        $state["wifi"] = $wifiMap
        Write-TuneState $state
    }
    $tb = Get-VerifiedNetAdapterAdvancedProperty -ExpectedGuid $wifiKey -RegistryKeyword "ThroughputBoosterEnabled" -Optional
    if ($tb) {
        $tbCur = [int]($tb.RegistryValue | Select-Object -First 1)
        if ($tbCur -ne 1 -and $PSCmdlet.ShouldProcess($wifiName, "Set ThroughputBoosterEnabled=1")) {
            Assert-AdvancedPropAndAdapterGuid $tb $wifiKey "ThroughputBoosterEnabled"
            if (-not $wifiEntry.ContainsKey("throughputBooster")) {
                $wifiEntry["throughputBooster"] = $tbCur
            }
            & $savePendingWifi
            Set-NetAdapterAdvancedProperty -InputObject $tb -RegistryValue 1 -NoRestart -Confirm:$false
            $changed = $true
        }
    }
    $mimo = Get-VerifiedNetAdapterAdvancedProperty -ExpectedGuid $wifiKey -RegistryKeyword "MIMOPowerSaveMode" -Optional
    if ($mimo) {
        $mimoRaw = $mimo.RegistryValue | Select-Object -First 1
        $mimoValidVals = if ($null -ne $mimo.ValidRegistryValues) {
            @($mimo.ValidRegistryValues | Where-Object { $null -ne $_ -and "$_" -match '^\d+$' } | ForEach-Object { [int]$_ })
        } else {
            @()
        }
        $noSmpsVal = if ($mimoValidVals.Count -gt 0) {
            ($mimoValidVals | Measure-Object -Maximum).Maximum
        } else {
            $null
        }
        if ($null -ne $mimoRaw -and "$mimoRaw" -match '^\d+$' -and $null -ne $noSmpsVal -and $noSmpsVal -gt 0) {
            $mimoCur = [int]$mimoRaw
            if ($mimoCur -ne $noSmpsVal -and $PSCmdlet.ShouldProcess($wifiName, "Set MIMOPowerSaveMode=$noSmpsVal")) {
                Assert-AdvancedPropAndAdapterGuid $mimo $wifiKey "MIMOPowerSaveMode"
                if (-not $wifiEntry.ContainsKey("mimoPowerSave")) {
                    $wifiEntry["mimoPowerSave"] = $mimoCur
                }
                & $savePendingWifi
                Set-NetAdapterAdvancedProperty -InputObject $mimo -RegistryValue $noSmpsVal -NoRestart -Confirm:$false
                $changed = $true
            }
        }
    }
    $anyWifiPropFound = [bool]($tb -or $mimo)
    if ($changed -or $pendingRestart) {
        if ($PSCmdlet.ShouldProcess($wifiName, "Restart adapter (drops active network connections briefly)")) {
            $liveWifiAdapter = Get-NetAdapterByGuid $wifiKey
            & $savePendingWifi
            Restart-NetAdapter -InputObject $liveWifiAdapter -Confirm:$false
            $wifiEntry["pendingRestart"] = $false
            $wifiMap[$wifiKey] = $wifiEntry
            $state["wifi"] = $wifiMap
            Write-TuneState $state
            Write-Host "Restarted '$wifiName' with updated Wi-Fi driver settings."
        } else {
            if (-not $isWhatIf) {
                & $savePendingWifi
                $applyIncomplete = $true
                $wifiApplyRestartIncomplete = $true
            }
            Write-Warning "Wi-Fi driver properties on '$wifiName' await adapter restart; kept pendingRestart in '$stateFile' for retry."
        }
    } elseif (-not $anyWifiPropFound) {
        Write-Host "Neither ThroughputBoosterEnabled nor MIMOPowerSaveMode is available on '$wifiName' (no Wi-Fi settings changed)."
    } else {
        Write-Host "Wi-Fi driver settings on '$wifiName' already match target values (no restart needed)."
    }
}

Invoke-NetshStatus -Arguments @("int", "tcp", "show", "global")
if ($applyIncomplete) {
    $applyIncompleteMsg = if ($wifiApplyRestartIncomplete) {
        "Windows tuning apply is incomplete: Wi-Fi adapter restart is still pending (preserved pendingRestart marker in '$stateFile' for retry)."
    } else {
        "Windows tuning apply is incomplete; kept pending state in '$stateFile' for retry."
    }
    Write-Error $applyIncompleteMsg
    exit 1
}
} finally {
    if ($null -ne $lockStream) {
        try {
            $lockStream.Close()
        } catch {
        }
        $lockStream.Dispose()
    }
}
