# Group Policy Manager Module

## What It Does

The Group Policy Manager module (`AD-PowerAdmin_GPOMgr`) provides centralized Group Policy Object
management for the AD-PowerAdmin framework. It serves two roles simultaneously:

1. **Interactive tool** -- administrators can back up, restore, create, search, configure, link,
   audit, and delete GPOs directly from the AD-PowerAdmin menu without opening the Group Policy
   Management Console.
2. **Shared service API** -- other AD-PowerAdmin modules call this module's functions when they
   need to deploy or manage GPO-based enforcement, rather than each implementing its own GPO logic.

The module is intentionally neutral. It enforces no naming conventions, defines no security standards, and makes no decisions about what a GPO should contain. Those decisions belong to the modules that use this infrastructure.

This module exposes **no interactive menu entries**. It is a code library, not a user-facing tool. All functions are called programmatically by other modules.

---

## Why This Was Built

Multiple AD-PowerAdmin security features require Group Policy as their enforcement mechanism. Without a shared module, each feature would implement its own GPO creation, configuration, linking, and lifecycle management. That approach leads to:

- **Redundant code** across modules with no shared maintenance path.
- **No conflict detection** -- two modules could independently create GPOs that enforce the same registry key on overlapping OUs, resulting in undefined policy precedence.
- **Inconsistent behavior** -- error handling, idempotency checks, and report generation would vary per module.

The GPO Manager module solves these problems by centralizing GPO mechanics into a single tested implementation. Any AD-PowerAdmin module that needs a GPO calls `Install-ADPAGPOBaseline` instead of reimplementing the plumbing.

---

## Configuration Conflict Detection

Before creating a new GPO to enforce a registry-backed setting, a module should check whether any existing GPO in the domain already covers the same key and value. Deploying a second GPO for the same setting creates ambiguity: the effective policy depends on GPO link order and enforcement flags, and an administrator looking at GPRESULT output may not realize two GPOs are competing.

`Search-ADPAGPOSetting` solves this. It scans all GPOs in the domain and returns every GPO whose XML report contains a matching registry key or value.

Example -- checking whether any GPO already enforces SMB signing before deploying one:

```powershell
$Existing = Search-ADPAGPOSetting `
    -Key "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters" `
    -ValueName "RequireSecuritySignature" `
    -ExpectedValue 1

if ($Existing.Count -gt 0) {
    Write-Host "SMB signing is already enforced by: $($Existing.GpoName -join ', ')"
} else {
    # Safe to deploy a new GPO
    Install-ADPAGPOBaseline -GpoDefinition $SmbSigningDefinition
}
```

Note: scanning all GPOs involves generating an XML report per GPO and can be slow on domains with many policies. The function displays a progress warning before starting.

---

## Declarative GPO Definition Model

`Install-ADPAGPOBaseline` and `Remove-ADPAGPOBaseline` accept a `$GpoDefinition` hashtable that fully describes the desired GPO state. This is the API contract that consuming modules must follow.

### Schema

```powershell
$GpoDefinition = @{
    Name             = [string]          # Required. Display name for the GPO.
    Description      = [string]          # Optional. GPO comment field.
    Links            = [string[]]        # Optional. OU or domain DNs to link the GPO to.
    Permissions      = [hashtable[]]     # Optional. Security filtering entries.
    RegistrySettings = [hashtable[]]     # Optional. Registry-backed policy values to apply.
}
```

Each entry in `Permissions`:

```powershell
@{
    TargetName      = [string]   # User, computer, or group name.
    TargetType      = [string]   # "User", "Computer", or "Group".
    PermissionLevel = [string]   # "GpoRead", "GpoApply", "GpoEdit",
                                 # "GpoEditDeleteModifySecurity", or "None".
}
```

Each entry in `RegistrySettings`:

```powershell
@{
    Key       = [string]   # Full registry path, e.g. "HKLM\Software\Policies\..."
    ValueName = [string]   # Registry value name.
    Type      = [string]   # "String", "ExpandString", "Binary", "DWord",
                           #  "MultiString", or "QWord".
    Value     = [object]   # Value to write.
}
```

### Complete Example

The following shows how a hypothetical SMB-signing enforcement module would deploy its GPO:

```powershell
$SmbSigningDef = @{
    Name        = "CorpSec-SMB-Signing-Servers"
    Description = "Enforces SMB signing on all servers. Deployed by AD-PowerAdmin."
    Links       = @(
        "OU=Servers,DC=corp,DC=local"
    )
    Permissions = @(
        @{ TargetName = "Domain Computers"; TargetType = "Group"; PermissionLevel = "GpoApply" }
    )
    RegistrySettings = @(
        @{
            Key       = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"
            ValueName = "RequireSecuritySignature"
            Type      = "DWord"
            Value     = 1
        },
        @{
            Key       = "HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters"
            ValueName = "RequireSecuritySignature"
            Type      = "DWord"
            Value     = 1
        }
    )
}

$Result = Install-ADPAGPOBaseline -GpoDefinition $SmbSigningDef
if ($Result.Status -eq 'Success') {
    Write-Host "GPO deployed successfully."
}
```

The operation is idempotent. Running it a second time returns the existing GPO and re-applies settings and links without creating duplicates.

---

## Backup and Restore

### Manual Backup

Two functions support on-demand GPO backup:

- `Backup-ADPAGPO` -- backs up a single named GPO.
- `Backup-AllADPAGPOs` -- backs up every GPO in the domain in one call.

Backups are stored under `$global:ReportsPath\GPOBackups\`. Each backup is placed in a
GUID-named subfolder containing the full GPO content and a `bkupInfo.xml` manifest.

### Listing Backups

`Get-ADPAGPOBackupList` enumerates the backup directory, parses each `bkupInfo.xml`, and returns
a sorted list of backup objects with GPO name, timestamp, backup ID, and path. Use this to audit
available restore points or to feed the backup ID to a restore call.

### Manual Restore

`Restore-ADPAGPOBackup` presents an interactive numbered list of available backups (using
`Show-Menu` from the Utils module) and requires explicit `YES` confirmation before overwriting
the current GPO settings. A specific backup can also be selected non-interactively by passing
`-BackupId`.

### Automatic Pre-Modification Backup

`Invoke-ADPAGPOModification` is the safe wrapper for modifying any existing GPO. Its contract:

1. Verify the GPO exists -- fail immediately if not found.
2. Call `Backup-ADPAGPO`. If the backup fails, **abort and return failure**. The modification
   is never applied after a failed backup.
3. Apply the supplied registry settings via `Set-ADPAGPORegistrySetting`.
4. Return a structured result that includes the backup ID and path for auditability.

Any AD-PowerAdmin module that needs to modify an existing GPO must use `Invoke-ADPAGPOModification`
rather than calling `Set-ADPAGPORegistrySetting` directly. For new GPOs (no prior state to
preserve), create with `New-ADPAGPO` then configure with `Set-ADPAGPORegistrySetting` directly.

### OU and Domain Selection

OU and domain root navigation for GPO link targeting is provided by `Get-AdOuSearch` in the
`AD-PowerAdmin_Utils` module. This function already covers the full hierarchical browser use case
and is shared across all modules that need OU selection -- no GPO-specific wrapper is needed.

---

## Public API Reference

The following functions are intended for use by other AD-PowerAdmin modules.

| Function | Purpose | Key Parameters |
|---|---|---|
| `Find-GPO` | Check whether a named GPO exists | `-Name`, `-Pattern` |
| `Test-GPO` | Validate a GPO's settings and links | `-Name`, `-RegistrySettings`, `-Links`, `-Quiet` |
| `Export-GPOReport` | Generate HTML/XML audit reports for a GPO | `-GpoName`, `-ReportType` |
| `Get-GPOBackupList` | List all available backups | *(none required)* |
| `Get-GPOAdvancedAuditPolicy` | Read Advanced Audit Policy subcategories from a GPO's audit.csv | `-GpoName` |
| `Search-GPOSetting` | Detect existing GPOs covering a registry setting | `-Key`, `-ValueName`, `-ExpectedValue` |
| `Search-GPOSecuritySetting` | Scan all GPO security templates for a list of Section + Key settings; returns exact and partial matches | `-Settings` (array of `@{Section;Key;ExpectedValue}`), `-Force` |
| `Search-GPOContent` | Generalized domain-wide GPO content scanner; searches Registry, SecurityTemplate, or AdvancedAuditPolicy content across all GPOs via a single function | `-ContentType`, type-specific params, `-Force` |
| `New-ADPAGPO` | Create a new GPO (idempotent) | `-Name`, `-Description`, `-Force`, `-WhatIf` |
| `Set-GPORegistrySetting` | Apply a registry-backed policy setting to a GPO | `-GpoName`, `-Key`, `-ValueName`, `-Type`, `-Value` |
| `Set-GPOPermission` | Configure security filtering on a GPO | `-GpoName`, `-TargetName`, `-TargetType`, `-PermissionLevel` |
| `Set-GPOSecuritySetting` | Write a security template key-value to a GPO's GptTmpl.inf | `-GpoName`, `-Section`, `-Key`, `-Value` |
| `Set-GPOAdvancedAuditPolicy` | Write Advanced Audit Policy subcategory settings to a GPO's audit.csv | `-GpoName`, `-AuditEntries` |
| `Add-GPOLink` | Link a GPO to an OU or domain root | `-GpoName`, `-Target`, `-LinkEnabled`, `-Enforced` |
| `Install-GPOBaseline` | Deploy a GPO from a declarative definition hashtable | `-GpoDefinition`, `-Force`, `-WhatIf` |
| `Backup-ADPAGPO` | Back up a single GPO | `-GpoName` |
| `Backup-AllGPOs` | Back up every GPO in the domain | *(none required)* |
| `Restore-GPOBackup` | Restore a GPO from backup | `-BackupId` (optional; interactive if omitted) |
| `Invoke-GPOModification` | Modify an existing GPO with automatic pre-change backup | `-GpoName`, `-RegistrySettings` |
| `Remove-GPORegistrySetting` | Remove a registry-backed policy setting from a GPO | `-GpoName`, `-Key`, `-ValueName` |
| `Remove-GPOLink` | Remove a GPO link from a target OU or domain | `-GpoName`, `-Target` |
| `Remove-ADPAGPO` | Delete a GPO with safe confirmation workflow | `-Name`, `-RemoveLinks`, `-ExportBeforeDelete` |
| `Remove-GPOBaseline` | Remove a GPO deployed from a definition hashtable | `-GpoDefinition`, `-RemoveLinks`, `-WhatIf` |

All functions return structured objects or booleans so callers can check results programmatically without parsing console output.

### v3.0 Name Change Reference

The following table maps old (pre-v3.0) function names to their current names. This is provided
for operators who have existing scripts or notes using the old names.

| Old Name (v2.0 and earlier) | New Name (v3.0+) | Reason |
|---|---|---|
| `Find-ADPAGPO` | `Find-GPO` | No native `Find-GPO` conflict |
| `Test-ADPAGPO` | `Test-GPO` | No native `Test-GPO` conflict |
| `Set-ADPAGPORegistrySetting` | `Set-GPORegistrySetting` | Native is `Set-GPRegistryValue` |
| `Remove-ADPAGPORegistrySetting` | `Remove-GPORegistrySetting` | Native is `Remove-GPRegistryValue` |
| `Add-ADPAGPOLink` | `Add-GPOLink` | Native is `New-GPLink` |
| `Remove-ADPAGPOLink` | `Remove-GPOLink` | Native is `Remove-GPLink` |
| `Set-ADPAGPOPermission` | `Set-GPOPermission` | Native is `Set-GPPermission` |
| `Export-ADPAGPOReport` | `Export-GPOReport` | Native is `Get-GPOReport` |
| `Install-ADPAGPOBaseline` | `Install-GPOBaseline` | No native conflict |
| `Remove-ADPAGPOBaseline` | `Remove-GPOBaseline` | No native conflict |
| `Search-ADPAGPOSetting` | `Search-GPOSetting` | No native conflict |
| `Backup-AllADPAGPOs` | `Backup-AllGPOs` | No native conflict |
| `Get-ADPAGPOBackupList` | `Get-GPOBackupList` | No native conflict |
| `Restore-ADPAGPOBackup` | `Restore-GPOBackup` | Native is `Restore-GPO` (different name) |
| `Invoke-ADPAGPOModification` | `Invoke-GPOModification` | No native conflict |
| `Search-ADPAGPOSecuritySetting` | `Search-GPOSecuritySetting` | No native conflict |
| `Set-ADPAGPOSecuritySetting` | `Set-GPOSecuritySetting` | No native conflict |
| `Set-ADPAGPOAdvancedAuditPolicy` | `Set-GPOAdvancedAuditPolicy` | No native conflict |
| `Get-ADPAGPOAdvancedAuditPolicy` | `Get-GPOAdvancedAuditPolicy` | No native conflict |

Three names were retained with ADPA because removing it would produce an exact match with a
native GroupPolicy module cmdlet: `New-ADPAGPO` (`New-GPO`), `Remove-ADPAGPO` (`Remove-GPO`),
`Backup-ADPAGPO` (`Backup-GPO`).

---

## Important Limitations

This module handles **registry-backed Administrative Template settings** and **security template settings** (GptTmpl.inf). Registry settings are written via `Set-GPRegistryValue`; security template settings are written directly to the GPO's SYSVOL GptTmpl.inf and require SYSVOL write access.

The following GPO areas are **not supported** by this module and require specialized handling outside its scope:

- User Rights Assignment
- Restricted Groups
- Windows Firewall with Advanced Security
- AppLocker and Software Restriction Policies
- Group Policy Preferences (XML-backed: drive maps, scheduled tasks, services, local users)
- Startup, shutdown, logon, and logoff scripts (require SYSVOL file operations)
- Certificate Services and PKI policies

If a future module requires any of these areas, it must implement the relevant SYSVOL file operations directly. Those operations should not be added to this module unless there is a clear case for sharing them across multiple modules.

---

## RSAT Prerequisite

This module requires **RSAT Group Policy Management Tools**. These tools ship the `GroupPolicy` PowerShell module (`Get-GPO`, `New-GPO`, `Set-GPRegistryValue`, etc.).

The module does not declare `#Requires -Modules GroupPolicy` in order to avoid failing the entire AD-PowerAdmin module load on machines where RSAT is not installed. Instead, every function calls an internal pre-flight check at startup. If the GroupPolicy module is absent, the function writes a `[FAIL]` message with installation instructions and returns without throwing.

**To install RSAT Group Policy Management Tools:**

On Windows Server:
```powershell
Install-WindowsFeature -Name GPMC
```

On Windows 10 / 11:
```powershell
Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0
```

Verify installation:
```powershell
Get-WindowsCapability -Name RSAT.GroupPolicy.Management.Tools* -Online
```

---

## Framework Integration

**Module location:**
```
Modules/
  AD-PowerAdmin_GPOMgr.psm1
  AD-PowerAdmin_GPOMgr.psd1
```

**Menu entry:** `GPOMgr` in `$global:Menu`, pointing to the `GPOMgrMenu` submenu.

**Submenu:** `GPOMgrMenu` in `$global:SubMenus`. Contains: Backup All GPOs, Backup a GPO,
List GPO Backups, Restore a GPO.

**Unattended jobs:** None. This module registers no scheduled operations.

**Settings variables:** None. This module adds nothing to `AD-PowerAdmin_settings.ps1`. All inputs are provided by callers at call time.

**Channel:** Production. Module version: 3.0. Promoted from Beta after completing pre-production review: naming reform, verb-group reorder, Utils migration, and dependency framework integration. Validated on production domain infrastructure via Honeypot, AuditPolicy, and BestPracticesDeployer integration.
