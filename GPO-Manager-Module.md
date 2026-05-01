# Group Policy Manager Module

## What It Does

The Group Policy Manager module (`AD-PowerAdmin_GPOMgr`) provides centralized Group Policy Object management for the AD-PowerAdmin framework. It serves two roles simultaneously:

1. **Interactive tool** -- administrators can create, search, configure, link, audit, and delete GPOs directly from the AD-PowerAdmin menu without opening the Group Policy Management Console.
2. **Shared service API** -- other AD-PowerAdmin modules call this module's functions when they need to deploy or manage GPO-based enforcement, rather than each implementing its own GPO logic.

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

## Public API Reference

The following functions are intended for use by other AD-PowerAdmin modules.

| Function | Purpose | Key Parameters |
|---|---|---|
| `Install-ADPAGPOBaseline` | Deploy a GPO from a definition hashtable | `-GpoDefinition`, `-Force`, `-WhatIf` |
| `Remove-ADPAGPOBaseline` | Remove a GPO deployed from a definition | `-GpoDefinition`, `-RemoveLinks`, `-WhatIf` |
| `Find-ADPAGPO` | Check whether a named GPO exists | `-Name`, `-Pattern` |
| `Test-ADPAGPO` | Validate a GPO's settings and links | `-Name`, `-RegistrySettings`, `-Links`, `-Quiet` |
| `Search-ADPAGPOSetting` | Detect existing GPOs covering a registry setting | `-Key`, `-ValueName`, `-ExpectedValue` |

All functions return structured objects or booleans so callers can check results programmatically without parsing console output.

---

## Important Limitations

This module handles **registry-backed Administrative Template settings only**. These are the settings written through `Set-GPRegistryValue` that map directly to `HKLM\Software\Policies\...` or similar registry paths.

The following GPO areas are **not supported** by this module and require specialized handling outside its scope:

- Security Options (`GptTmpl.inf` -- account policies, audit policies, security options)
- User Rights Assignment
- Restricted Groups
- Windows Firewall with Advanced Security
- AppLocker and Software Restriction Policies
- Advanced Audit Policy (requires separate AUDITPOL configuration)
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

**Menu entries:** None. This module registers no interactive menu items.

**Unattended jobs:** None. This module registers no scheduled operations.

**Settings variables:** None. This module adds nothing to `AD-PowerAdmin_settings.ps1`. All inputs are provided by callers at call time.

**Channel:** Beta. Validated on production domain infrastructure via Honeypot module integration; no known issues.
