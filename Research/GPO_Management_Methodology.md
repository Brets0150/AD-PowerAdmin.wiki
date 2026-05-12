# PowerShell Group Policy Object Management Methodology

## Purpose

This document provides concise research and implementation guidance for building PowerShell scripts that can audit, create, search, modify, link, unlink, and delete Group Policy Objects (GPOs) and their configurations in an Active Directory environment.

The intended use is to inform an AI or developer building PowerShell-based automation modules for enterprise GPO management.

---

## Core Objective

Build script-native GPO management capabilities using PowerShell instead of manually creating GPOs through the Group Policy Management Console or importing exported GPO backups.

The PowerShell scripts should support:

- Searching for existing GPOs
- Creating new GPOs
- Applying registry-backed policy settings
- Linking GPOs to OUs, domains, or sites
- Auditing existing GPO configuration
- Removing GPO links
- Deleting GPOs when explicitly requested
- Producing validation and reporting output

---

## Required PowerShell Modules

Primary modules:

```powershell
Import-Module GroupPolicy
Import-Module ActiveDirectory
```

Required tools:

- RSAT Group Policy Management Tools
- Active Directory PowerShell module
- Domain permissions to create, edit, link, and delete GPOs
- Access to SYSVOL and a writable domain controller

Optional check:

```powershell
Get-WindowsCapability -Name RSAT.GroupPolicy.Management.Tools* -Online
```

---

## Recommended Script Design

All GPO automation should be idempotent.

This means a script can be safely re-run without creating duplicate GPOs or breaking existing settings.

Recommended function model:

```text
Test-GPOBaseline
New-GPOBaseline
Set-GPOBaseline
Search-GPOBaseline
Remove-GPOBaseline
Remove-GPOBaselineLink
Export-GPOBaselineReport
```

Recommended parameters:

```text
-GpoName
-TargetOU
-Domain
-Server
-ReportPath
-WhatIf
-Confirm
-Verbose
```

---

## Searching for GPOs

Search by exact name:

```powershell
Get-GPO -Name "ADPA - Baseline - SMB Signing"
```

Search all GPOs:

```powershell
Get-GPO -All
```

Search by name pattern:

```powershell
Get-GPO -All | Where-Object {
    $_.DisplayName -like "*SMB*"
}
```

Search GPO links on an OU:

```powershell
Get-GPInheritance -Target "OU=Servers,DC=corp,DC=local"
```

Generate a GPO report for detailed inspection:

```powershell
Get-GPOReport `
    -Name "ADPA - Baseline - SMB Signing" `
    -ReportType Xml `
    -Path "C:\Temp\GPOReport.xml"
```

---

## Creating GPOs

Basic creation:

```powershell
New-GPO -Name "ADPA - Baseline - SMB Signing" `
    -Comment "Created by AD Power Admin automation."
```

Safe idempotent creation pattern:

```powershell
$GpoName = "ADPA - Baseline - SMB Signing"

$Gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue

if (-not $Gpo) {
    $Gpo = New-GPO -Name $GpoName -Comment "Created by automation."
}
```

---

## Applying Registry-Backed Policy Settings

Most Administrative Template settings are registry-backed and can be configured using `Set-GPRegistryValue`.

Example:

```powershell
Set-GPRegistryValue `
    -Name "ADPA - Baseline - SMB Signing" `
    -Key "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters" `
    -ValueName "RequireSecuritySignature" `
    -Type DWord `
    -Value 1
```

Important requirements:

- The script must know the exact registry key.
- The script must know the value name.
- The script must know the value type.
- The script must know the enabled, disabled, and not-configured values.

PowerShell does not generally configure GPO settings by friendly GUI name.

---

## Removing Registry-Backed Policy Settings

Remove a specific configured policy value:

```powershell
Remove-GPRegistryValue `
    -Name "ADPA - Baseline - SMB Signing" `
    -Key "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters" `
    -ValueName "RequireSecuritySignature"
```

Disable a registry-backed policy key:

```powershell
Set-GPRegistryValue `
    -Name "ADPA - Example Policy" `
    -Key "HKLM\Software\Policies\ExampleVendor\ExamplePolicy" `
    -Disable
```

---

## Linking GPOs

Link a GPO to an OU:

```powershell
New-GPLink `
    -Name "ADPA - Baseline - SMB Signing" `
    -Target "OU=Servers,DC=corp,DC=local" `
    -LinkEnabled Yes
```

Modify a GPO link:

```powershell
Set-GPLink `
    -Name "ADPA - Baseline - SMB Signing" `
    -Target "OU=Servers,DC=corp,DC=local" `
    -LinkEnabled Yes `
    -Enforced No
```

Remove a GPO link without deleting the GPO:

```powershell
Remove-GPLink `
    -Name "ADPA - Baseline - SMB Signing" `
    -Target "OU=Servers,DC=corp,DC=local"
```

---

## Deleting GPOs

Delete a GPO:

```powershell
Remove-GPO -Name "ADPA - Baseline - SMB Signing"
```

Safer deletion pattern:

```powershell
$Gpo = Get-GPO -Name "ADPA - Baseline - SMB Signing" -ErrorAction SilentlyContinue

if ($Gpo) {
    Remove-GPO -Guid $Gpo.Id -Confirm:$true
}
```

Recommended safety model:

1. Confirm the GPO exists.
2. Identify all links to the GPO.
3. Generate a report before deletion.
4. Remove links first if appropriate.
5. Delete only after explicit confirmation.

---

## Managing GPO Permissions and Security Filtering

View permissions:

```powershell
Get-GPPermission -Name "ADPA - Baseline - SMB Signing" -All
```

Grant apply permission:

```powershell
Set-GPPermission `
    -Name "ADPA - Baseline - SMB Signing" `
    -TargetName "Domain Computers" `
    -TargetType Group `
    -PermissionLevel GpoApply
```

Set Authenticated Users to read-only:

```powershell
Set-GPPermission `
    -Name "ADPA - Baseline - SMB Signing" `
    -TargetName "Authenticated Users" `
    -TargetType Group `
    -PermissionLevel GpoRead
```

---

## Auditing GPO Configuration

Recommended audit checks:

- GPO exists
- GPO display name matches expected name
- GPO status is enabled
- GPO is linked to expected OU, domain, or site
- Link is enabled
- Link enforcement is correct
- Expected permissions are configured
- Expected registry-backed settings exist
- GPO report can be generated
- SYSVOL path exists
- GPO version is consistent between AD and SYSVOL

Example report generation:

```powershell
Get-GPOReport `
    -Name "ADPA - Baseline - SMB Signing" `
    -ReportType Html `
    -Path "C:\Temp\ADPA-Baseline-SMB-Signing.html"
```

---

## Declarative GPO Definition Model

Recommended structure for script-native GPO baselines:

```powershell
$GpoDefinition = @{
    Name        = "ADPA - Baseline - SMB Signing"
    Description = "Enforces SMB signing for clients and servers."
    Links       = @(
        "OU=Servers,DC=corp,DC=local"
    )
    Permissions = @(
        @{
            TargetName      = "Domain Computers"
            TargetType      = "Group"
            PermissionLevel = "GpoApply"
        }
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
```

The automation engine should process this definition and apply the desired state.

---

## Recommended Automation Workflow

1. Import required modules.
2. Validate domain connectivity.
3. Validate required permissions.
4. Search for existing GPO.
5. Create GPO if missing.
6. Apply registry-backed settings.
7. Configure security filtering.
8. Link GPO to target OU, domain, or site.
9. Generate HTML and XML reports.
10. Return a structured result object.

Example output object:

```powershell
[PSCustomObject]@{
    GpoName        = $GpoName
    Exists         = $true
    Created        = $Created
    Modified       = $Modified
    Linked         = $Linked
    Target         = $TargetOU
    ReportPath     = $ReportPath
    Status         = "Success"
}
```

---

## Validation Methodology

Validate GPO existence:

```powershell
Get-GPO -Name "ADPA - Baseline - SMB Signing"
```

Validate link inheritance:

```powershell
Get-GPInheritance -Target "OU=Servers,DC=corp,DC=local"
```

Validate applied policy on a client:

```powershell
gpresult /h C:\Temp\gpresult.html
```

Trigger policy update:

```powershell
Invoke-GPUpdate -Computer "TEST-SERVER-01" -RandomDelayInMinutes 0
```

Validate registry result on a target system:

```powershell
Get-ItemProperty `
    -Path "HKLM:\System\CurrentControlSet\Services\LanmanServer\Parameters"
```

---

## Important Limitations

PowerShell GPO automation works best for registry-backed Administrative Template settings.

Common limitations:

- No universal cmdlet exists to configure every GPO setting by friendly GUI name.
- Many settings require exact registry paths and values.
- Some GPO settings are not registry-backed.
- Group Policy Preferences are commonly XML-backed.
- Security settings may be stored in `GptTmpl.inf`.
- Advanced audit policies may require separate configuration handling.
- Startup, shutdown, logon, and logoff scripts require SYSVOL file handling.
- Firewall, AppLocker, Software Restriction, and certificate policies may require specialized handling.
- SYSVOL and Active Directory replication delays must be considered.
- Deleting a GPO can affect many targets if the GPO is linked in multiple places.

---

## Settings That Work Well With PowerShell-Only GPO Creation

Good candidates:

- SMB signing registry settings
- PowerShell logging policies
- Windows Defender registry policies
- Windows Update registry policies
- RDP registry policies
- Edge, Chrome, and Firefox ADMX-backed registry policies
- Office ADMX-backed registry policies
- General `HKLM\Software\Policies` settings
- General `HKCU\Software\Policies` settings

---

## Settings That Require Extra Care

High-risk or complex areas:

- Group Policy Preferences
- Scheduled tasks preferences
- Drive maps
- Local users and groups preferences
- Services preferences
- File and folder preferences
- Security Options
- User Rights Assignment
- Restricted Groups
- Advanced Audit Policy
- Windows Firewall policies
- AppLocker
- Software Restriction Policies
- Logon, logoff, startup, and shutdown scripts

These may require direct SYSVOL file creation or editing and should be handled with strict validation.

---

## Safe Delete Methodology

Before deleting a GPO:

1. Search for the GPO.
2. Export an XML and HTML report.
3. Identify all links.
4. Ask for explicit confirmation.
5. Remove links if requested.
6. Delete the GPO only if confirmed.
7. Log the deletion result.

PowerShell pattern:

```powershell
$Gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue

if ($Gpo) {
    Get-GPOReport -Guid $Gpo.Id -ReportType Html -Path $ReportPath
    Remove-GPO -Guid $Gpo.Id -Confirm:$true
}
```

---

## Recommended AI Build Instructions

When building the PowerShell module, the AI should:

- Use the `GroupPolicy` module as the primary management interface.
- Use the `ActiveDirectory` module to validate OUs, domains, and security groups.
- Treat all operations as idempotent.
- Support `-WhatIf` and `-Confirm` for destructive actions.
- Generate structured PowerShell objects as output.
- Generate HTML and XML reports for audit evidence.
- Avoid raw SYSVOL editing unless absolutely necessary.
- Prefer registry-backed GPO settings using `Set-GPRegistryValue`.
- Never delete a GPO without explicit confirmation.
- Separate create, audit, update, link, unlink, and delete logic into individual functions.

---

## Final Recommended Function Set

```text
Find-ADPAGPO
Test-ADPAGPO
New-ADPAGPO
Set-ADPAGPORegistrySetting
Remove-ADPAGPORegistrySetting
Add-ADPAGPOLink
Remove-ADPAGPOLink
Set-ADPAGPOPermission
Export-ADPAGPOReport
Remove-ADPAGPO
Install-ADPAGPOBaseline
Test-ADPAGPOBaseline
Remove-ADPAGPOBaseline
```

---

## Summary

PowerShell can be used to create and manage domain GPOs without relying on exported GPO backups, especially when the desired policies are registry-backed Administrative Template settings.

The preferred implementation is a declarative PowerShell baseline model where each GPO is defined by name, description, links, permissions, and registry settings.

The main limitation is that not all GPO settings are registry-backed. Complex policy areas may require SYSVOL XML, INF, or extension-specific file handling and should be treated as advanced operations.
