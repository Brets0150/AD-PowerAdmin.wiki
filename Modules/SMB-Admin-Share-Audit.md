# SMB Admin Share Audit Module

## Purpose

The SMB Admin Share Audit module audits, detects, reports, and safely remediates the conditions
that enable SMB Windows administrative share abuse in Active Directory environments. It addresses
ATT&CK T1021.002 (Remote Services: SMB/Windows Admin Shares).

The module runs six distinct audit checks, produces structured findings with severity ratings,
and provides a staged, reversible, confirmation-gated remediation workflow. No destructive change
is ever applied without explicit user confirmation.

---

## Why SMB Admin Shares Are an Attack Vector

Windows creates hidden administrative shares (`ADMIN$`, `C$`, `IPC$`, drive-root shares) by
default on every Windows system. These shares are accessible to any local administrator account.

When an attacker obtains valid credentials or an NTLM hash, they can:

- Connect to `ADMIN$` or `C$` to copy payloads to the remote system
- Use `IPC$` named pipes to create remote services or scheduled tasks
- Execute code without additional exploits using PsExec-style tooling or WMI
- Reach domain controllers to exfiltrate the NTDS.dit credential database

The six conditions this module audits are the primary enablers of this attack:

1. No LAPS -- local admin passwords are shared or unmanaged (credential reuse attack path)
2. Excessive local admin rights -- domain groups in local Administrators (access path)
3. Broad inbound SMB firewall rules -- workstations reachable from each other (lateral movement)
4. AutoShare registry not restricted -- admin shares auto-recreate after service restart
5. Admin shares present on high-risk systems -- visible attack surface
6. Event log evidence of unapproved admin share access -- active exploitation or reconnaissance

See [AD-PowerAdmin.wiki/Vulnerabilities/SMB-Admin-Shares-Abuse.md](Vulnerabilities/SMB-Admin-Shares-Abuse.md)
for the full vulnerability dossier.

---

## Menu Path and Module Load

The module self-registers when AD-PowerAdmin loads. No changes to the main script are required.

Menu path:
```
AD-PowerAdmin Main Menu -> SMB Admin Share Audit -> [sub-menu item]
```

The module registers a single top-level menu entry that opens the nine-item sub-menu via
`Enter-SubMenu 'SmbAdminShareAuditMenu'`.

---

## Audit Catalog

| Function | What It Finds | Severity Range | WinRM Required |
|---|---|---|---|
| `Test-ADLAPSCoverage` | Missing, stale, or partial LAPS deployment | Critical to Informational | No |
| `Get-ADAdminShareInventory` | Hidden admin shares on all computers | Informational (inventory) | Yes |
| `Test-ADAdminShareRegistryPolicy` | AutoShareWks/AutoShareServer registry setting | Critical to Informational | Yes |
| `Test-ADSMBFirewallExposure` | Broad inbound SMB firewall rules | Critical to Informational | Yes |
| `Get-ADLocalAdminExposure` | Risky local Administrators membership | Critical to Informational | Yes |
| `Search-ADAdminShareAccessEvents` | Admin share access from unapproved sources in event logs | Critical to Informational | Yes (on DCs/servers) |
| `Invoke-ADAdminShareExposureAudit` | All six checks, aggregated | All | Both |

---

## Audit 1: LAPS Coverage (Test-ADLAPSCoverage)

### What It Does

Queries AD for `msLAPS-PasswordExpirationTime` (Windows LAPS, 2023 schema) and
`ms-Mcs-AdmPwdExpirationTime` (legacy Microsoft LAPS) on all enabled computer objects.
No WinRM is required; this is a pure AD query.

Findings:

| Finding Category | Condition | Severity |
|---|---|---|
| `LAPSNotDeployed` | Neither LAPS schema attribute exists in AD | Critical |
| `MissingLAPS` | No LAPS attribute on a workstation or server | High |
| `MissingLAPS` | No LAPS attribute on a domain controller | Medium |
| `StaleLAPS` | Expiration is past by more than `SmbLapsExpiredDays` | Medium |
| `LAPSExpiredRecently` | Expiration is in the past but within the threshold | Low |
| `LAPSCurrent` | LAPS attribute present and expiration is in the future | Informational |
| `PartialLAPSDeployment` | Less than 80% of computers have a LAPS attribute | Medium |

### How to Run

```powershell
# Interactive (from menu): SMB Admin Share Audit -> LAPS Coverage
# Direct:
Test-ADLAPSCoverage

# With custom stale threshold (60 days):
Test-ADLAPSCoverage -StaleThresholdDays 60
```

### Reading the Output

The function prints a summary of non-Informational findings to the console, then exports a CSV
to `$global:ReportsPath`. The CSV includes all computers -- not just flagged ones -- to provide
full coverage evidence.

### LAPS Attribute Reference

| Attribute | LAPS Version | Schema |
|---|---|---|
| `msLAPS-PasswordExpirationTime` | Windows LAPS (built into Windows Server 2022 / Windows 11 22H2+) | Requires AD schema extension via Update-LapsADSchema |
| `ms-Mcs-AdmPwdExpirationTime` | Legacy Microsoft LAPS (standalone installer) | Requires legacy LAPS schema extension |

Both attributes store an expiration date as a FileTime integer (Windows LAPS) or a .NET DateTime
(legacy LAPS). The function handles both formats.

### Configuration

`$global:SmbLapsExpiredDays` in `AD-PowerAdmin_settings.ps1` controls the stale threshold.
Default is 30 days. Computers whose LAPS expiration is more than this many days in the past
are flagged Medium.

---

## Audit 2: SMB Admin Share Inventory (Get-ADAdminShareInventory)

### What It Does

Connects to each enabled AD computer via WinRM and enumerates shares whose name ends with `$`
using `Get-SmbShare`. Results include share name, path, state, and description.

Computers that do not respond to WinRM are recorded with `QueryStatus = UnableToQuery` and
an error message excerpt. The scan never aborts early on a per-computer failure.

Host classification:
- `DomainController`: confirmed via `Get-ADDomainController`
- `Server`: `OperatingSystem` AD attribute contains the word "Server"
- `Workstation`: all others

### How to Run

```powershell
# All enabled computers:
Get-ADAdminShareInventory

# Specific computers:
Get-ADAdminShareInventory -ComputerNames 'SRV01','WKS05'
```

### Reading the Output

The inventory is informational -- admin shares are expected on all Windows systems. Use this
output to identify computers where shares are present but should not be (e.g., decommissioned
systems, isolated segments), and to establish a baseline for event log correlation.

---

## Audit 3: AutoShare Registry Policy (Test-ADAdminShareRegistryPolicy)

### What It Does

Reads `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` remotely and checks
`AutoShareWks` (workstations) and `AutoShareServer` (servers and DCs).

### Registry Key and Value Reference

| Value Name | Applies To | Location |
|---|---|---|
| `AutoShareWks` | Workstations | `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` |
| `AutoShareServer` | Servers and Domain Controllers | Same path |

### Interpretation Table

| Value | Meaning | Severity (DC) | Severity (Server) | Severity (Workstation) |
|---|---|---|---|---|
| Absent | Default enabled -- shares auto-create on service restart | Critical | High | Medium |
| `0` | Auto-creation disabled | Informational | Informational | Informational |
| `1` | Auto-creation explicitly enabled | Critical | High | Medium |

### How to Run

```powershell
Test-ADAdminShareRegistryPolicy
Test-ADAdminShareRegistryPolicy -ComputerNames 'DC01','SRV01'
```

---

## Audit 4: SMB Firewall Exposure (Test-ADSMBFirewallExposure)

### What It Does

Enumerates inbound Allow firewall rules for ports 445, 139, and the SMB named rule set on each
computer via WinRM. Evaluates `RemoteAddress` against the approved host list.

### Severity Logic

| Condition | Severity |
|---|---|
| DC with `RemoteAddress = Any` or broad subnet | Critical |
| Workstation with `RemoteAddress = Any` or broad subnet | High |
| Server with `RemoteAddress = Any` or broad subnet | High |
| Any host with `RemoteAddress` restricted to approved sources | Informational |
| No inbound SMB Allow rules found | Informational |

"Broad" means `RemoteAddress` is `Any`, `LocalSubnet`, or starts with `0.0.0.0`.

### How to Run

```powershell
Test-ADSMBFirewallExposure
Test-ADSMBFirewallExposure -ApprovedAdminSources 'MGMT01','BACKUP01','10.0.0.5'
```

### Approved Sources Configuration

Add approved management station names or IPs to `$global:ApprovedSmbAdminHosts` in
`AD-PowerAdmin_settings.ps1`. The firewall audit and the event log search both use this list
to suppress expected administrative traffic.

---

## Audit 5: Local Admin Exposure (Get-ADLocalAdminExposure)

### What It Does

Connects to each computer via WinRM and calls `Get-LocalGroupMember -Group 'Administrators'`.
Classifies each member by risk category.

### Risk Categories

| Finding Category | Condition | Severity |
|---|---|---|
| `DomainUsersInLocalAdmins` | `Domain Users` group is a member | Critical |
| `BroadGroupInLocalAdmins` | Group name matches broad patterns (helpdesk, support, tier 1) | High |
| `UnapprovedDomainGroup` | Any domain group not in the approved list | High |
| `UnapprovedDomainUser` | Any domain user not in the approved list | High |
| `ServiceAccountInLocalAdmins` | Account name ends in `$` | Medium |
| `LocalAdminMember` | Local account (not domain) | Informational |

After remote enumeration, the function queries AD to check whether flagged domain accounts
are disabled. A disabled account that is still a member of local Administrators is still a
risk because it can be re-enabled.

### Approved List Configuration

Pass `-ApprovedLocalAdminGroups` with a list of domain group names that are expected and
approved to be in local Administrators. These will be emitted as Informational rather than High.

### How to Run

```powershell
Get-ADLocalAdminExposure
Get-ADLocalAdminExposure -ApprovedLocalAdminGroups 'Server-Admins','Tier2-Helpdesk'
Get-ADLocalAdminExposure -ComputerNames 'WKS01','WKS02'
```

---

## Audit 6: Access Event Search (Search-ADAdminShareAccessEvents)

### What It Does

Queries Security event logs on all domain controllers and AD member servers for Event IDs 5140
(share accessed) and 5145 (detailed share access). Filters for access to `ADMIN$`, `C$`,
`IPC$`, or `D$` and flags events from sources not in `$global:ApprovedSmbAdminHosts`.

### Event IDs Monitored

| Event ID | Description |
|---|---|
| `5140` | A network share object was accessed |
| `5145` | A network share object was checked to see whether client can be granted desired access |

These events require the **Detailed File Share** audit subcategory to be enabled.

### How to Run

```powershell
# Last 24 hours (default):
Search-ADAdminShareAccessEvents

# Last 72 hours:
Search-ADAdminShareAccessEvents -HoursBack 72

# Different target shares:
Search-ADAdminShareAccessEvents -TargetShares 'ADMIN$','C$'
```

### Cap on Events

The function caps at 10,000 events per host to prevent memory exhaustion on busy servers. If
the cap is reached, a warning is printed and results may be incomplete for that host. Reduce
`-HoursBack` to narrow the window.

### Audit Policy Prerequisite

Event IDs 5140 and 5145 require the **Detailed File Share** audit subcategory to be enabled
under Object Access in the Advanced Audit Policy. Without this, share access is not logged.

Enable via Group Policy:
```
Computer Configuration -> Windows Settings -> Security Settings ->
  Advanced Audit Policy Configuration -> Object Access ->
    Audit Detailed File Share -> Success and Failure
```

---

## Full Audit Orchestrator (Invoke-ADAdminShareExposureAudit)

Calls all six audit functions in sequence and produces:

1. A timestamped CSV in `$global:ReportsPath` via `Export-AdPowerAdminData`.
2. A plain ASCII text narrative report (`.txt`) in `$global:ReportsPath`.
3. A severity summary table printed to the console.

### How to Run

```powershell
# Interactive (menu): SMB Admin Share Audit -> Full SMB Audit
# Direct:
Invoke-ADAdminShareExposureAudit

# Suppress export prompts (for unattended use):
Invoke-ADAdminShareExposureAudit -Force

# Extend event log lookback:
Invoke-ADAdminShareExposureAudit -EventLogHoursBack 72
```

### Output Files

| File | Description |
|---|---|
| `SMB-AdminShare-FullAudit_<timestamp>.csv` | All findings in tabular form |
| `SMB-AdminShare-FullAudit_<timestamp>.txt` | ASCII text narrative with remediation guidance |

Individual sub-function runs also export their own CSVs:
- `SMB-LAPSCoverage-Audit_<timestamp>.csv`
- `SMB-ShareInventory_<timestamp>.csv`
- `SMB-AutoShareRegistry-Audit_<timestamp>.csv`
- `SMB-FirewallExposure-Audit_<timestamp>.csv`
- `SMB-LocalAdminExposure-Audit_<timestamp>.csv`
- `SMB-AdminShareAccessEvents_<timestamp>.csv`

### Daily Scheduled Audit

When `$global:SmbAdminShareAudit = $true` in `AD-PowerAdmin_settings.ps1` and AD-PowerAdmin
is installed as a scheduled task, `Invoke-ADAdminShareExposureAudit -Force` runs daily as the
`SmbAdminShareDailyAudit` unattended job.

Default is `$false`. Review the first manual audit run before enabling daily automation to
avoid overwhelming the Reports directory with large environments.

---

## Settings Reference

All settings live in `AD-PowerAdmin_settings.ps1`.

| Setting | Type | Default | Purpose |
|---|---|---|---|
| `$global:SmbAdminShareAudit` | bool | `$false` | Enable daily unattended audit job |
| `$global:ApprovedSmbAdminHosts` | string[] | `@()` | Approved hosts for admin share access (suppresses firewall and event findings for these sources) |
| `$global:SmbLapsExpiredDays` | int | `30` | Days past LAPS expiration before flagging as stale |

---

## Safe Remediation Workflow (Invoke-ADAdminShareSafeRemediation)

The remediation function operates in three stages. Each stage is independent -- you can run
Stage 1 without committing to Stage 2 or 3. Every stage creates a JSON backup before
applying any change.

### Modes

| Mode | Behavior |
|---|---|
| `AuditOnly` (default) | Runs a fresh audit and prints results. No changes. |
| `RemediateWithPrompt` | Runs Stages 1, 2, and 3 with per-stage confirmation. |
| `Rollback` | Delegates to `Restore-ADAdminShareRemediationBackup`. |

```powershell
# Default: audit only
Invoke-ADAdminShareSafeRemediation

# With prompts:
Invoke-ADAdminShareSafeRemediation -Mode RemediateWithPrompt

# WhatIf -- describe changes without applying:
Invoke-ADAdminShareSafeRemediation -Mode RemediateWithPrompt -WhatIf
```

### Stage 1: Local Administrator Cleanup (Low Risk)

Targets findings with category `DomainUsersInLocalAdmins`, `BroadGroupInLocalAdmins`,
`UnapprovedDomainGroup`, or `UnapprovedDomainUser`.

For each target, prompts:
```
Remove 'DOMAIN\GroupName' from Administrators on 'COMPUTERNAME'? [y/N]
```

If confirmed: calls `Remove-LocalGroupMember` remotely via WinRM. Backs up the pre-change
membership list to `SmbAdminShare-Backup_Stage1_<timestamp>.json`.

### Stage 2: SMB Firewall Restriction (Medium Risk)

Targets High and Critical firewall findings. Proposes restricting the `RemoteAddress` on
each identified firewall rule to the list of approved hosts in `$global:ApprovedSmbAdminHosts`.

Stage 2 is skipped if `$global:ApprovedSmbAdminHosts` is empty. You must configure approved
hosts before Stage 2 can apply changes safely.

Requires typing `CONFIRM` to apply all changes at once. Backs up rule configuration to
`SmbAdminShare-Backup_Stage2_<timestamp>.json`.

### Stage 3: AutoShare Registry Hardening (High Risk)

Targets registry findings with Severity High, Critical, or Medium where the current value is
not `0`.

Before prompting, displays a warning:
```
WARNING: Setting AutoShareWks/AutoShareServer to 0 will prevent admin shares from
         auto-recreating after a service restart. Test in non-production first.
         Ensure backup, monitoring, and deployment tools do not require admin share access.
```

Requires typing `CONFIRM`. Backs up registry values to
`SmbAdminShare-Backup_Stage3_<timestamp>.json`.

### What Is Never Automated

- Admin shares are **never** deleted or disabled. The module reports on their presence and
  controls auto-creation via the registry, but does not call `Remove-SmbShare` or
  `Set-SmbShare -ContinuouslyAvailable`.
- No changes are applied without explicit per-item or per-stage user confirmation.
- The function defaults to `AuditOnly` to prevent accidental remediation.

### Backup File Format

Each backup is a JSON file in `$global:ReportsPath`:

```json
{
  "StageNumber": 1,
  "Timestamp": "2026-05-01_14-30-00",
  "Changes": [
    {
      "ComputerName": "WKS01",
      "ChangeType": "LocalGroupMember",
      "KeyOrPath": "Administrators",
      "OldValue": "DOMAIN\\Domain Users",
      "NewValue": "(removed)"
    }
  ]
}
```

`ChangeType` values: `LocalGroupMember`, `FirewallRule`, `RegistryValue`.

---

## Rollback (Restore-ADAdminShareRemediationBackup)

### How to Use

```powershell
# Interactive selection from available backups:
Restore-ADAdminShareRemediationBackup

# Specific backup file:
Restore-ADAdminShareRemediationBackup -BackupFile 'C:\Reports\SmbAdminShare-Backup_Stage1_2026-05-01_14-30-00.json'
```

### Diff Display Before Restore

The function re-queries the current state of each item before restoring and displays a diff:

```
  Computer   : WKS01
  Type       : LocalGroupMember
  Key/Path   : Administrators
  Restore to : DOMAIN\Domain Users  (was set to: (removed))
```

Requires typing `CONFIRM` before any restore action is taken.

### Per-Type Restore Logic

| ChangeType | Restore Action |
|---|---|
| `LocalGroupMember` | `Add-LocalGroupMember` on the target computer |
| `FirewallRule` | `Set-NetFirewallAddressFilter -RemoteAddress <OldValue>` |
| `RegistryValue` | `Set-ItemProperty` with OldValue; if OldValue was `(absent)`, runs `Remove-ItemProperty` |

---

## Architectural Reasoning

### Why a Standalone Module

This module was implemented as a new standalone module rather than additions to
`AD-PowerAdmin_Audits.psm1` for three reasons:

**1. Different toolset.** The Audits module deals with AD object lifecycle (inactive users,
computers, admin group membership, password policy) using `Get-ADUser`, `Get-ADComputer`, and
`Set-ADObject`. The SMB module requires `Get-SmbShare`, `Get-NetFirewallRule`,
`Get-LocalGroupMember`, `Get-WinEvent`, registry access, and all of these over WinRM
(`Invoke-Command`). None of these APIs appear anywhere in the existing Audits module.

**2. Distinct operational concern.** The Audits module does not perform remediation. The SMB
module includes staged backup/restore remediation for three different subsystems (firewall,
registry, local group). Merging remediation workflows with audit-only workflows would obscure
both and make the module harder to maintain.

**3. Precedent.** SysvolAudit, Honeypot, and Exchange all demonstrate self-contained modules
that own a distinct threat area. All three are similar in scope and complexity to this module.

### Integration Points

The module integrates with the framework through the standard interfaces:

- `$global:Menu` and `$global:SubMenus`: registered via `Initialize-Module`
- `$global:UnattendedJobs`: `SmbAdminShareDailyAudit` job registered with `Daily` flag
- `Export-AdPowerAdminData` from `AD-PowerAdmin_Utils`: used for all CSV exports
- `$global:ReportsPath`: all output files (CSV, text, JSON backups) go here
- `$global:ApprovedSmbAdminHosts` and `$global:SmbLapsExpiredDays`: read from settings

---

## Related Modules

| Module | Relationship |
|---|---|
| `AD-PowerAdmin_Audits` | Audits admin group membership in AD; this module audits local group membership on each host |
| `AD-PowerAdmin_LogMgr` | Searches lockout and logon events (4740, 4625); this module searches share access events (5140, 5145) |
| `AD-PowerAdmin_PasswordsCtl` | Manages KRBTGT and user password rotation; LAPS is a complementary local admin credential control |
| `AD-PowerAdmin_Honeypot` | Detects credential use; admin share access events complement honeypot-triggered alerts |
| `AD-PowerAdmin_GPOMgr` | GPO infrastructure; firewall restrictions can be deployed via GPO after audit identifies the scope |

---

## Related Wiki Pages

- [Vulnerabilities/SMB-Admin-Shares-Abuse.md](Vulnerabilities/SMB-Admin-Shares-Abuse.md) -- Full vulnerability dossier
- [AD-AccessControlRights.md](AD-AccessControlRights.md) -- DCSync and ACL auditing
- [Honeytoken-Module.md](Honeytoken-Module.md) -- Credential use detection
- [Auditing-Features.md](Auditing-Features.md) -- Overview of all audit capabilities
