# Exchange AD Security Audit Module

## Overview

This module detects and remediates Exchange-related Active Directory permission escalation
risks.

Exchange historically grants the `Exchange Windows Permissions` group `WriteDACL` on the
domain root object. An attacker who gains control of that group can modify the domain ACL,
grant themselves DCSync rights, and fully compromise the domain. This escalation path is
reliable because the `WriteDACL` right on the domain root allows any member of that group to
rewrite their own access control entries, including granting themselves the two extended rights
required for DCSync: `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All`.

**Module file:** `Modules/AD-PowerAdmin_ExchangeAdSecurity.psm1`

**Menu path:** Main Menu -> Exchange AD Security -> (submenu)

---

## Audit Functions

### Search-ExchangeDomainRootAce

Reads the domain root ACL and filters for ACEs where an Exchange-related security group
holds a dangerous right.

**Groups checked:** All entries in `$global:ExchangeGroupsToAudit` (default: Exchange Windows
Permissions, Exchange Trusted Subsystem, Organization Management, Exchange Recipient
Administrators).

**Rights flagged:** WriteDacl, GenericAll, WriteOwner, GenericWrite, AllExtendedRights.

**Severity logic:**
- WriteDacl, GenericAll, or WriteOwner on the domain root -> Critical
- GenericWrite or AllExtendedRights -> High

**Output:** Enriched ACE list via `Get-ExtendedAcl` displayed with `Out-AclDetails`.
Optional CSV export via `Export-AdPowerAdminData`.

**Switch `-ReturnAcl`:** Returns the enriched list as an object instead of displaying
output. Used internally by `Get-ExchangeAuditReport` and `Remove-ExchangeDangerousAce`.

---

### Search-ExchangeGroupMembership

Recursively enumerates members of each group in `$global:ExchangeGroupsToAudit` and flags
members that do not match known Exchange service account patterns.

**Suspect detection heuristic:** A member is NOT flagged as suspect if its SamAccountName
matches any of `*Exchange*`, `*HealthMailbox*`, `*SystemMailbox*`, `*MSOL_*`, or `*AADConnect*`,
or if its ObjectClass is `computer` (Exchange server machine accounts are expected members).
All other members are flagged `IsSuspect = true`.

**Output:** PSCustomObject list with GroupName, MemberName, SamAccountName, ObjectClass,
DistinguishedName, IsSuspect. Suspect entries are highlighted Red. CSV export via
`Export-AdPowerAdminData`.

**Switch `-ReturnData`:** Returns the membership list as an object for pipeline use.

**No Exchange installed:** If a group does not exist, the function emits a yellow `[WARN]`
for that group and continues. No terminating errors.

---

### Search-ExchangeGroupAclRisk

Reads the ACL on the `Exchange Windows Permissions` group object itself and identifies who
holds dangerous rights over it.

**Why this matters:** Anyone with GenericAll, WriteDACL, WriteOwner, GenericWrite, or
WriteProperty on the group can modify its membership or ACL, gaining the group's domain-root
WriteDACL right and therefore the full Exchange-to-DCSync escalation path.

**Rights flagged:** GenericAll, WriteDACL, WriteOwner, GenericWrite, WriteProperty.

**Output:** Enriched ACE list via `Out-AclDetails`. Optional CSV export.

**Switch `-ReturnAcl`:** Returns the enriched list for pipeline use.

**No Exchange installed:** If `Exchange Windows Permissions` does not exist, the function
emits a yellow `[WARN]` and returns an empty list.

---

### DCSync Correlation (within Get-ExchangeAuditReport)

The full report function calls `Search-DcSyncRisk -ReturnAcl` from
`AD-PowerAdmin_AdAccessRights` and filters the result for principals whose name matches any
entry in `$global:ExchangeGroupsToAudit`. This detects the case where the escalation path has
already been used to grant DCSync rights to an Exchange-related group.

---

## Orchestrated Report: Get-ExchangeAuditReport

Calls all four checks above in sequence, computes an overall severity rating, exports a
combined flat CSV, and optionally sends an email alert.

### Severity Matrix

| Condition | Severity |
|---|---|
| Exchange group has WriteDACL, GenericAll, or WriteOwner on domain root | Critical |
| Any principal can control Exchange Windows Permissions via dangerous ACE | Critical |
| Exchange-related group holds DCSync rights | Critical |
| Exchange group has GenericWrite or AllExtendedRights on domain root only | High |
| Suspect group members found; no dangerous domain-root rights | Medium |
| No dangerous conditions detected | Clean |

### Combined CSV Report

The CSV contains one row per finding across all four check types. A `CheckType` column
identifies the source (`DomainRootACE`, `GroupMembership`, `GroupAclRisk`, `DCSync`).
Nested objects such as `SecurityPrincipalMembers` are excluded to keep the output flat and
Excel-compatible. All reports are written to `$global:ReportsPath`.

### Email Alert

If `$global:ExchangeADSecurityAudit = $true` and `$global:SMTPServer` and
`$global:ADAdminEmail` are configured, an email is sent after the audit with the overall
severity in the subject line.

### Unattended Job

Registered as job key `ExchangeAuditReport`. The `Daily` flag is set from
`$global:ExchangeADSecurityAudit` at module load time. Set that flag to `$true` to include
this audit in the daily unattended run.

```powershell
.\AD-PowerAdmin.ps1 -Unattended -JobName 'ExchangeAuditReport'
```

---

## Remediation: Remove-ExchangeDangerousAce

Provides guided, interactive removal of dangerous Exchange-related ACEs from the domain root
ACL.

### Important Pre-Requisite

Removing the ACE manually without first running Exchange Setup `/PrepareAD` from a patched
cumulative update may cause the ACE to reappear when Exchange next modifies Active Directory.
Complete the following remediation steps before using this function:

1. Identify the Exchange version and current cumulative update level.
2. Install the latest supported Exchange CU.
3. Run `Setup.exe /PrepareAD` and `/PrepareDomain` or `/PrepareAllDomains`.
4. Re-audit the domain root ACL. If the dangerous ACE persists after PrepareAD, use
   `Remove-ExchangeDangerousAce` to remove it.

### Function Behavior

1. Calls `Search-ExchangeDomainRootAce -ReturnAcl`. If no dangerous ACEs are found,
   displays `[OK]` and exits.
2. Displays all dangerous ACEs using `Out-AclDetails`.
3. Unconditionally exports a pre-change backup CSV via `Export-AdPowerAdminData -Force`.
4. Displays a warning and requires the user to type `CONFIRM` exactly to proceed.
   Any other input cancels the operation with no changes made.
5. Fetches the raw ACL via `Get-Acl "AD:\$DomainDN"` (the .NET ACL object required by
   `Set-Acl`; not the transformed output from `Get-AdAcl`).
6. Matches dangerous ACEs by identity name and rights string, calls
   `$RawAcl.RemoveAccessRule()` for each match, then calls `Set-Acl`.
7. Re-runs `Search-ExchangeDomainRootAce -ReturnAcl` to verify the removal.
8. Exports a post-change report CSV.

---

## Configuration

Settings in `AD-PowerAdmin_settings.ps1`:

| Setting | Type | Default | Purpose |
|---|---|---|---|
| `$global:ExchangeADSecurityAudit` | bool | `$false` | Enables daily unattended audit and email alert. Set `$true` only in environments with Exchange. |
| `$global:ExchangeGroupsToAudit` | array | (4 Exchange groups) | Exchange groups checked for dangerous domain-root ACEs and audited for membership. |

---

## Dependencies

| Dependency | Functions Used |
|---|---|
| `AD-PowerAdmin_AdAccessRights` | `Get-AdAcl`, `Get-ExtendedAcl`, `Out-AclDetails`, `Search-DcSyncRisk` |
| `AD-PowerAdmin_Utils` | `Export-AdPowerAdminData`, `Send-Email` |
| ActiveDirectory PowerShell module | `Get-ADDomain`, `Get-ADGroup`, `Get-ADGroupMember`, `Get-Acl`, `Set-Acl` |

Both dependency modules are loaded by `Initialize-AllModules` before this module's functions
are called, so cross-module function calls are available at runtime.
