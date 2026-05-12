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

---

## Finding Reference

The text report produced by `Get-ExchangeAuditReport` links to the subsections below for
in-depth guidance on each finding type. Each subsection covers what the finding means, how
an attacker exploits it, and the full remediation procedure.

---

### Finding: Domain Root ACE

**Anchor:** `#finding-domain-root-ace`

**What this finding means**

One or more Exchange security groups hold rights on the domain root object
(`DC=domain,DC=local`) that allow the Active Directory ACL to be rewritten. The most
dangerous right is `WriteDACL`. With `WriteDACL`, any member of the group can add any ACE
to the domain root — including the extended rights required for DCSync:

- `DS-Replication-Get-Changes` (GUID `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`)
- `DS-Replication-Get-Changes-All` (GUID `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`)
- `DS-Replication-Get-Changes-In-Filtered-Set` (GUID `89e95b76-444d-4c62-991a-0facbeda640c`)

`GenericAll` and `WriteOwner` are equally dangerous: they provide full object control or the
ability to take ownership of the domain root, both of which enable the same outcome.

**Attack scenario**

Exchange Windows Permissions holds WriteDACL on DC=example,DC=com. An attacker:

1. Compromises any account that is a member of Exchange Windows Permissions.
2. Uses `WriteDACL` to grant an attacker-controlled account `DS-Replication-Get-Changes`
   and `DS-Replication-Get-Changes-All` on the domain root.
3. Runs DCSync (for example, with Mimikatz `lsadump::dcsync /all /csv`) to extract every
   NT hash in the directory, including KRBTGT.
4. Uses the KRBTGT NT hash to forge Golden Tickets. Golden Tickets are valid for the
   lifetime of the ticket (default 10 hours, renewable for 7 days) and survive password
   resets of every account except KRBTGT itself.

**PrivExchange variant:** A mailbox-enabled domain user can coerce Exchange to authenticate
outbound via NTLM. If LDAP signing and channel binding are not enforced on domain
controllers, that NTLM credential can be relayed to LDAP to write DCSync rights without
needing to compromise an existing group member first.

**Severity:** Critical when WriteDACL, GenericAll, or WriteOwner is present. High when only
GenericWrite or AllExtendedRights are present.

**Remediation procedure**

1. Identify the Exchange version and cumulative update level currently installed.
2. Download and install the latest supported Exchange CU from the Microsoft Update Catalog.
3. Run Active Directory preparation from the patched installation:
   ```
   Setup.exe /PrepareAD /IAcceptExchangeServerLicenseTerms_DiagnosticDataOFF
   Setup.exe /PrepareAllDomains /IAcceptExchangeServerLicenseTerms_DiagnosticDataOFF
   ```
4. Re-run `Search-ExchangeDomainRootAce` (or the full audit). If the dangerous ACE
   persists after `/PrepareAD`, use `Remove-ExchangeDangerousAce` to remove it.
5. Enforce LDAP signing on all domain controllers via GPO:
   - `Domain controller: LDAP server signing requirements` = `Require signing`
   - `Network security: LDAP client signing requirements` = `Require signing`
6. Enforce LDAP channel binding on all domain controllers via GPO:
   - `Domain controller: LDAP server channel binding token requirements` = `Always`
   - Test with a staged rollout; some legacy applications may break.
7. Review whether split permissions are appropriate for the organization. Split permissions
   prevent Exchange administrators from creating or modifying Active Directory security
   principals.
8. Monitor Exchange Windows Permissions for membership changes using Event IDs 4728, 4729,
   4756, and 4757. Alert on any add-member event.
9. Monitor the domain root object for ACL changes using Event IDs 5136 and 4662.

**Event IDs to monitor**

| Event ID | Meaning |
|---|---|
| 4728 | Member added to global security group |
| 4729 | Member removed from global security group |
| 4756 | Member added to universal security group |
| 4757 | Member removed from universal security group |
| 5136 | Directory object modified (catches ACL changes on domain root) |
| 4662 | Operation performed on an object (catches WriteDACL usage) |

---

### Finding: Group Membership

**Anchor:** `#finding-group-membership`

**What this finding means**

Members of Exchange security groups that do not match expected Exchange service account
patterns have been detected. The audit considers a member suspect if their `SamAccountName`
does not contain `Exchange`, `HealthMailbox`, `SystemMailbox`, `MSOL_`, or `AADConnect`, and
their `ObjectClass` is not `computer`.

Any member of Exchange Windows Permissions inherits its domain-root permissions, including
`WriteDACL`. Unexpected members expand the attack surface for the Exchange-to-DCSync
escalation path to accounts that may be easier to compromise than a dedicated Exchange
service account.

**Attack scenario**

A regular user account `jsmith` is a member of Exchange Windows Permissions (perhaps added
by mistake during an Exchange delegation change). An attacker:

1. Phishes or password-sprays `jsmith` to obtain their credentials.
2. Uses `jsmith`'s inherited `WriteDACL` to grant DCSync rights to an attacker account.
3. Runs DCSync to extract all domain NT hashes.

No Exchange server access, no relay technique, and no special tooling beyond standard AD
PowerShell are required.

**Severity:** This finding alone is rated Medium. If combined with a domain root dangerous
ACE finding, the combined risk is Critical because the escalation path is directly reachable
via the flagged member accounts.

**Remediation procedure**

1. For each flagged member, confirm with the Exchange and AD administration teams whether
   their group membership is authorized and required.
2. Remove any member whose presence cannot be justified by a specific Exchange operational
   requirement.
3. After removal, audit who added the member and whether the addition was authorized. Check
   Event IDs 4728, 4756 for the add-member event and correlate with the operator account.
4. Tighten control over who can modify Exchange Windows Permissions membership. See the
   Group ACL Risk finding for guidance on restricting group-control rights.
5. Enable continuous monitoring for membership changes on all Exchange security groups.

---

### Finding: Group ACL Risk

**Anchor:** `#finding-group-acl-risk`

**What this finding means**

A principal holds `GenericAll`, `WriteDACL`, `WriteOwner`, `GenericWrite`, or `WriteProperty`
on the `Exchange Windows Permissions` group object. These rights allow the principal to
modify the group's membership or ACL, effectively granting themselves or an attacker
membership in the group and access to its domain-root `WriteDACL` right.

This finding extends the Exchange-to-DCSync escalation path beyond the group's current
members to any account that can control the group.

**Attack scenario**

The account `svc-helpdesk` holds `GenericAll` on Exchange Windows Permissions (perhaps
granted for a legacy delegation workflow). An attacker:

1. Compromises `svc-helpdesk` through credential reuse or a phishing attack.
2. Uses `GenericAll` to add an attacker-controlled account to Exchange Windows Permissions.
3. Proceeds through the domain root ACE exploitation path described above.

**Severity:** Critical. Any ability to control the group is equivalent to indirect membership
in the group, and therefore indirect access to its domain-root WriteDACL right.

**Remediation procedure**

1. For each principal listed, determine whether their control rights over the group are
   required by a specific Exchange operational process.
2. Remove `GenericAll`, `WriteDACL`, and `WriteOwner` from any principal that does not
   require full group control for Exchange operation.
3. Replace overly broad rights with the minimum necessary: if a process only needs to read
   group membership, `ReadProperty` is sufficient.
4. Review whether the Exchange Windows Permissions group itself should have its ACL locked
   down to Exchange service accounts and Domain Admins only.
5. Monitor the group object for ACL changes (Event ID 5136) and access operations
   (Event ID 4662).

---

### Finding: Exchange DCSync Rights

**Anchor:** `#finding-exchange-dcsync-rights`

**What this finding means**

An Exchange-related group or account holds `DS-Replication-Get-Changes` and/or
`DS-Replication-Get-Changes-All` on the domain root. These are the same extended rights used
by domain controllers to replicate the directory, and by DCSync to extract password hashes.

This finding can have two causes:

1. **Legitimate Exchange grant:** Exchange `/PrepareAD` in some configurations grants
   replication rights to Exchange-related groups. This is a known over-provisioning issue
   addressed in more recent CUs.
2. **Attacker-staged access:** An attacker has already used the WriteDACL escalation path
   to grant DCSync rights to an Exchange group they control, staging a persistent DCSync
   capability.

**Attack scenario**

Exchange Windows Permissions holds `DS-Replication-Get-Changes-All` (whether legitimate or
attacker-granted). An attacker:

1. Joins or compromises any member of Exchange Windows Permissions.
2. Runs DCSync immediately — no additional ACL changes required.
3. Extracts all NT hashes, including KRBTGT.

If the rights were granted by an attacker before this finding was detected, the KRBTGT hash
may already have been extracted, meaning Golden Tickets could already be in circulation.

**Severity:** Critical in all cases. Whether the rights are legitimate or attacker-granted,
any membership path to an Exchange group holding DCSync rights represents an unacceptable
escalation path.

**Remediation procedure**

**Step 1 — Determine the source of the rights**

Check the domain root ACL change audit log:
- Event ID `5136` with `Object DN` = domain root: look for who added the `ExtendedRight`
  ACE and when.
- Event ID `4662` with `Properties` containing the replication right GUIDs: look for
  who accessed the object using these rights.

If the change timestamp aligns with an Exchange `/PrepareAD` run, the rights are likely
a legitimate (but excessive) Exchange grant. If the timestamp is unknown or does not align,
treat as a potential compromise.

**Step 2 — If unauthorized (potential compromise)**

1. Activate the organization's incident response plan.
2. Immediately rotate the KRBTGT password twice, with at least one full AD replication
   interval (typically 15 minutes or the site link cost replication delay) between resets.
   A single reset does not invalidate all Kerberos tickets.
3. Rotate passwords for all Domain Admins, Enterprise Admins, Schema Admins, and Tier-0
   service accounts.
4. Preserve the domain root ACL state and event log evidence before making changes.
5. Remove the attacker-granted replication rights via AD Administrative Center or
   `Set-Acl` on `AD:\DC=domain,DC=local`.

**Step 3 — If authorized but unnecessary**

1. Remove `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All` from Exchange
   groups using AD Administrative Center, ADSI Edit, or PowerShell `Set-Acl`.
2. Run Exchange `/PrepareAD` from the latest CU to normalize all Exchange-granted AD rights.
3. Re-run this audit to confirm the rights were removed.

**Event IDs to monitor**

| Event ID | Object / Property | What to alert on |
|---|---|---|
| 5136 | Domain root ACL | Any ACE addition involving replication right GUIDs |
| 4662 | Domain root | Access using DS-Replication-Get-Changes GUIDs from non-DC hosts |
