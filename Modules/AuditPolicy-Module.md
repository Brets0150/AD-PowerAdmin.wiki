# Audit Policy Management Module

## What This Module Does

The Audit Policy Management module (`AD-PowerAdmin_AuditPolicy`) provides two core capabilities:

1. **Compliance auditing** -- compares the effective audit policy settings on the local system (and optionally a remote system) against a hardened baseline for its role, reports gaps by severity, checks event log sizing, and performs domain-controller-specific checks for SACL auditing and NTLM audit configuration.

2. **GPO deployment** -- creates and configures Group Policy Objects that enforce the recommended audit policy baseline for domain controllers or standard domain-joined computers, including Advanced Audit Policy subcategory settings, event log sizing, and NTLM auditing settings.

---

## Why It Was Built

The immediate trigger was the Honeypot module: during deployment and testing it became clear that audit policy settings were not enabled on the domain. Every security event that the honeytoken depends on -- logon events, Kerberos ticket requests, account management events -- was silent. The honeytoken monitor was running but had nothing to detect.

The broader problem is systemic. Windows ships with a minimal default audit configuration. Without deliberate enforcement, critical security subcategories like Kerberos Authentication Service, Directory Service Changes, and Sensitive Privilege Use generate no events. Attackers who understand this exploit the silence: techniques like DCSync, Kerberoasting, pass-the-hash, and credential stuffing leave no trace if the relevant subcategories are not enabled.

This module was built to:
- Identify audit policy gaps before an attacker exploits them
- Provide a repeatable, GPO-enforced path to close those gaps
- Distinguish between requirements for domain controllers (which need broader and more aggressive auditing) and standard computers (which have different threat surfaces)

---

## Threat Coverage

Audit policy gaps undermine detection for several well-documented attack techniques. The specific threats that proper audit policy addresses include:

| Technique | Required Audit Subcategories |
|---|---|
| Kerberoasting | Kerberos Service Ticket Operations (4769) |
| AS-REP Roasting | Kerberos Authentication Service (4768) |
| Pass-the-Hash / NTLM relay | Credential Validation, NTLM audit settings |
| DCSync | Directory Service Replication, Sensitive Privilege Use |
| Credential dumping (LSASS) | Sensitive Privilege Use (4673, 4674) |
| Lateral movement | Logon (4624, 4625), Special Logon (4672) |
| Account creation / modification | User Account Management (4720-4738) |
| Privilege escalation | Security Group Management (4728, 4732, 4756) |
| Audit policy tampering | Audit Policy Change (4719) |
| Golden Ticket / TGT abuse | Kerberos Authentication Service, Account Logon |

See also: `Vulnerabilities/AS-REP-Roasting.md` for the AS-REP Roasting threat model.

---

## Baselines

### Standard Computer Audit Policy Baseline

Applies to domain-joined workstations and member servers.

| Category | Subcategory | Setting |
|---|---|---|
| Account Logon | Credential Validation | Success + Failure |
| Account Management | Computer Account Management | Success |
| Account Management | Other Account Management Events | Success |
| Account Management | Security Group Management | Success |
| Account Management | User Account Management | Success + Failure |
| Detailed Tracking | DPAPI Activity | Success |
| Detailed Tracking | Process Creation | Success |
| Logon/Logoff | Account Lockout | Success |
| Logon/Logoff | Logon | Success + Failure |
| Logon/Logoff | Logoff | Success |
| Logon/Logoff | Special Logon | Success |
| Logon/Logoff | Group Membership | Success |
| Logon/Logoff | Network Policy Server | Success + Failure |
| Object Access | Removable Storage | Success + Failure |
| Object Access | Other Object Access Events | Success + Failure |
| Policy Change | Audit Policy Change | Success + Failure |
| Policy Change | Authentication Policy Change | Success |
| Policy Change | Authorization Policy Change | Success + Failure |
| Policy Change | MPSSVC Rule-Level Policy Change | Success |
| Privilege Use | Sensitive Privilege Use | Failure |
| System | Security State Change | Success |
| System | Security System Extension | Success + Failure |
| System | System Integrity | Success + Failure |
| System | IPsec Driver | Success + Failure |
| System | Other System Events | Success + Failure |

**Event log size targets (Standard Computer):**

| Log | Compliance Minimum | Operational Preferred |
|---|---:|---:|
| Security | 192 MB (196,608 KB) | 1 GB (1,048,576 KB) |
| System | 32 MB (32,768 KB) | 64 MB (65,536 KB) |
| Application | 32 MB (32,768 KB) | 64 MB (65,536 KB) |
| Windows PowerShell | 64 MB (65,536 KB) | 256 MB (262,144 KB) |
| PowerShell Operational | 64 MB (65,536 KB) | 256 MB (262,144 KB) |

---

### Domain Controller Audit Policy Baseline

Domain controllers require broader auditing because they are the central point for Kerberos authentication, directory service changes, account management, and NTLM authentication. The DC baseline is a superset of the Standard Computer baseline with several additions.

| Category | Subcategory | Setting |
|---|---|---|
| Account Logon | Credential Validation | Success + Failure |
| Account Logon | Kerberos Authentication Service | Success + Failure |
| Account Logon | Kerberos Service Ticket Operations | Success + Failure |
| Account Logon | Other Account Logon Events | Success + Failure |
| Account Management | Computer Account Management | Success + Failure |
| Account Management | Distribution Group Management | Success + Failure |
| Account Management | Security Group Management | Success + Failure |
| Account Management | User Account Management | Success + Failure |
| Account Management | Other Account Management Events | Success + Failure |
| Detailed Tracking | DPAPI Activity | Success |
| Detailed Tracking | Process Creation | Success |
| DS Access | Directory Service Access | Success + Failure |
| DS Access | Directory Service Changes | Success + Failure |
| Logon/Logoff | Account Lockout | Success |
| Logon/Logoff | Logon | Success + Failure |
| Logon/Logoff | Logoff | Success |
| Logon/Logoff | Special Logon | Success |
| Logon/Logoff | Group Membership | Success |
| Logon/Logoff | Network Policy Server | Success + Failure |
| Logon/Logoff | Other Logon/Logoff Events | Success + Failure |
| Object Access | SAM | Success + Failure |
| Object Access | Other Object Access Events | Success + Failure |
| Object Access | Removable Storage | Success + Failure |
| Policy Change | Audit Policy Change | Success + Failure |
| Policy Change | Authentication Policy Change | Success + Failure |
| Policy Change | Authorization Policy Change | Success + Failure |
| Policy Change | MPSSVC Rule-Level Policy Change | Success |
| Privilege Use | Sensitive Privilege Use | Success + Failure |
| System | Security State Change | Success + Failure |
| System | Security System Extension | Success + Failure |
| System | System Integrity | Success + Failure |
| System | IPsec Driver | Success + Failure |
| System | Other System Events | Success + Failure |

**Event log size targets (Domain Controller):**

| Log | Compliance Minimum | Operational Preferred |
|---|---:|---:|
| Security | 1 GB (1,048,576 KB) | 2 GB (2,097,152 KB) |
| System | 64 MB (65,536 KB) | 256 MB (262,144 KB) |
| Application | 64 MB (65,536 KB) | 256 MB (262,144 KB) |
| Directory Service | 256 MB (262,144 KB) | 1 GB (1,048,576 KB) |
| Windows PowerShell | 256 MB (262,144 KB) | 512 MB (524,288 KB) |
| PowerShell Operational | 256 MB (262,144 KB) | 512 MB (524,288 KB) |

---

## Extra Domain Controller Checks

Beyond audit policy subcategory settings, domain controllers have two additional requirements that the module checks separately.

### Directory Service SACL Auditing

The Directory Service Access and Directory Service Changes subcategories generate no events unless System Access Control List (SACL) audit rules are configured on Active Directory objects. Enabling the subcategories in audit policy is necessary but not sufficient.

The module checks whether SACL audit rules exist on:
- The domain root object
- The Configuration partition

If no audit rules are found, the severity is Critical because DS audit policy is effectively disabled regardless of what auditpol.exe reports.

To configure SACLs manually:
1. Open ADSI Edit on a domain controller.
2. Right-click the domain root (e.g., `DC=example,DC=com`).
3. Select Properties > Security > Advanced > Auditing.
4. Add an audit rule for Everyone (or Authenticated Users) covering at minimum: Read all properties, Write all properties, Full control.
5. Repeat for the Configuration partition.

### NTLM Audit Settings

NTLM authentication events provide visibility into NTLM relay attempts, NTLM downgrade attacks, and environments still using NTLM where Kerberos should be preferred. Three registry values under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` control NTLM audit verbosity:

| Setting | Recommended Value | Effect |
|---|---|---|
| RestrictSendingNTLMTraffic | 2 (Audit all) | Logs outbound NTLM authentications (Event 8001/8002) |
| AuditNTLMInDomain | 7 (Enable all) | Logs domain NTLM authentications (Event 4004) |
| InboundNTLMTraffic | 1 (Audit all accounts) | Logs inbound NTLM authentications (Event 8003) |

The GPO deployment sets these values automatically for the DC baseline.

---

## Universal Requirement: Subcategory Override

All baselines require the following security option to be enabled:

```
Audit: Force audit policy subcategory settings (Windows Vista or later)
       to override audit policy category settings
```

Registry path: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy = 1`

Without this setting, older category-level audit policy settings in Group Policy can silently override Advanced Audit Policy subcategory settings. The result is that subcategory settings appear configured in auditpol.exe but produce no events on the endpoint. The module rates a missing or disabled override key as Critical.

The GPO deployment writes this setting into GptTmpl.inf under the Registry Values section:
```
MACHINE\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy = 4,1
```

---

## GPO Deployment

The module creates two distinct GPOs:

| GPO Name | Baseline | Auto-linked to |
|---|---|---|
| `ADPA-AuditPolicy-DomainControllers` | DomainController | `OU=Domain Controllers,<DomainDN>` |
| `ADPA-AuditPolicy-StandardComputers` | StandardComputer | Administrator-selected OU (prompted) |

Each GPO configures:
1. **Advanced Audit Policy subcategory settings** -- written to `audit.csv` in the GPO's SYSVOL path via `Set-ADPAGPOAdvancedAuditPolicy` (GPOMgr 1.5+).
2. **Subcategory override** -- written to `GptTmpl.inf` via `Set-ADPAGPOSecuritySetting`.
3. **Event log maximum sizes** -- written as ADMX Administrative Templates registry settings via `Set-ADPAGPORegistrySetting` for Security, System, Application, and Windows PowerShell logs.
4. **NTLM audit settings** -- DC GPO only; written as registry settings via `Set-ADPAGPORegistrySetting`.

GPO operations are idempotent: running "Deploy DC Baseline GPO" a second time updates an existing GPO rather than creating a duplicate. All modifications to existing GPOs follow the GPOMgr backup-before-modify contract.

After linking, run `gpupdate /force` on target systems or wait for the next Group Policy refresh interval.

---

## Competing GPO Detection

When the compliance check finds at least one non-compliant `Audit Subcategory` setting,
`Start-ADPAuditPolicyCheck` automatically scans all domain GPOs for Advanced Audit Policy
content before displaying results. This scan calls `Search-GPOContent -ContentType
AdvancedAuditPolicy` from the GPO Manager module and passes the full result set to the
display function.

Under each non-compliant `Audit Subcategory` finding, the output shows one of two things:

**Competing GPOs found:**
```
         Competing GPOs:
           GPO: 'Default Domain Policy' -> No Auditing
           GPO: 'ADPA-AuditPolicy-DomainControllers' -> Success and Failure
```
Each line names the GPO and the value it configures for that subcategory. The ADPA
enforcement GPO appears if it has the subcategory configured -- its presence alongside
a non-compliant machine reading confirms that a higher-precedence GPO is winning the
Resultant Set of Policy (RSoP) evaluation.

**No competing GPOs found:**
```
         Competing GPOs: None found -- check GPO link, security filter, or WMI filter.
```
When no GPO in the domain configures the subcategory at all, the problem is not a
value conflict -- it is a GPO application failure. Common causes: the enforcement GPO
is not linked to the OU containing the target computer, a security group filter is
excluding the computer account, or a WMI filter is blocking application.

**Performance:** The GPO scan is skipped entirely on fully-compliant systems, so there
is no overhead when all settings pass.

---

## Severity Model

| Severity | Console display | Typical cases |
|---|---|---|
| Critical | `[FAIL]` Red | Override key missing, log disabled, Kerberos/DS/Security subcategories absent |
| High | `[HIGH]` DarkYellow | DC Security log below 1 GB, key Account Management/Logon subcategories absent, DoNotOverwrite retention |
| Medium | `[WARN]` Yellow | Missing non-critical subcategories, log not found for expected role |
| Informational | `[INFO]` Cyan | Settings meet compliance minimum but are below operational preferred |
| Compliant | `[OK]` Green | Setting matches or exceeds the baseline requirement |

---

## Menu Structure

```
Main Menu
  -> Audit Policy Management [AuditPolicyMgmt]
       -> Audit Policy Compliance Check    Start-ADPAuditPolicyCheck
       -> Deploy DC Baseline GPO           New-ADPAuditPolicyGpo -Baseline DomainController
       -> Deploy Standard Computer Baseline GPO  New-ADPAuditPolicyGpo -Baseline StandardComputer
       -> Export Audit Policy Report       Export-ADPAuditPolicyReport
```

---

## Unattended / Scheduled Operation

The daily unattended job is controlled by `$global:AuditPolicyDailyCheck` in `AD-PowerAdmin_settings.ps1`.

Default value: `$false` (disabled).

When enabled, the job runs `Start-ADPAuditPolicyCheck -Unattended` on the system where AD-PowerAdmin is installed. If any non-compliant findings are found, the full findings list is exported to a CSV in the Reports directory. To enable:

```powershell
# In AD-PowerAdmin_settings.ps1
[bool]$global:AuditPolicyDailyCheck = $true
```

Then reinstall or update the scheduled task via the Installer module.

To run manually as a headless job:
```powershell
.\AD-PowerAdmin.ps1 -Unattended -JobName ADPAuditPolicyCheck
```

---

## How Advanced Audit Policy GPO Settings Work

Standard GPO security settings (account policy, lockout policy, legacy audit categories) are stored in `GptTmpl.inf` on SYSVOL. Advanced Audit Policy subcategory settings use a different file: `audit.csv`, located at:

```
\\domain\SYSVOL\domain\Policies\{GPO-GUID}\Machine\Microsoft\Windows NT\Audit\audit.csv
```

The file format is:
```
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},3,0,
```

Inclusion Setting values: `0` = No Auditing, `1` = Success, `2` = Failure, `3` = Success and Failure.

The GPOMgr module version 1.5 adds `Set-ADPAGPOAdvancedAuditPolicy` and `Get-ADPAGPOAdvancedAuditPolicy` to read and write this file. The AuditPolicy module uses these functions rather than writing to SYSVOL directly, maintaining the framework's requirement that all GPO operations route through GPOMgr.
