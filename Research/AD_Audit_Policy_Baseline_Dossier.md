# AD Power Admin - Audit Policy Baseline Dossier

## Purpose

This document defines a practical audit policy baseline for the AD Power Admin tool. The module is intended to audit the current state of Windows audit policy settings, event log storage settings, event log sizing, and related domain controller-specific audit requirements. It should also hold Group Policy templates that can enforce best-practice audit policy baselines.

The module should support at least two separate templates:

1. **Standard Computer Audit Policy Baseline**
   - Workstations
   - Member servers
   - Non-domain-controller Windows servers

2. **Domain Controller Audit Policy Baseline**
   - Domain controllers only
   - Includes Kerberos, directory service, account-management, NTLM, and domain-object auditing requirements

A third optional design goal is to support baseline modes:

- `MinimumCompliance`
- `Recommended`
- `HighSecurity`

For the first version of the module, `Recommended` should be the default.

---

## Universal Required Setting

All audit policy baselines should require the following security option:

| Setting | Recommended Value |
|---|---:|
| Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings | Enabled |

GPO path:

```text
Computer Configuration
  Windows Settings
    Security Settings
      Local Policies
        Security Options
          Audit: Force audit policy subcategory settings...
```

This setting ensures that Advanced Audit Policy subcategory settings override older category-level audit settings.

---

# Standard Computer Audit Policy Baseline

This baseline applies to domain-joined workstations and member servers.

## Standard Computer Audit Policy Settings

| Category | Subcategory | Recommended Setting | Notes |
|---|---|---:|---|
| Account Logon | Credential Validation | Success + Failure | Useful for NTLM credential validation visibility. |
| Account Logon | Kerberos Authentication Service | Not Configured / DC only | Kerberos TGT events are mainly domain-controller-side value. |
| Account Logon | Kerberos Service Ticket Operations | Not Configured / DC only | Primarily domain-controller-side value. |
| Account Logon | Other Account Logon Events | Not Configured unless needed | Enable only for a specific investigation or high-security requirement. |
| Account Management | Computer Account Management | Success | Tracks computer account changes. |
| Account Management | Other Account Management Events | Success | Tracks miscellaneous account-management events. |
| Account Management | Security Group Management | Success | Critical for local group and privileged group monitoring. |
| Account Management | User Account Management | Success + Failure | Tracks user account changes and failed account-management operations. |
| Detailed Tracking | Process Creation | Success | High-value setting, especially when command-line process auditing is also enabled. |
| Detailed Tracking | Process Termination | Not Configured | Usually high volume and lower value. |
| Detailed Tracking | DPAPI Activity | Not Configured unless needed | Can be noisy. Enable only for targeted environments. |
| Detailed Tracking | RPC Events | Not Configured | Usually too noisy for a default baseline. |
| DS Access | Directory Service Access | Not Configured | Domain controller only. |
| DS Access | Directory Service Changes | Not Configured | Domain controller only. |
| Logon/Logoff | Account Lockout | Success | Needed to identify account lockout patterns. |
| Logon/Logoff | Logoff | Success | Tracks user logoff activity. |
| Logon/Logoff | Logon | Success + Failure | Required for logon success and failure visibility. |
| Logon/Logoff | Special Logon | Success | Tracks privileged logons. |
| Logon/Logoff | Group Membership | Success | Useful for seeing group SIDs included in logons. |
| Logon/Logoff | Other Logon/Logoff Events | Not Configured unless needed | Enable in high-security environments if needed. |
| Object Access | File System | Not Configured by default | Only useful when SACLs are configured. Can be noisy. |
| Object Access | Registry | Not Configured by default | Only useful when SACLs are configured. |
| Object Access | Removable Storage | Success + Failure | Useful for endpoint control and removable media visibility. |
| Object Access | File Share | Not Configured / servers only | Enable on file servers if share access auditing is needed. |
| Object Access | Detailed File Share | Not Configured | Very noisy. Use only with filtering, WEF, or SIEM collection. |
| Object Access | Filtering Platform Connection | Not Configured | Very noisy. Usually better handled by firewall logs or EDR. |
| Object Access | Filtering Platform Packet Drop | Not Configured | Very noisy. |
| Object Access | Other Object Access Events | Success + Failure | Useful for miscellaneous object access auditing. |
| Policy Change | Audit Policy Change | Success + Failure | High-value setting for detecting audit policy changes. |
| Policy Change | Authentication Policy Change | Success | Tracks authentication policy changes. |
| Policy Change | Authorization Policy Change | Success | Tracks user rights and security policy changes. |
| Policy Change | MPSSVC Rule-Level Policy Change | Success | Tracks Windows Firewall rule changes. |
| Policy Change | Filtering Platform Policy Change | Not Configured unless needed | Can be noisy. |
| Privilege Use | Sensitive Privilege Use | Failure, optional Success | Failure should be required; success can be enabled in stronger mode. |
| Privilege Use | Non Sensitive Privilege Use | Not Configured | Very noisy and low default value. |
| System | Security State Change | Success | Tracks security state changes. |
| System | Security System Extension | Success | Tracks security package/service extension loading. |
| System | System Integrity | Success + Failure | High-value integrity and audit failure visibility. |
| System | IPsec Driver | Success + Failure | Tracks IPsec driver events. |
| System | Other System Events | Success + Failure | Tracks miscellaneous system security events. |

---

# Domain Controller Audit Policy Baseline

Domain controllers should use a stronger baseline than standard computers because they are central to authentication, Kerberos, account management, directory changes, security group changes, domain object access, lockouts, and domain-level security monitoring.

## Domain Controller Audit Policy Settings

| Category | Subcategory | Recommended Setting | Notes |
|---|---|---:|---|
| Account Logon | Credential Validation | Success + Failure | Required for NTLM credential validation visibility. |
| Account Logon | Kerberos Authentication Service | Success + Failure | Captures Kerberos TGT activity. Important for authentication abuse investigations. |
| Account Logon | Kerberos Service Ticket Operations | Success + Failure | Captures Kerberos service ticket activity. Important for Kerberoasting and lateral movement investigations. |
| Account Logon | Other Account Logon Events | Success + Failure | Stronger domain controller baseline. |
| Account Management | Computer Account Management | Success + Failure | Tracks computer account creation, modification, and deletion. |
| Account Management | Distribution Group Management | Success + Failure | Tracks distribution group changes. |
| Account Management | Security Group Management | Success + Failure | Critical for privileged group membership monitoring. |
| Account Management | User Account Management | Success + Failure | Critical for account creation, deletion, enablement, password changes, and attribute changes. |
| Account Management | Other Account Management Events | Success + Failure | Tracks miscellaneous account-management events. |
| Detailed Tracking | Process Creation | Success | Useful on domain controllers for suspicious execution visibility. |
| Detailed Tracking | Process Termination | Not Configured | Usually noisy and lower value. |
| Detailed Tracking | DPAPI Activity | Optional | Enable in high-security environments if needed. |
| Detailed Tracking | RPC Events | Not Configured | Usually too noisy. |
| DS Access | Directory Service Access | Success + Failure | Domain-controller-only setting. Required for directory object access visibility. |
| DS Access | Directory Service Changes | Success + Failure | Required for directory object modification visibility. |
| DS Access | Directory Service Replication | Optional / targeted | Enable for monitoring replication abuse or DCSync-style investigations. |
| DS Access | Detailed Directory Service Replication | Optional / targeted | High value for specific investigations, but can be noisy. |
| Logon/Logoff | Account Lockout | Success | Important for account lockout investigations. |
| Logon/Logoff | Logon | Success + Failure | Required for authentication visibility. |
| Logon/Logoff | Logoff | Success | Tracks logoff activity. |
| Logon/Logoff | Special Logon | Success | Detects privileged logon sessions. |
| Logon/Logoff | Group Membership | Success | Important for privileged context visibility. |
| Logon/Logoff | Other Logon/Logoff Events | Success + Failure | Stronger domain controller baseline. |
| Object Access | File System | Not Configured by default | Only useful with SACLs. |
| Object Access | Registry | Not Configured by default | Only useful with SACLs. |
| Object Access | SAM | Success + Failure | Useful on domain controllers for SAM/LSA-related access attempts. |
| Object Access | Other Object Access Events | Success + Failure | Recommended for miscellaneous object access visibility. |
| Object Access | Removable Storage | Success + Failure | Less important on DCs if removable media is blocked, but useful as a security control. |
| Object Access | Certification Services | Success + Failure if AD CS role | Only applies to CA servers. |
| Policy Change | Audit Policy Change | Success + Failure | Required. High value for detecting audit policy tampering or reduction. |
| Policy Change | Authentication Policy Change | Success + Failure | Stronger domain controller baseline. |
| Policy Change | Authorization Policy Change | Success | Important for user rights and security policy changes. |
| Policy Change | MPSSVC Rule-Level Policy Change | Success | Tracks firewall rule changes. |
| Policy Change | Filtering Platform Policy Change | Optional | Enable if firewall or IPsec investigations are important. |
| Privilege Use | Sensitive Privilege Use | Success + Failure | Stronger domain controller baseline. May be noisy, but DCs justify the visibility. |
| Privilege Use | Non Sensitive Privilege Use | Not Configured | Too noisy for default use. |
| System | Security State Change | Success + Failure | Tracks system security state changes. |
| System | Security System Extension | Success | Tracks security extension/service loading. |
| System | System Integrity | Success + Failure | Required for integrity and audit failure visibility. |
| System | IPsec Driver | Success + Failure | Tracks IPsec driver events. |
| System | Other System Events | Success + Failure | Tracks miscellaneous system security events. |

---

# Domain Controller Extra Audit Requirements

The module should include separate domain-controller-specific checks beyond `auditpol` output.

## Domain Object SACL Auditing

For domain controllers, audit policy alone is not enough for some directory service events. Directory object auditing depends on SACLs being configured on relevant Active Directory objects.

The module should check for SACLs on:

```text
Domain root object
Configuration partition
User objects
Group objects
Computer objects
Privileged containers and OUs
```

Suggested severity logic:

```text
Critical:
  Directory Service Access is enabled, but no relevant domain object SACL exists.

High:
  Directory Service Changes is enabled, but expected write/change operations are not audited.

Warning:
  SACLs exist but do not include expected object classes or high-value permissions.
```

## NTLM Auditing on Domain Controllers

Recommended domain-controller-only NTLM audit settings:

| Security Option | Recommended Value |
|---|---:|
| Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers | Audit all |
| Network security: Restrict NTLM: Audit NTLM authentication in this domain | Enable all |
| Network security: Restrict NTLM: Audit Incoming NTLM Traffic | Enable auditing for all accounts |

These should be treated as domain-controller-specific checks, not standard workstation checks.

---

# Event Log Size / On-Disk Storage Baseline

The module should compare both compliance minimums and operational preferred values. Compliance minimums are often too small for useful investigation, especially on domain controllers.

## Recommended Event Log Size Baseline

| Log | Standard Computer Minimum | Standard Computer Preferred | Domain Controller Minimum | Domain Controller Preferred |
|---|---:|---:|---:|---:|
| Security | 196,608 KB | 1,048,576 KB to 2,097,152 KB | 1,048,576 KB | 2,097,152 KB to 4,194,240 KB |
| System | 32,768 KB | 65,536 KB | 65,536 KB | 262,144 KB to 1,048,576 KB |
| Application | 32,768 KB | 65,536 KB | 65,536 KB | 262,144 KB to 1,048,576 KB |
| Directory Service | N/A | N/A | 262,144 KB | 1,048,576 KB |
| DNS Server | N/A unless DNS role | 65,536 KB | 262,144 KB if DNS role | 1,048,576 KB if DNS role |
| DFS Replication | N/A unless role | 65,536 KB | 65,536 KB | 262,144 KB |
| Windows PowerShell | 65,536 KB | 262,144 KB | 262,144 KB | 524,288 KB |
| PowerShell Operational | 65,536 KB | 262,144 KB | 262,144 KB | 524,288 KB |
| Task Scheduler Operational | 65,536 KB | 131,072 KB | 131,072 KB | 262,144 KB |

## Recommended Retention Mode

Recommended default:

```text
Overwrite events as needed
```

The module should warn if logs are configured as `Do not overwrite events` unless the system has a mature process for monitoring disk capacity and log collection.

## Suggested Log Size Severity Logic

```text
Critical:
  Security log below minimum.
  Security log retention is set to "Do not overwrite events" without disk monitoring.
  Security log is disabled or inaccessible.
  Advanced audit policy override is not enabled.

High:
  Domain controller Security log below 1 GB.
  Domain controller Directory Service log below 256 MB.
  Application or System log below 32 MB.
  Log retention overwrites too quickly based on observed event velocity.

Medium:
  Standard computer Security log below 1 GB but above compliance minimum.
  PowerShell logs are too small.
  Missing evidence of Windows Event Forwarding, SIEM, or central log collection.

Informational:
  System meets compliance minimums but is below the preferred operational baseline.
```

---

# GPO Paths

## Advanced Audit Policy

```text
Computer Configuration
  Policies
    Windows Settings
      Security Settings
        Advanced Audit Policy Configuration
          Audit Policies
```

## Event Log Size Settings

Preferred modern GPO path:

```text
Computer Configuration
  Policies
    Administrative Templates
      Windows Components
        Event Log Service
          Application
            Specify the maximum log file size (KB)

          Security
            Specify the maximum log file size (KB)

          System
            Specify the maximum log file size (KB)
```

Older security policy path:

```text
Computer Configuration
  Policies
    Windows Settings
      Security Settings
        Event Log
```

Recommended module behavior:

```text
Read both locations where possible.
Generate the modern Administrative Templates policy where possible.
Flag conflicting settings if both old and new paths define different values.
```

---

# PowerShell Collection Targets

The audit function should collect audit policy, event log configuration, and resultant policy information.

## Current Audit Policy

```powershell
auditpol.exe /get /category:* /r
```

## Event Log Configuration

```powershell
Get-WinEvent -ListLog Security, System, Application, 'Directory Service', 'DNS Server', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational' |
    Select-Object LogName, IsEnabled, MaximumSizeInBytes, RecordCount, FileSize, LogMode
```

## Event Log Details with Wevtutil

```powershell
wevtutil gl Security
wevtutil gl System
wevtutil gl Application
wevtutil gl "Directory Service"
wevtutil gl "Microsoft-Windows-PowerShell/Operational"
```

## Registry-Based Event Log Configuration

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security'
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System'
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application'
```

## Resultant Group Policy

```powershell
gpresult /h C:\Temp\AuditPolicy-GPResult.html
```

## System Role Detection

```powershell
(Get-CimInstance Win32_OperatingSystem).ProductType
```

Interpretation:

```text
1 = Workstation
2 = Domain Controller
3 = Server
```

---

# Suggested Internal Template Structure

The following hashtable structure can be used as a starting point for the module's built-in baselines.

```powershell
$AuditPolicyTemplates = @{
    StandardComputer = @{
        Name = 'Standard Computer Audit Policy Baseline'
        AppliesTo = @('Workstation', 'MemberServer')
        AuditPolicy = @{
            'Credential Validation' = 'SuccessAndFailure'
            'Computer Account Management' = 'Success'
            'Security Group Management' = 'Success'
            'User Account Management' = 'SuccessAndFailure'
            'Process Creation' = 'Success'
            'Account Lockout' = 'Success'
            'Logon' = 'SuccessAndFailure'
            'Logoff' = 'Success'
            'Special Logon' = 'Success'
            'Group Membership' = 'Success'
            'Removable Storage' = 'SuccessAndFailure'
            'Audit Policy Change' = 'SuccessAndFailure'
            'Authentication Policy Change' = 'Success'
            'Authorization Policy Change' = 'Success'
            'MPSSVC Rule-Level Policy Change' = 'Success'
            'Sensitive Privilege Use' = 'Failure'
            'Security State Change' = 'Success'
            'Security System Extension' = 'Success'
            'System Integrity' = 'SuccessAndFailure'
            'IPsec Driver' = 'SuccessAndFailure'
            'Other System Events' = 'SuccessAndFailure'
        }
        EventLogs = @{
            Security = 1048576
            System = 65536
            Application = 65536
            PowerShellOperational = 262144
        }
    }

    DomainController = @{
        Name = 'Domain Controller Audit Policy Baseline'
        AppliesTo = @('DomainController')
        AuditPolicy = @{
            'Credential Validation' = 'SuccessAndFailure'
            'Kerberos Authentication Service' = 'SuccessAndFailure'
            'Kerberos Service Ticket Operations' = 'SuccessAndFailure'
            'Other Account Logon Events' = 'SuccessAndFailure'
            'Computer Account Management' = 'SuccessAndFailure'
            'Distribution Group Management' = 'SuccessAndFailure'
            'Security Group Management' = 'SuccessAndFailure'
            'User Account Management' = 'SuccessAndFailure'
            'Other Account Management Events' = 'SuccessAndFailure'
            'Process Creation' = 'Success'
            'Directory Service Access' = 'SuccessAndFailure'
            'Directory Service Changes' = 'SuccessAndFailure'
            'Account Lockout' = 'Success'
            'Logon' = 'SuccessAndFailure'
            'Logoff' = 'Success'
            'Special Logon' = 'Success'
            'Group Membership' = 'Success'
            'Other Logon/Logoff Events' = 'SuccessAndFailure'
            'SAM' = 'SuccessAndFailure'
            'Other Object Access Events' = 'SuccessAndFailure'
            'Removable Storage' = 'SuccessAndFailure'
            'Audit Policy Change' = 'SuccessAndFailure'
            'Authentication Policy Change' = 'SuccessAndFailure'
            'Authorization Policy Change' = 'Success'
            'MPSSVC Rule-Level Policy Change' = 'Success'
            'Sensitive Privilege Use' = 'SuccessAndFailure'
            'Security State Change' = 'SuccessAndFailure'
            'Security System Extension' = 'Success'
            'System Integrity' = 'SuccessAndFailure'
            'IPsec Driver' = 'SuccessAndFailure'
            'Other System Events' = 'SuccessAndFailure'
        }
        EventLogs = @{
            Security = 2097152
            System = 262144
            Application = 262144
            DirectoryService = 1048576
            DnsServer = 1048576
            PowerShellOperational = 524288
        }
        ExtraChecks = @{
            RequireAdvancedAuditOverride = $true
            CheckDomainObjectSacl = $true
            CheckNtlmAuditSettings = $true
            CheckMDIRequiredEvents = $true
        }
    }
}
```

---

# Recommended Audit Report Output Format

Each audit result should be returned as a structured object and then rendered to console, HTML, Markdown, or JSON.

## Audit Policy Finding Example

```text
Setting: Audit Kerberos Authentication Service
Expected: Success and Failure
Actual:   No Auditing
Scope:    Domain Controller
Severity: Critical
Reason:   Domain controllers should log Kerberos authentication activity for investigation of authentication abuse, password spraying, and Kerberos-based attacks.
Remediation: Apply the Domain Controller Audit Policy Baseline GPO.
```

## Event Log Size Finding Example

```text
Log:      Security
Expected: >= 2,097,152 KB preferred for Domain Controllers
Actual:   196,608 KB
Severity: High
Reason:   The system meets a common compliance minimum, but the local Security log may roll over too quickly on a busy domain controller.
Remediation: Increase Security log maximum size through GPO.
```

---

# Recommended Module Functions

Suggested function names:

```powershell
Get-ADPAuditPolicyStatus
Get-ADPEventLogStorageStatus
Get-ADPAuditPolicyBaseline
Compare-ADPAuditPolicyBaseline
New-ADPAuditPolicyGpo
Set-ADPAuditPolicyGpo
Export-ADPAuditPolicyReport
Test-ADPDomainControllerAuditReadiness
Test-ADPDirectoryServiceSacl
Test-ADPNtlmAuditSettings
```

## Function Responsibilities

| Function | Purpose |
|---|---|
| Get-ADPAuditPolicyStatus | Collect current advanced audit policy settings from local or remote systems. |
| Get-ADPEventLogStorageStatus | Collect event log size, enabled state, retention mode, record count, and disk usage. |
| Get-ADPAuditPolicyBaseline | Return the selected baseline template. |
| Compare-ADPAuditPolicyBaseline | Compare current settings against Standard Computer or Domain Controller baseline. |
| New-ADPAuditPolicyGpo | Create a new GPO for the selected baseline. |
| Set-ADPAuditPolicyGpo | Apply or update audit policy and event log settings inside an existing GPO. |
| Export-ADPAuditPolicyReport | Export results to Markdown, HTML, JSON, or CSV. |
| Test-ADPDomainControllerAuditReadiness | Run all domain-controller-specific audit readiness checks. |
| Test-ADPDirectoryServiceSacl | Validate directory service object auditing and SACLs. |
| Test-ADPNtlmAuditSettings | Validate NTLM audit policy settings on domain controllers. |

---

# Implementation Notes

## Severity Model

Recommended severity values:

```text
Critical
High
Medium
Low
Informational
Compliant
```

## Finding Object Model

Suggested PowerShell object structure:

```powershell
[PSCustomObject]@{
    ComputerName = $ComputerName
    Scope = 'DomainController'
    Category = 'Account Logon'
    SettingName = 'Kerberos Authentication Service'
    ExpectedValue = 'SuccessAndFailure'
    ActualValue = 'NoAuditing'
    Status = 'NonCompliant'
    Severity = 'Critical'
    Reason = 'Domain controllers should log Kerberos authentication activity.'
    Remediation = 'Apply the Domain Controller Audit Policy Baseline GPO.'
}
```

## Red/Yellow/Green Console Output

Recommended status mapping:

```text
Compliant      = Green
Informational  = Cyan
Low            = Gray
Medium         = Yellow
High           = DarkYellow
Critical       = Red
```

## HTML/Markdown Report Sections

Recommended report sections:

```text
Executive Summary
System Role Detection
Audit Policy Comparison
Event Log Storage Comparison
Domain Controller Extra Checks
GPO Remediation Guidance
Raw Collection Data
```

---

# Final Recommendation

Build the module around two core baselines first:

```text
StandardComputer
DomainController
```

Then add three selectable modes:

```text
MinimumCompliance
Recommended
HighSecurity
```

For version one, use `Recommended` as the default mode and make domain controllers more aggressively audited than standard computers.

The module should not only check whether events are enabled or disabled. It should also check:

```text
Advanced audit policy override setting
Audit subcategory state
Event log maximum size
Event log retention mode
Event log enabled/disabled state
Event log current file size and record count
Directory Service SACL readiness on domain controllers
NTLM audit settings on domain controllers
PowerShell operational log sizing
Evidence of central log collection or forwarding, where detectable
```
