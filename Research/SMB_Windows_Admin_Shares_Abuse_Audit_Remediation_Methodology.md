# SMB Windows Administrative Shares Abuse Audit & Remediation Methodology

## Purpose

This document summarizes how attackers abuse Windows SMB administrative shares in Active Directory environments and provides concise guidance for building an audit, detection, reporting, and safe remediation module.

Primary focus:

- SMB / Windows administrative shares
- Lateral movement through `ADMIN$`, `C$`, `IPC$`, and related hidden shares
- Misuse of privileged credentials for remote file staging and execution
- Defensive auditing and remediation workflows

Associated ATT&CK technique:

- `T1021.002 - Remote Services: SMB/Windows Admin Shares`

---

## Vulnerability Summary

Windows creates hidden administrative SMB shares by default for remote administration.

Common administrative shares:

| Share | Purpose |
|---|---|
| `ADMIN$` | Maps to the Windows directory, commonly `C:\Windows` |
| `C$`, `D$` | Root of local fixed drives |
| `IPC$` | Named pipes and inter-process communication |
| `PRINT$` | Printer driver sharing |
| `SYSVOL` | Domain policy/script replication on domain controllers |
| `NETLOGON` | Domain logon scripts on domain controllers |

The shares themselves are not always a vulnerability. The risk occurs when attackers obtain credentials with administrative access and can reach SMB over the network.

Attackers commonly use these shares to:

- Move laterally between systems
- Copy tools or malware to remote hosts
- Execute payloads through services, scheduled tasks, WMI, or PsExec-style behavior
- Access sensitive files on servers or domain controllers
- Stage ransomware or credential dumping tools
- Abuse reused local admin credentials or pass-the-hash access

---

## Common Attack Conditions

Audit for these conditions:

| Condition | Risk |
|---|---|
| Inbound SMB allowed broadly on workstations | Enables workstation-to-workstation lateral movement |
| Local admin password reuse | One compromised local admin can compromise many systems |
| No Windows LAPS coverage | Local admin credentials may be shared, stale, or uncontrolled |
| Domain users/groups in local Administrators | Excessive admin access enables SMB admin share abuse |
| Overprivileged service accounts | Service credentials can be reused for lateral movement |
| Domain controllers reachable over SMB from broad networks | Increases risk of credential database theft |
| Weak SMB monitoring | Attack activity may blend into normal administration |
| Admin shares enabled where not needed | Increases available staging paths |
| NTLM allowed without strong controls | Enables pass-the-hash and related abuse paths |

---

## Attacker Methodology

Typical abuse chain:

1. Obtain valid credentials or NTLM hash.
2. Identify reachable SMB hosts over TCP `445`.
3. Connect to administrative share such as `ADMIN$`, `C$`, or `IPC$`.
4. Copy payload, script, or tool to remote system.
5. Trigger execution using one of:
   - Service creation
   - Scheduled task
   - WMI
   - PsExec-like tooling
   - Remote management tooling
6. Remove payload or service to reduce evidence.
7. Repeat across additional systems.

High-risk targets:

- Domain controllers
- File servers
- Backup servers
- Management servers
- Privileged access workstations
- Systems with cached admin credentials

---

## Audit Methodology

### 1. Enumerate Administrative Shares

Check for hidden administrative shares.

```powershell
Get-SmbShare |
Where-Object { $_.Name -match '\$$' } |
Select-Object Name, Path, Description, ShareState
```

Remote inventory example:

```powershell
$Computers = Get-ADComputer -Filter 'Enabled -eq $true' | Select-Object -ExpandProperty Name

foreach ($Computer in $Computers) {
    try {
        Invoke-Command -ComputerName $Computer -ScriptBlock {
            Get-SmbShare |
            Where-Object { $_.Name -match '\$$' } |
            Select-Object @{n='ComputerName';e={$env:COMPUTERNAME}}, Name, Path, Description
        } -ErrorAction Stop
    }
    catch {
        [pscustomobject]@{
            ComputerName = $Computer
            Status       = 'UnableToQuery'
            Error        = $_.Exception.Message
        }
    }
}
```

---

### 2. Check AutoShare Registry Settings

Workstations:

```powershell
Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' |
Select-Object AutoShareWks
```

Servers:

```powershell
Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' |
Select-Object AutoShareServer
```

Interpretation:

| Value | Meaning |
|---|---|
| Missing | Default Windows behavior; admin shares usually enabled |
| `0` | Automatic admin shares disabled, except `IPC$` and manual shares |
| `1` | Automatic admin shares enabled |

---

### 3. Audit SMB Firewall Exposure

Check inbound SMB firewall rules.

```powershell
Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' |
Get-NetFirewallPortFilter |
Where-Object { $_.LocalPort -in 445,139 }
```

Check rule scope:

```powershell
Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' |
Get-NetFirewallAddressFilter |
Select-Object InstanceID, LocalAddress, RemoteAddress
```

High-risk findings:

| Finding | Severity |
|---|---|
| Workstations allow inbound SMB from all domain networks | High |
| Workstations allow SMB from peer workstation VLANs | High |
| Domain controllers allow SMB from non-admin networks | Critical |
| Servers allow SMB from unnecessary user subnets | Medium/High |

---

### 4. Audit Local Administrator Membership

```powershell
Get-LocalGroupMember -Group 'Administrators'
```

Remote example:

```powershell
Invoke-Command -ComputerName $Computer -ScriptBlock {
    Get-LocalGroupMember -Group 'Administrators' |
    Select-Object @{n='ComputerName';e={$env:COMPUTERNAME}}, Name, ObjectClass, PrincipalSource
}
```

Flag these as risky:

- `Domain Users` in local Administrators
- Broad helpdesk groups with unrestricted admin rights
- Service accounts in local Administrators
- Shared local administrator accounts
- Disabled or stale admin accounts still present
- Unapproved domain groups with local admin access

---

### 5. Audit Windows LAPS Coverage

Check for LAPS password expiration attributes.

```powershell
Get-ADComputer -Filter * -Properties msLAPS-PasswordExpirationTime |
Select-Object Name, msLAPS-PasswordExpirationTime
```

Flag:

| Condition | Severity |
|---|---|
| No LAPS attribute present | High |
| Password expiration missing | High |
| Password expiration stale | Medium/High |
| LAPS deployed only to some systems | Medium |
| Broad LAPS password retrieval permissions | High |

---

## Detection Methodology

Collect and correlate these events:

| Event ID | Description |
|---|---|
| `4624` | Successful logon, especially Logon Type 3 |
| `4625` | Failed logon |
| `4672` | Special privileges assigned |
| `4688` | Process creation |
| `4697` | Service installed |
| `4698` | Scheduled task created |
| `5140` | Network share accessed |
| `5142` | Network share created |
| `5143` | Network share modified |
| `5144` | Network share deleted |
| `5145` | Detailed network share access |
| Sysmon `1` | Process creation |
| Sysmon `3` | Network connection |
| Sysmon `11` | File creation |
| Sysmon `17/18` | Named pipe created/connected |

Recommended detections:

### Admin Share Access From Unapproved Source

```text
EventID IN (5140, 5145)
AND ShareName IN ("ADMIN$", "C$", "IPC$")
AND SourceHost NOT IN ApprovedAdminHosts
AND Account NOT IN ApprovedAdminAccounts
```

### Admin Share Write Followed By Service Creation

```text
File write to ADMIN$ or C$
FOLLOWED BY EventID 4697 or service-control activity
WITH same account or source host
WITHIN 5 minutes
```

### Process Command Line References Admin Share

```text
ProcessCommandLine CONTAINS "ADMIN$"
OR ProcessCommandLine CONTAINS "C$"
OR ProcessCommandLine CONTAINS "IPC$"
```

### SMB Fan-Out Behavior

```text
One SourceHost connects to TCP 445 on many DestinationHosts
WITHIN a short time window
AND SourceHost is not an approved scanner, EDR, or deployment server
```

### Domain Controller Admin Share Access

```text
TargetHost IN DomainControllers
AND EventID IN (4624, 5140, 5145)
AND ShareName IN ("ADMIN$", "C$", "IPC$")
AND SourceHost NOT IN ApprovedDCAccessSources
```

Treat unapproved domain controller admin share access as critical.

---

## Remediation Methodology

### 1. Restrict Inbound SMB

Preferred first mitigation:

- Block workstation-to-workstation SMB.
- Allow SMB only from approved management systems.
- Restrict server SMB access to required source networks.
- Restrict domain controller SMB access to approved admin, backup, monitoring, and DC systems.

### 2. Deploy Windows LAPS

Use Windows LAPS to:

- Randomize local admin passwords
- Rotate passwords regularly
- Prevent local admin credential reuse
- Restrict password retrieval rights
- Audit password reads

### 3. Remove Excessive Local Admin Rights

Remove or reduce:

- Domain users in local Administrators
- Broad admin groups
- Unneeded service accounts
- Shared local admin accounts
- Legacy admin accounts

### 4. Harden SMB

Recommended hardening:

- Disable SMBv1
- Require SMB signing where practical
- Disable guest SMB access
- Restrict anonymous enumeration
- Reduce NTLM usage where possible
- Segment networks so TCP `445` is not broadly reachable

### 5. Disable Administrative Shares Only Where Safe

Disabling admin shares can break management, backup, deployment, or security tooling.

Only disable after testing.

Registry paths:

```text
HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
AutoShareWks    REG_DWORD    0
AutoShareServer REG_DWORD    0
```

Do not assume this disables `IPC$` or manually created shares.

---

## Safe Remediation Workflow

The module should use a safe, staged process:

1. Audit current state.
2. Classify host type:
   - Workstation
   - Member server
   - Domain controller
   - File server
   - Management server
3. Identify approved SMB sources.
4. Generate findings and remediation recommendations.
5. Require confirmation before changes.
6. Backup current configuration.
7. Apply low-risk changes first:
   - Firewall restrictions
   - Local admin cleanup
   - LAPS validation
8. Apply higher-risk changes only when explicitly approved:
   - Disabling admin shares
   - Changing SMB/NTLM policies
9. Validate access and logging.
10. Provide rollback instructions.

---

## Reporting Fields

Recommended report schema:

```yaml
FindingName: SMB Administrative Share Abuse Exposure
Technique: T1021.002 - SMB/Windows Admin Shares
ComputerName: HOSTNAME
HostType: Workstation | Server | DomainController | FileServer
AffectedShare: ADMIN$ | C$ | IPC$ | Other
FindingCategory:
  - AdminSharePresent
  - SMBReachable
  - ExcessiveLocalAdmin
  - MissingLAPS
  - StaleLAPS
  - BroadFirewallScope
  - SuspiciousAdminShareAccess
Severity: Informational | Low | Medium | High | Critical
Evidence:
  - Share inventory
  - Firewall rules
  - Registry values
  - Local administrator membership
  - LAPS status
  - Event log evidence
Risk:
  - Lateral movement
  - Payload staging
  - Remote execution
  - Credential theft
  - Ransomware propagation
Recommendation:
  - Restrict inbound SMB
  - Deploy or repair LAPS
  - Remove excessive local admins
  - Monitor admin share access
  - Disable admin shares only if operationally safe
Rollback:
  - Restore firewall rule backup
  - Restore registry value backup
  - Restore local group membership backup
```

---

## Severity Guidance

| Severity | Condition |
|---|---|
| Informational | Admin shares present but restricted and expected |
| Low | Admin shares present on low-risk systems with proper controls |
| Medium | SMB exposed more broadly than necessary |
| High | Workstations allow peer SMB or lack LAPS/local admin controls |
| Critical | Domain controller admin shares reachable or accessed from unapproved systems |

---

## Recommended Module Design

Suggested module name:

```text
Invoke-ADAdminShareExposureAudit
```

Suggested functions:

```text
Get-ADAdminShareInventory
Test-ADAdminShareRegistryPolicy
Test-ADSMBFirewallExposure
Get-ADLocalAdminExposure
Test-ADLAPSCoverage
Search-ADAdminShareAccessEvents
New-ADAdminShareExposureReport
Invoke-ADAdminShareSafeRemediation
Restore-ADAdminShareRemediationBackup
```

The module should integrate with existing AD security modules for:

- LAPS auditing
- Local administrator auditing
- Firewall/GPO review
- Domain controller hardening
- Event log detection
- Security reporting

---

## Implementation Notes

The script should be defensive and non-destructive by default.

Default mode:

```text
AuditOnly
```

Optional modes:

```text
AuditOnly
ReportOnly
RemediateWithPrompt
RemediateApproved
Rollback
```

Do not automatically disable administrative shares without explicit approval.

Recommended output formats:

- Console summary
- CSV
- JSON
- Markdown report
- HTML report if supported by framework

---

## AI Development Prompt

Build an Active Directory auditing and remediation module for SMB Windows administrative share abuse.

The module should audit administrative shares, SMB firewall exposure, local administrator membership, Windows LAPS coverage, registry AutoShare settings, and relevant event logs. It should detect risky conditions that enable lateral movement through `ADMIN$`, `C$`, `IPC$`, and related SMB paths.

The module must produce structured findings with severity, evidence, risk, recommendations, and rollback guidance. Remediation must be safe, reversible, and confirmation-based. Do not disable administrative shares automatically unless explicitly approved. Prioritize restricting inbound SMB, deploying LAPS, reducing local admin rights, and improving detection coverage.
