# SMB/Windows Admin Shares Abuse (ATT&CK T1021.002)

## Vulnerability Summary

Windows creates hidden administrative SMB shares by default to support remote administration.
These shares exist on every Windows system and are always accessible to any account with local
administrator rights on the target machine.

Attackers who obtain valid administrative credentials -- or who capture NTLM hashes -- can use
these shares to move laterally across a network, copy tools and payloads to remote systems,
and execute code without requiring additional exploits.

The shares themselves are not inherently a vulnerability. The risk is the combination of
default-enabled admin shares, credential reuse or theft, and insufficient network controls.

---

## How Admin Shares Work

Windows automatically creates the following hidden administrative shares when the Server service
starts:

| Share | Maps To | Notes |
|---|---|---|
| `ADMIN$` | `%SystemRoot%` (usually `C:\Windows`) | Always auto-created on workstations and servers |
| `C$` | Root of drive C: | One per local fixed drive |
| `D$`, `E$`, etc. | Root of additional fixed drives | Auto-created for each fixed drive |
| `IPC$` | Named pipes | Used for inter-process communication and initial authentication |
| `PRINT$` | `%SystemRoot%\System32\spool\drivers` | Present if print spooler is running |
| `SYSVOL` | Domain policy replication share | Domain controllers only |
| `NETLOGON` | Domain logon scripts | Domain controllers only |

The `AutoShareWks` (workstations) and `AutoShareServer` (servers/DCs) registry values control
whether these shares are auto-created. If either value is absent, Windows uses the default
behavior and creates the shares automatically on every service restart.

Registry path:
```
HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
AutoShareWks    REG_DWORD    0  (disabled) / 1 or absent (enabled)
AutoShareServer REG_DWORD    0  (disabled) / 1 or absent (enabled)
```

---

## Why This Matters in Active Directory Environments

Active Directory environments are high-value targets for SMB admin share abuse because:

1. **Shared credentials are common.** Local administrator accounts often share the same
   password across many machines, especially in environments without LAPS.
2. **Domain credentials are powerful.** Any domain account in the local Administrators group
   on a remote system has full admin share access to that system.
3. **Lateral movement is fast.** An attacker who compromises one machine can use its cached
   credentials to pivot to dozens of others in minutes.
4. **Domain controllers are the crown jewels.** Admin share access to a DC enables NTDS.dit
   extraction, log tampering, and persistent backdoor installation.
5. **Pass-the-hash is trivial over SMB.** NTLM authentication to SMB does not require the
   cleartext password -- a captured hash is sufficient.

---

## Attack Prerequisites

An attacker needs at least one of the following before SMB admin share abuse is viable:

- Valid plaintext credentials for a local administrator account
- A captured NTLM hash for a local administrator account (enables pass-the-hash)
- A domain account that is a member of the local Administrators group on the target
- A Kerberos ticket (TGT or service ticket) for an account with local admin rights

Network access to TCP port 445 on the target is also required.

---

## Attacker Methodology

Typical lateral movement chain using admin shares:

1. Obtain valid credentials or an NTLM hash (via credential dumping, phishing, or exploitation).
2. Enumerate reachable SMB hosts over TCP 445 (net view, nmap, AD enumeration tools, or similar).
3. Authenticate to the target's `IPC$` share to establish a session.
4. Access `ADMIN$` or `C$` to copy a payload, tool, or malware binary to the target.
5. Trigger execution using one of:
   - Service creation via Service Control Manager over named pipe (`svcctl`)
   - Scheduled task via Task Scheduler named pipe (`atsvc`)
   - WMI remote execution
   - PsExec-style tooling (copies a service binary to `ADMIN$`, creates a service, starts it)
   - Remote registry via `winreg` named pipe
6. Optionally clean up the payload or service entry to reduce forensic evidence.
7. Repeat from the newly compromised machine against additional targets.

Common tooling:
- **PsExec** -- Original Sysinternals tool; writes a service binary to `ADMIN$`
- **Open-source SMB attack frameworks** -- Python-based implementations of the same technique
- **Commercial C2 frameworks** -- Include built-in SMB lateral movement capabilities
- **AD attack path enumeration tools** -- Enumerate admin rights; identify viable SMB pivot paths
- **Credential dumping tools** -- Extract credential hashes for use in pass-the-hash attacks

---

## High-Value Targets

| Target Type | Why Targeted |
|---|---|
| Domain controllers | NTDS.dit access, log tampering, persistent backdoors, GPO manipulation |
| File servers | Mass data exfiltration, ransomware staging, credential file access |
| Backup servers | Backup deletion, ransomware staging, credential discovery |
| Management servers | Jump box access, credential harvesting, pivot point |
| Exchange servers | Email exfiltration, credential access, further lateral movement |
| Privileged access workstations | Credential theft from high-privilege sessions |
| Systems with cached admin credentials | Credential harvesting for further propagation |

---

## Common Attack Conditions

These are the conditions that make SMB admin share abuse viable or easier:

| Condition | Risk Level | Description |
|---|---|---|
| Inbound SMB allowed broadly on workstations | High | Enables workstation-to-workstation lateral movement without a server-tier pivot |
| Local admin password reuse (no LAPS) | High | One compromised credential compromises every machine sharing that password |
| Domain users or groups in local Administrators | High | Broad domain membership in local admin group enables mass lateral movement |
| Domain controllers reachable over SMB from non-admin networks | Critical | NTDS.dit theft, persistent access, and log manipulation become possible |
| AutoShare registry not restricted | Medium | Admin shares auto-recreate after service restart even if manually removed |
| NTLM allowed without controls | High | Pass-the-hash attacks do not require plaintext credentials |
| Overprivileged service accounts | High | Service account credentials can be reused for lateral movement |
| Weak or absent SMB monitoring | Medium | Lateral movement blends into normal administrative traffic without alerting |
| Admin shares enabled where not needed | Low/Medium | Increases the available attack surface for staging and execution |

---

## Detection Guidance

### Key Event IDs

| Event ID | Log | Description |
|---|---|---|
| `4624` | Security | Successful logon -- Logon Type 3 (network) is the primary indicator |
| `4625` | Security | Failed logon -- may indicate credential testing or spray |
| `4672` | Security | Special privileges assigned -- admin-level access |
| `4688` | Security | Process creation -- especially PsExec service or svchost spawned from unusual parent |
| `4697` | Security | Service installed -- PsExec and similar tools create a service |
| `4698` | Security | Scheduled task created -- alternate execution path |
| `5140` | Security | Network share accessed -- share name identifies the target |
| `5145` | Security | Detailed file share access -- includes relative path and access type |
| `5142` | Security | Network share created -- may indicate manual share creation |
| `5143` | Security | Network share modified |
| `5144` | Security | Network share deleted -- cleanup behavior post-exploitation |
| Sysmon `1` | Microsoft-Windows-Sysmon/Operational | Process creation with full command line |
| Sysmon `3` | Microsoft-Windows-Sysmon/Operational | Network connection -- pivot detection |
| Sysmon `11` | Microsoft-Windows-Sysmon/Operational | File creation -- payload drop detection |
| Sysmon `17/18` | Microsoft-Windows-Sysmon/Operational | Named pipe created/connected -- PsExec detection |

### Detection Patterns

**Admin share access from unapproved source:**
```
EventID IN (5140, 5145)
AND ShareName IN ("ADMIN$", "C$", "IPC$")
AND SourceAddress NOT IN (ApprovedAdminHosts)
AND Account NOT IN (ApprovedAdminAccounts)
```

**Share write followed by service creation (PsExec pattern):**
```
EventID = 5145 AND AccessMask contains WriteData
FOLLOWED BY EventID = 4697 (service installed)
WHERE same SourceAddress or SubjectLogonId
WITHIN 5 minutes
```

**Domain controller admin share access (treat as Critical):**
```
TargetHost IN (DomainControllers)
AND EventID IN (5140, 5145)
AND ShareName IN ("ADMIN$", "C$", "IPC$")
AND SourceAddress NOT IN (ApprovedDCAccessSources)
```

**SMB fan-out (lateral movement sweep):**
```
One SourceHost connects to TCP 445 on 5+ DestinationHosts
WITHIN a 60-second window
AND SourceHost is NOT an approved scanner, EDR agent, or deployment server
```

**Service or scheduled task created after share access:**
```
EventID = 4697 OR EventID = 4698
WHERE SubjectLogonId matches a recent Logon Type 3 event from an external source
```

### Log Sources Required

For effective detection, enable:

- **Object Access** audit policy (for 5140 and 5145) -- not enabled by default
- **Logon/Logoff** audit policy (for 4624) -- usually enabled
- **Process Creation** audit policy with command line logging (for 4688)
- **Privilege Use** audit policy (for 4672)
- **Detailed File Share** audit subcategory (for 5145) -- more granular than basic 5140

---

## Mitigation and Hardening

### 1. Deploy Windows LAPS

Windows Local Administrator Password Solution (LAPS) randomizes local administrator passwords
per machine and stores them as protected attributes in Active Directory.

- Prevents credential reuse across machines
- Rotates passwords on a configurable schedule
- Restricts password read rights to authorized accounts
- Audits password retrieval

Without LAPS, one compromised local admin credential may grant admin share access to every
machine in the environment sharing that password.

### 2. Restrict Inbound SMB with Firewall Rules

- Block workstation-to-workstation SMB (TCP 445) entirely.
- Allow SMB to servers only from approved management systems, not from all workstations.
- Restrict SMB to domain controllers to: other DCs, approved backup servers, approved admin
  systems, and approved security monitoring systems.

Implement restrictions via Windows Defender Firewall with Advanced Security or Group Policy
rather than relying solely on perimeter firewalls.

### 3. Remove Excessive Local Administrator Rights

Audit and reduce:
- Domain Users in local Administrators (remove immediately)
- Broad helpdesk or support groups with blanket local admin rights
- Service accounts in local Administrators
- Shared local administrator accounts not managed by LAPS
- Legacy or disabled accounts still present in local Administrators

### 4. Control AutoShare Registry Settings

Setting `AutoShareWks` (workstations) or `AutoShareServer` (servers and DCs) to `0` prevents
admin shares from being automatically recreated when the Server service restarts.

This does not remove currently active shares -- only prevents future auto-creation. Test
carefully before deployment; backup, monitoring, and deployment tools may depend on admin shares.

### 5. Harden SMB Protocol

- **Disable SMBv1** -- SMBv1 is exploitable (EternalBlue) and lacks signing and encryption.
- **Require SMB signing** -- Prevents relay attacks; mandatory on DCs by default but not
  enforced on workstations/member servers by default.
- **Disable SMB guest access** -- Prevents unauthenticated enumeration.
- **Restrict NTLM usage** -- Reduce NTLM authentication where Kerberos is viable to limit
  pass-the-hash viability.
- **Segment networks** -- Ensure TCP 445 is not broadly reachable across VLANs.

### 6. Monitor Admin Share Access

Enable and review Security event logs for 5140 and 5145 events. Alert on access to `ADMIN$`,
`C$`, or `IPC$` from sources outside the approved management host list. Treat domain controller
admin share access from unapproved sources as a Critical incident.

---

## Severity Guidance

| Severity | Condition |
|---|---|
| Informational | Admin shares present on a system with LAPS, restricted firewall, and no excessive local admin rights |
| Low | Admin shares present; controls are mostly in place but minor gaps exist |
| Medium | SMB exposed more broadly than necessary; LAPS partially deployed; registry not restricted |
| High | Workstations allow peer SMB; no LAPS; broad domain groups in local Administrators |
| Critical | Domain controller admin shares reachable from non-admin networks; unapproved access events detected |

---

## References and Further Reading

- MITRE ATT&CK T1021.002: Remote Services: SMB/Windows Admin Shares
  https://attack.mitre.org/techniques/T1021/002/
- Microsoft: Description of Windows administrative shares
  https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/administrative-shares-removed
- Microsoft: Windows LAPS overview
  https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview
- Microsoft: Audit Detailed File Share (enabling 5145)
  https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-detailed-file-share
- Microsoft: SMB security enhancements
  https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security
- CIS Benchmark for Windows Server 2022 -- SMB hardening recommendations
- SANS: Lateral Movement Detection with Windows Event Logs
