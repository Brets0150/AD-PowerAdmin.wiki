# Active Directory NTLMv1/NTLMv2 Audit and Remediation Dossier

## Purpose

This dossier summarizes the security risk created when an Active Directory environment allows NTLMv1 and/or broadly permits NTLMv2 authentication. It is intended to support AI-assisted code generation, audit tooling, and remediation planning.

---

## 1. Vulnerability Overview

NTLM is a legacy Microsoft challenge/response authentication protocol. In modern Active Directory environments, Kerberos should be the preferred authentication mechanism wherever possible.

The primary risk is that NTLM authentication, especially NTLMv1, can expose reusable credential material when authentication traffic is captured, coerced, relayed, or downgraded.

### High-Level Risk

If an attacker can capture or force NTLM authentication from a user, computer, or service account, they may be able to use that authentication material for credential theft, offline cracking, relay attacks, lateral movement, or privilege escalation.

### Severity Guidance

| Protocol | Risk Level | Summary |
|---|---:|---|
| LM | Critical | Extremely weak legacy authentication. Should be disabled. |
| NTLMv1 | High / Critical | Weak challenge/response protocol vulnerable to capture and offline attack. Should be disabled. |
| NTLMv2 | Medium / High | Stronger than NTLMv1 but still relayable and legacy. Should be reduced and replaced with Kerberos where possible. |
| Kerberos | Preferred | Modern AD-native authentication method. Should be preferred. |

---

## 2. Technical Explanation of Abuse

### 2.1 Credential Capture

An attacker may capture NTLM authentication through network interception or by causing a system to authenticate to an attacker-controlled host.

Common capture sources include:

- SMB authentication
- HTTP/IIS Integrated Windows Authentication
- Proxy authentication
- Printer/scanner/NAS authentication
- LLMNR/NBNS/WPAD poisoning
- Coerced authentication over SMB/RPC/WebDAV
- Legacy applications using NTLM fallback

### 2.2 Offline Cracking

NTLMv1 responses are weak enough that captured authentication can often be attacked offline. The attacker does not need continued access to the domain controller after capture.

Potential result:

- Recovery of password-equivalent material
- Recovery of NT hash
- Clear-text password recovery in weak-password scenarios
- Use of recovered material for lateral movement

### 2.3 Pass-the-Hash and Credential Reuse

In many Windows attack paths, the attacker does not need the clear-text password. A recovered NT hash may be enough to authenticate to other systems using pass-the-hash techniques.

Potential impact:

- Domain user compromise
- Service account compromise
- Local administrator compromise
- Lateral movement across servers/workstations
- Privilege escalation if privileged accounts are exposed

### 2.4 Relay Attacks

NTLM authentication can be relayed to other services if protections are missing or weak.

Common relay targets:

- SMB
- LDAP/LDAPS
- HTTP-based management portals
- IIS applications
- Internal admin tools

Important related controls:

- SMB signing
- LDAP signing
- LDAP channel binding
- Extended Protection for Authentication
- Disabling NTLM where possible
- Kerberos enforcement

### 2.5 Downgrade and Legacy Fallback

If domain controllers or servers accept NTLMv1, an attacker may attempt to force legacy negotiation or abuse systems that still fall back to NTLMv1.

The presence of NTLMv1 support is itself a weakness because one legacy client, service, or appliance can expose credentials even when most systems normally use Kerberos or NTLMv2.

---

## 3. Exact Weaknesses Exposed

The following weaknesses are created or amplified by NTLMv1/NTLMv2 usage:

- Weak legacy authentication remains enabled.
- Captured NTLMv1 responses may be cracked offline.
- Password-equivalent material may be recovered.
- Service accounts with old or non-rotated passwords become high-value targets.
- NTLM relay attacks remain possible, especially when signing/channel binding controls are weak.
- Systems using IP addresses, short names, or broken SPNs may fall back from Kerberos to NTLM.
- Legacy devices may silently use NTLMv1.
- Domain controllers accepting NTLMv1 allow weak authentication at the domain level.
- NTLMv2, while stronger, still exposes relay and legacy-authentication risk.

---

## 4. Auditing for NTLMv1/NTLMv2 Usage from Domain Controllers

### Goal

Identify systems, users, service accounts, and applications that still use NTLMv1 or NTLMv2 before enforcing blocking policies.

### Primary Event Log

Use the NTLM Operational log on each domain controller:

```text
Applications and Services Logs
└─ Microsoft
   └─ Windows
      └─ NTLM
         └─ Operational
```

### Recommended DC GPO Audit Settings

Apply to the Domain Controllers OU:

```text
Computer Configuration
└─ Windows Settings
   └─ Security Settings
      └─ Local Policies
         └─ Security Options
```

Configure:

```text
Network security: Restrict NTLM: Audit NTLM authentication in this domain
= Enable all

Network security: Restrict NTLM: Audit Incoming NTLM Traffic
= Enable auditing for all accounts
```

Optional for broader source visibility:

```text
Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers
= Audit all
```

This optional setting is most useful on member servers and workstations, not only DCs.

---

## 5. PowerShell Audit Collection Approach

### 5.1 Discover Domain Controllers

General command pattern:

```powershell
Get-ADDomainController -Filter *
```

Collect hostname values for remote log queries.

### 5.2 Query NTLM Operational Events

General command pattern:

```powershell
Get-WinEvent -ComputerName <DCName> -FilterHashtable @{
    LogName   = 'Microsoft-Windows-NTLM/Operational'
    StartTime = (Get-Date).AddDays(-30)
}
```

Recommended collection window:

```text
14 to 30 days minimum
```

Use 30+ days if monthly jobs, backup systems, scanners, or legacy scheduled tasks may only authenticate occasionally.

### 5.3 Query Security Log Supporting Events

Useful Security log event IDs:

| Event ID | Purpose |
|---:|---|
| 4624 | Successful logon; may show NTLM package details. |
| 4625 | Failed logon; useful for blocked or failed legacy authentication. |
| 4776 | DC credential validation using NTLM. Useful for identifying NTLM authentication patterns. |

General command pattern:

```powershell
Get-WinEvent -ComputerName <DCName> -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4624,4625,4776
    StartTime = (Get-Date).AddDays(-30)
}
```

### 5.4 Data to Extract

Normalize events into fields such as:

```text
DomainController
TimeCreated
EventId
SourceComputer
SourceIpAddress
UserName
DomainName
TargetServer
AuthenticationPackage
NTLMVersion
LogonType
ProcessName
Message
```

### 5.5 Recommended Report Output

Generate a summary grouped by:

```text
SourceComputer
SourceIpAddress
UserName
TargetServer
NTLMVersion
FirstSeen
LastSeen
Count
```

### 5.6 Important False-Positive Handling

Treat anonymous logons separately.

Some NTLM audit records may appear as NTLMv1 for anonymous or edge-case sessions even when they do not represent a normal named-user NTLMv1 authentication flow.

Separate these categories:

```text
ANONYMOUS LOGON
Machine accounts
Named users
Service accounts
Privileged accounts
```

Prioritize recurring named users, service accounts, and machine accounts over anonymous entries.

---

## 6. Remediation Strategy

### Recommended Remediation Order

```text
Audit → Inventory → Classify → Remediate → Pilot Blocking → Enforce Domain-Wide Blocking
```

Do not immediately block NTLM without first auditing. Legacy applications and appliances may break.

---

## 7. Disable LM and NTLMv1 via Group Policy

### Primary GPO Setting

Apply to domain controllers, member servers, and workstations after validation:

```text
Computer Configuration
└─ Windows Settings
   └─ Security Settings
      └─ Local Policies
         └─ Security Options
            └─ Network security: LAN Manager authentication level
```

Recommended secure value:

```text
Send NTLMv2 response only. Refuse LM & NTLM
```

Registry representation:

```text
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel = 5
```

Effect:

```text
Clients send NTLMv2 only.
Servers and DCs refuse LM and NTLMv1.
```

This is the main control for eliminating NTLMv1 exposure.

---

## 8. Restrict or Disable NTLMv2 Where Possible

NTLMv2 is stronger than NTLMv1 but should still be reduced or eliminated where possible.

### Domain-Level NTLM Restriction Policy

Use only after auditing and remediation:

```text
Network security: Restrict NTLM: NTLM authentication in this domain
```

Possible enforcement direction:

```text
Deny for domain accounts to domain servers
```

Use caution. This can break legacy systems that still depend on NTLM.

### Per-Server or Per-Client Restriction

Use these policies for staged rollout:

```text
Network security: Restrict NTLM: Incoming NTLM Traffic
Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers
```

Recommended progression:

```text
Audit all
Allow exceptions for known legacy dependencies
Deny selected systems
Expand enforcement
```

---

## 9. Additional Remediation Controls

### 9.1 Prefer Kerberos

Fix configurations that cause Kerberos fallback to NTLM:

- Use FQDNs instead of IP addresses.
- Avoid short-name or raw-IP access to services.
- Correct missing or duplicate SPNs.
- Configure applications for Kerberos/Negotiate.
- Use domain service accounts or gMSAs correctly.

### 9.2 Enforce SMB Signing

SMB signing reduces SMB relay risk.

Relevant GPO areas:

```text
Computer Configuration
└─ Windows Settings
   └─ Security Settings
      └─ Local Policies
         └─ Security Options
```

Settings:

```text
Microsoft network server: Digitally sign communications (always)
Microsoft network client: Digitally sign communications (always)
```

### 9.3 Enforce LDAP Signing and Channel Binding

LDAP protections reduce NTLM relay risk against domain controllers.

Recommended controls:

```text
Domain controller: LDAP server signing requirements = Require signing
LDAP channel binding = Enabled / Always where compatible
```

Validate compatibility before enforcement.

### 9.4 Disable LLMNR, NetBIOS Name Resolution, and WPAD Where Possible

These protocols are commonly abused to capture or coerce NTLM authentication.

Recommended actions:

```text
Disable LLMNR via GPO
Disable NetBIOS over TCP/IP where operationally safe
Control or disable WPAD
Use secure DNS and proper name resolution
```

### 9.5 Remediate Legacy Devices and Applications

Common sources of NTLMv1/NTLMv2 dependency:

- Printers and scanners
- NAS appliances
- Backup systems
- Legacy IIS applications
- Old Samba/Linux integrations
- Embedded systems
- Monitoring tools
- Hardcoded scripts
- Mapped drives using IP addresses

Remediation options:

```text
Upgrade firmware/software
Enable NTLMv2 or Kerberos
Replace unsupported devices
Isolate systems that cannot be fixed
Rotate exposed service account passwords
Move service accounts to gMSA where possible
```

---

## 10. Implementation Guidance for Code/Automation

A code module designed around this dossier should support the following functions:

### Audit Functions

```text
Get domain controllers
Enable/verify NTLM audit policies
Query Microsoft-Windows-NTLM/Operational logs
Query Security 4624/4625/4776 logs
Parse NTLM version indicators
Extract source host, source IP, user, target, and timestamp
Classify anonymous vs named-user/service-account events
Export normalized CSV/JSON/Markdown reports
```

### Analysis Functions

```text
Group events by source system
Group events by user/service account
Identify NTLMv1 usage
Identify recurring NTLMv2 usage
Flag privileged account usage
Flag service account usage
Flag unknown/anonymous separately
Generate remediation priority
```

### Remediation Functions

```text
Check current LAN Manager authentication level
Set LmCompatibilityLevel to 5 via GPO
Create NTLM audit GPO
Create staged NTLM deny GPO
Report systems likely to break before deny enforcement
Validate SMB signing policy
Validate LDAP signing/channel binding policy
Generate exception lists for temporary NTLM dependencies
```

---

## 11. Final Target State

The desired secure end state is:

```text
LM disabled
NTLMv1 disabled everywhere
NTLMv2 reduced to known exceptions only
Kerberos used wherever possible
SMB signing enforced
LDAP signing/channel binding enforced
LLMNR/NBNS/WPAD abuse paths reduced or disabled
Legacy devices remediated, replaced, or isolated
Domain controllers no longer accept NTLMv1
```

Minimum required NTLMv1 remediation setting:

```text
Network security: LAN Manager authentication level
= Send NTLMv2 response only. Refuse LM & NTLM
```

Strategic long-term goal:

```text
Eliminate NTLM dependency wherever possible and migrate authentication paths to Kerberos or modern authentication mechanisms.
```
