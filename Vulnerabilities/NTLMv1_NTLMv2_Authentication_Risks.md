# NTLMv1 and NTLMv2 Authentication Risks

## Overview

NTLM (NT LAN Manager) is a legacy Microsoft challenge/response authentication protocol. In modern Active Directory environments, Kerberos is the preferred authentication mechanism. NTLM authentication, particularly NTLMv1, exposes credential material in ways that can enable credential theft, lateral movement, and privilege escalation.

| Protocol | Risk Level | Notes |
|---|---|---|
| LM | Critical | Extremely weak legacy authentication. Should be disabled everywhere. |
| NTLMv1 | High / Critical | Weak challenge/response protocol vulnerable to offline cracking and pass-the-hash. |
| NTLMv2 | Medium / High | Stronger than NTLMv1 but still relayable. Should be reduced and replaced with Kerberos. |
| Kerberos | Preferred | Modern AD-native authentication. Should be used wherever possible. |

---

## Attack Vectors

### Credential Capture

An attacker who can capture or coerce NTLM authentication traffic obtains challenge/response material that can be cracked or relayed. Common capture paths include:

- SMB authentication
- HTTP/IIS Integrated Windows Authentication
- Proxy authentication
- LLMNR, NBNS, and WPAD poisoning
- Coerced authentication (PrinterBug, PetitPotam, WebDAV coerce)
- Legacy application NTLM fallback
- Printer, scanner, NAS, and appliance authentication

### Offline Cracking

NTLMv1 challenge/response material is computationally weak. After capture, an attacker can recover:

- Password-equivalent NT hash
- Clear-text password in weak-password scenarios
- Credential material usable for pass-the-hash without continued domain access

NTLMv2 is significantly stronger but is still vulnerable to offline attack against weak passwords.

### Pass-the-Hash and Lateral Movement

A recovered NT hash frequently does not require the clear-text password. It can be used to authenticate to other systems directly, enabling:

- Domain user account compromise
- Service account compromise
- Local administrator compromise
- Lateral movement across servers and workstations
- Privilege escalation if a privileged account is exposed

### Relay Attacks

NTLM authentication can be relayed from a captured or coerced source to a different target service if relay protections are absent.

Common relay targets:

- SMB (without SMB signing)
- LDAP/LDAPS (without LDAP signing and channel binding)
- HTTP-based management interfaces
- IIS applications

### Downgrade and Legacy Fallback

If any domain controller or member server accepts NTLMv1, a single legacy client or appliance can expose credential material even when most systems normally use Kerberos or NTLMv2. The presence of NTLMv1 support in the domain is itself a weakness.

Systems that fall back from Kerberos to NTLM include:

- Systems accessing services by IP address instead of FQDN
- Systems accessing services by NetBIOS short name
- Systems with broken or missing SPNs
- Legacy applications hardcoded to NTLM
- Systems where Kerberos service tickets fail silently

---

## Weaknesses Exposed

- Weak legacy authentication remains enabled domain-wide.
- Captured NTLMv1 responses can be cracked offline.
- Password-equivalent NT hash material may be recovered.
- Service accounts with non-rotating or weak passwords become high-value targets.
- NTLM relay attacks succeed when SMB signing and LDAP channel binding are not enforced.
- Domain controllers accepting NTLMv1 allow weak authentication at the domain boundary.
- NTLMv2, while stronger, still exposes relay and legacy-fallback risk.

---

## Windows Event Logs for NTLM Auditing

### NTLM Operational Log (Primary)

```
Applications and Services Logs
  Microsoft
    Windows
      NTLM
        Operational
```

This log records NTLM authentication activity when audit policy is enabled. It is not populated by default. The following registry values must be configured (typically via GPO on domain controllers):

| Registry Value | Path | Effect |
|---|---|---|
| AuditNTLMInDomain | HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters | Audits NTLM authentication in this domain (7 = all) |
| AuditReceivingNTLMTraffic | HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0 | Audits incoming NTLM traffic (2 = all accounts) |

### Security Log (Supporting)

| Event ID | Purpose |
|---|---|
| 4624 | Successful logon; shows authentication package |
| 4625 | Failed logon; useful for blocked legacy authentication |
| 4776 | Domain controller NTLM credential validation |

Allow 14 to 30 days of audit data collection before analyzing patterns or enforcing blocking policies. Some systems authenticate infrequently (monthly backups, scanners, scheduled tasks) and may not appear in shorter windows.

---

## Remediation Controls

### Disable LM and NTLMv1

The primary control for eliminating NTLMv1 is the LAN Manager authentication level policy.

```
Computer Configuration
  Windows Settings
    Security Settings
      Local Policies
        Security Options
          Network security: LAN Manager authentication level
```

Recommended value: **Send NTLMv2 response only. Refuse LM and NTLM**

Registry representation:

```
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel = 5
```

Effect: Clients send NTLMv2 only. Domain controllers refuse LM and NTLMv1.

Apply to all computers -- domain controllers, member servers, and workstations.

### Restrict Domain-Level NTLM Authentication

After auditing and remediating legacy dependencies, restrict all domain NTLM authentication:

```
Network security: Restrict NTLM: NTLM authentication in this domain
```

Registry representation:

```
HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\RestrictNTLMInDomain
```

Values:

| Value | Effect |
|---|---|
| 1 | Deny for domain accounts to domain servers |
| 3 | Deny for all domain accounts |
| 5 | Deny for domain accounts to domain and remote servers |
| 7 | Deny all |

Start with value 1 and escalate after validating no breakage.

### Supporting Controls

- **SMB signing** -- prevents NTLM relay over SMB. See the SMB-Signing-Not-Required vulnerability dossier.
- **LDAP signing and channel binding** -- prevents NTLM relay to LDAP on domain controllers.
- **Disable LLMNR, NBNS, and WPAD** -- removes common coerce and capture paths.
- **Fix SPN misconfigurations** -- prevents Kerberos fallback to NTLM.
- **Use FQDNs instead of IP addresses** -- Kerberos cannot authenticate to IP addresses.
- **Rotate service account passwords** -- reduces value of captured NTLM material.
- **Migrate service accounts to gMSA** -- eliminates static password exposure.

---

## Remediation Order

```
Audit -> Inventory -> Classify -> Remediate Dependencies -> Pilot Blocking -> Enforce Domain-Wide
```

Do not block NTLM before auditing. Legacy applications, printers, scanners, NAS appliances, and embedded systems may depend on NTLM and will break silently or with authentication errors.

Common legacy NTLM sources:

- Printers and multifunction devices
- NAS appliances and file servers
- Backup agents
- Legacy IIS applications
- Old Samba and Linux integrations
- Monitoring tools with hardcoded credentials
- Mapped drives using IP addresses
- Embedded systems and IoT devices

---

## Target Security State

The desired end state for an AD environment:

- LM authentication disabled everywhere
- NTLMv1 refused by all domain controllers and member servers
- NTLMv2 restricted to known, documented exceptions
- Kerberos used for all domain authentication paths
- SMB signing enforced on all systems
- LDAP signing and channel binding enforced on domain controllers
- LLMNR, NBNS, and WPAD disabled or controlled
- All legacy NTLM-dependent devices remediated, replaced, or isolated
