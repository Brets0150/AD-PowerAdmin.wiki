# AS-REP Roasting Audit & Remediation Methodology

## Purpose

This document summarizes the Active Directory weakness commonly known as **AS-REP Roasting** and provides a concise methodology for building auditing, detection, and remediation tooling.

The key audit command is:

```powershell
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'
```

This identifies accounts with **Kerberos preauthentication disabled**.

---

## Vulnerability Summary

**AS-REP Roasting** occurs when an Active Directory user account has the setting:

```text
Do not require Kerberos preauthentication
```

In PowerShell, this is exposed as:

```powershell
DoesNotRequirePreAuth = True
```

Normally, Kerberos preauthentication requires a user to prove knowledge of their password-derived key before the Domain Controller issues Kerberos authentication material.

When preauthentication is disabled, an attacker can request an **AS-REP** response for that user without knowing the password. The response contains encrypted data derived from the user password. The attacker can capture this response and attempt to crack it offline.

This does **not** directly dump a password from the Domain Controller. It exposes crackable Kerberos material that may reveal the password if the password is weak or reused.

---

## Why It Matters

If the attacker cracks the AS-REP response, they recover the account password. The impact depends on the exposed account.

High-risk exposed accounts include:

- Privileged users
- Helpdesk users
- Server administrators
- Service accounts
- Backup accounts
- RMM or automation accounts
- Entra ID / Azure AD Connect sync-related accounts
- Accounts with SPNs
- Accounts with local administrator rights
- Accounts with delegated AD permissions

Possible attacker outcomes include:

- Initial domain credential access
- Lateral movement
- Privilege escalation
- Access to servers, shares, applications, or VPN
- Compromise of service accounts
- Domain compromise if a privileged account is exposed
- Password reuse attacks against other systems

---

## Typical Attack Chain

```text
1. Attacker gains network access to the AD environment.
2. Attacker enumerates users with Kerberos preauthentication disabled.
3. Attacker requests AS-REP responses for those users.
4. Attacker cracks the captured responses offline.
5. If cracking succeeds, attacker authenticates as the compromised user.
6. Attacker escalates based on group membership, delegation, local admin rights, or password reuse.
```

---

## Difference From Kerberoasting

| Technique | Required Condition | Target | Result |
|---|---|---|---|
| AS-REP Roasting | User has preauthentication disabled | User account | Crackable AS-REP response |
| Kerberoasting | Account has SPN | Service account | Crackable service ticket |

The audit command in this document is for **AS-REP Roasting**, not traditional Kerberoasting.

---

## Core Audit Command

```powershell
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties DoesNotRequirePreAuth |
    Select-Object Name, SamAccountName, Enabled, DistinguishedName
```

---

## Recommended Audit Script

```powershell
Import-Module ActiveDirectory

$Users = Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' `
    -Properties DoesNotRequirePreAuth, Enabled, PasswordLastSet, LastLogonDate, AdminCount, ServicePrincipalName, MemberOf |
    Select-Object `
        Name,
        SamAccountName,
        Enabled,
        DoesNotRequirePreAuth,
        PasswordLastSet,
        LastLogonDate,
        AdminCount,
        ServicePrincipalName,
        DistinguishedName

$Users | Export-Csv ".\ASREP-Roastable-Users.csv" -NoTypeInformation
$Users | Format-Table -AutoSize
```

---

## Audit Fields To Collect

Tooling should collect the following fields for each vulnerable account:

| Field | Reason |
|---|---|
| Name | Human-readable account name |
| SamAccountName | Logon name / remediation target |
| Enabled | Enabled accounts are higher risk |
| DoesNotRequirePreAuth | Confirms vulnerable setting |
| PasswordLastSet | Older passwords are higher risk |
| LastLogonDate | Recently used accounts are higher risk |
| AdminCount | Indicates protected/privileged history |
| MemberOf | Identifies privileged groups |
| ServicePrincipalName | Indicates possible service account usage |
| DistinguishedName | Identifies OU and object location |

---

## Privileged Exposure Check

```powershell
$VulnerableUsers = Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' `
    -Properties MemberOf, AdminCount, Enabled, PasswordLastSet, LastLogonDate

$VulnerableUsers |
    Where-Object {
        $_.AdminCount -eq 1 -or
        ($_.MemberOf -match 'Domain Admins|Enterprise Admins|Administrators|Account Operators|Server Operators|Backup Operators|Print Operators|DnsAdmins|Group Policy Creator Owners')
    } |
    Select-Object Name, SamAccountName, Enabled, AdminCount, PasswordLastSet, LastLogonDate, DistinguishedName
```

---

## Risk Rating Model

| Severity | Condition |
|---|---|
| Critical | Privileged account has preauthentication disabled |
| High | Enabled service, admin-adjacent, automation, backup, or RMM account exposed |
| Medium | Enabled standard user account exposed |
| Low | Disabled account exposed |
| Informational | Documented decoy account with no privileges and strong password |

---

## Detection Methodology

Monitor Domain Controller security logs for Kerberos TGT requests where preauthentication was not used.

Primary event:

```text
Event ID: 4768
Description: A Kerberos authentication ticket was requested
Log Source: Domain Controller Security Log
```

Suspicious indicators:

- `PreAuthType` is `0`, blank, or missing
- Many AS-REQ requests from one source IP
- AS-REP requests for multiple users in a short time
- Requests for accounts known to have preauthentication disabled
- Requests from unusual systems or non-domain-joined hosts
- RC4 encryption usage where AES should be expected

---

## Event Hunting Example

```powershell
$StartTime = (Get-Date).AddDays(-1)

Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4768
    StartTime = $StartTime
} | ForEach-Object {
    [xml]$Xml = $_.ToXml()

    $Data = @{}
    foreach ($Item in $Xml.Event.EventData.Data) {
        $Data[$Item.Name] = $Item.'#text'
    }

    [PSCustomObject]@{
        TimeCreated          = $_.TimeCreated
        AccountName          = $Data['TargetUserName']
        ClientAddress        = $Data['IpAddress']
        ServiceName          = $Data['ServiceName']
        ResultCode           = $Data['Status']
        TicketEncryptionType = $Data['TicketEncryptionType']
        PreAuthType          = $Data['PreAuthType']
    }
} | Where-Object {
    $_.ServiceName -eq 'krbtgt' -and
    ($_.PreAuthType -eq '0' -or [string]::IsNullOrWhiteSpace($_.PreAuthType))
} | Sort-Object TimeCreated -Descending
```

Note: Event field names can vary depending on Windows Server version and patch level. Tooling should handle missing or renamed fields gracefully.

---

## Remediation

### Disable the Vulnerable Setting

For a single account:

```powershell
Set-ADAccountControl -Identity "username" -DoesNotRequirePreAuth $false
```

For all currently exposed accounts:

```powershell
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' |
    ForEach-Object {
        Set-ADAccountControl -Identity $_.SamAccountName -DoesNotRequirePreAuth $false
    }
```

Before bulk remediation, export results and validate whether any documented legacy exception exists.

---

## Required Post-Remediation Actions

Re-enabling Kerberos preauthentication prevents future AS-REP collection, but it does not invalidate previously captured crackable material.

For every exposed account:

```text
1. Re-enable Kerberos preauthentication.
2. Reset the account password.
3. Use a long, random password.
4. Review group memberships.
5. Review delegated permissions.
6. Review recent authentication activity.
7. Verify the account no longer appears in the vulnerable account audit.
```

---

## Service Account Guidance

For service accounts:

- Prefer Group Managed Service Accounts where possible.
- Use long random passwords for non-gMSA service accounts.
- Avoid password reuse.
- Remove unnecessary group memberships.
- Remove unnecessary SPNs.
- Remove unnecessary local administrator rights.
- Document ownership and business purpose.
- Rotate passwords after remediation.

---

## Preventive Controls

Recommended hardening controls:

```text
1. Ensure no normal user accounts have DoesNotRequirePreAuth enabled.
2. Ensure no privileged accounts have DoesNotRequirePreAuth enabled.
3. Require approval and documentation for any exception.
4. Use long, random passwords for service accounts.
5. Migrate eligible services to gMSA.
6. Monitor Event ID 4768 for preauthentication anomalies.
7. Monitor Event ID 4738 for account changes.
8. Monitor Event ID 5136 for directory object changes where Directory Service Changes auditing is enabled.
9. Alert when userAccountControl is changed to disable Kerberos preauthentication.
10. Reduce or eliminate RC4 Kerberos usage after compatibility testing.
```

---

## Change Monitoring

Attackers with account-management rights may enable `DoesNotRequirePreAuth`, roast the account, and then disable the setting again.

Monitor for changes to:

```text
userAccountControl
DoesNotRequirePreAuth
Account options
Privileged user objects
Service account objects
```

Important event IDs:

| Event ID | Purpose |
|---|---|
| 4738 | User account changed |
| 5136 | Directory object modified |
| 4768 | Kerberos TGT requested |

---

## Exception Handling

Any account that must retain this setting should have a formal exception record containing:

- Business justification
- Application owner
- Technical owner
- Expiration/review date
- Password rotation schedule
- Group membership review
- Delegation review
- Confirmation that the account is not privileged
- Confirmation that the password is long and random
- Detection rule coverage

Exceptions should be rare.

---

## Recommended Tool Workflow

A scripting tool should perform the following workflow:

```text
1. Query AD for accounts where DoesNotRequirePreAuth = True.
2. Enrich each account with status, password age, logon activity, SPNs, AdminCount, and group membership.
3. Assign a severity rating.
4. Export findings to CSV, JSON, or HTML.
5. Highlight privileged or service-account exposure.
6. Optionally check recent 4768 events for suspicious AS-REP activity.
7. Provide remediation commands.
8. Optionally remediate by setting DoesNotRequirePreAuth to False.
9. Require password reset tracking for remediated accounts.
10. Re-run audit to verify closure.
```

---

## Final Desired State

```text
No enabled production account has Kerberos preauthentication disabled.
No privileged account has Kerberos preauthentication disabled.
No service account has Kerberos preauthentication disabled without a documented exception.
All previously exposed account passwords have been reset.
Event ID 4768 is monitored on Domain Controllers.
Account changes affecting userAccountControl are monitored.
RC4 usage is reduced or eliminated where possible.
Service accounts use gMSA where possible.
Recurring audits are scheduled and reviewed.
```
