# Active Directory Honeytoken User for Password Spray Detection

## Purpose

This document defines a concise methodology for building a PowerShell-based Active Directory honeytoken user system. The goal is to create one or more controlled, non-production user accounts that should never authenticate. Any attempted use of these accounts should generate alerts for possible password spraying, brute force attacks, credential stuffing, enumeration, or attacker validation activity.

## Core Concept

A honeytoken user is a real Active Directory account intentionally created for detection. It should look believable enough to be targeted by attackers but must not provide useful access if the password is guessed or compromised.

The system should include two main PowerShell capabilities:

1. **Honeytoken Creation Script**
   - Creates the AD user.
   - Applies safe user settings.
   - Adds the user to a deny-logon security group.
   - Validates the account has no dangerous privileges.
   - Outputs documentation and metadata for monitoring.

2. **Honeytoken Monitoring Script**
   - Searches domain controller security logs for authentication events involving the honeytoken account.
   - Detects failed and successful authentication attempts.
   - Correlates source IP, workstation, failure reason, and event type.
   - Produces a report or alert-ready output.

## Recommended Account Naming

The account should look realistic but not obviously fake.

Example names:

```text
svc_backup_sync
svc_print_audit
svc_file_index
svc_report_reader
vpn.healthcheck
adm_helpdesk_temp
sql_report_reader
```

Avoid obvious names:

```text
honeypot
honeytoken
trap_account
passwordspray_alert
do_not_use
security_test
```

## Recommended User Attributes

The honeytoken user should be created with safe, controlled values.

Recommended settings:

```text
Enabled: True
Password: Long random password
PasswordNeverExpires: True or documented exception
CannotChangePassword: True
UserMustChangePasswordAtLogon: False
MemberOf: Domain Users only, plus honeytoken deny-logon group
Admin privileges: None
SPNs: None unless intentionally testing Kerberoasting detection
Delegation: Disabled
Mailbox: None unless intentionally monitoring email abuse
Interactive use: Denied
Service use: Denied
RDP use: Denied
Network logon: Denied where practical
```

Recommended descriptive fields:

```text
DisplayName: Backup Sync Service
Description: Backup synchronization service account
Department: Infrastructure
Title: Service Account
OU: Service Accounts, Legacy Users, or a controlled deception OU
```

Do not include words such as `honeypot`, `trap`, or `security` in user-visible AD fields.

## Required Safety Controls

The account must not be useful if compromised.

The creation script should verify:

```text
The user is not a member of privileged groups.
The user has no delegated AD rights.
The user has no SPNs unless explicitly configured.
The user is not trusted for delegation.
The user is not marked as sensitive-disabled incorrectly.
The user has no file share access.
The user has no application-specific access.
The user has no local administrator rights.
```

Recommended deny-logon group:

```text
GG_Honeytoken_DenyLogon
```

Recommended Group Policy user rights assignments for that group:

```text
Deny log on locally
Deny log on through Remote Desktop Services
Deny log on as a batch job
Deny log on as a service
Deny access to this computer from the network
```

The PowerShell creation script can create or validate the group, but Group Policy enforcement may need to be configured separately.

## Important Windows Event IDs

The monitoring script should search for the following events.

| Event ID | Source | Meaning |
|---:|---|---|
| 4624 | Target system / sometimes DC | Successful logon |
| 4625 | Target system / sometimes DC | Failed logon |
| 4768 | Domain Controller | Kerberos TGT requested |
| 4771 | Domain Controller | Kerberos pre-authentication failed |
| 4740 | Domain Controller | Account locked out |
| 4720 | Domain Controller | User account created |
| 4738 | Domain Controller | User account changed |
| 4728 | Domain Controller | User added to global security group |
| 4732 | Domain Controller | User added to local security group |
| 4756 | Domain Controller | User added to universal security group |

## High-Confidence Alert Conditions

Alert on any of the following for a honeytoken account:

```text
Any 4771 Kerberos pre-authentication failure
Any 4768 Kerberos TGT request
Any 4625 failed logon
Any 4624 successful logon
Any 4740 account lockout
Any group membership change involving the account
Any password reset or account modification
Any SPN addition
Any delegation setting change
```

A successful logon should be treated as critical because the account should never be used.

## Password Spray Detection Logic

A single honeytoken authentication attempt is suspicious. The monitoring script should also correlate the source with broader activity.

Useful correlation checks:

```text
Same source IP attempted multiple usernames in a short window.
Same source IP attempted the honeytoken and normal users.
Same workstation generated many failed logons.
Failures occurred against many users with the same failure reason.
Attempts occurred outside normal business hours.
Attempts came through VPN, OWA, ADFS, RD Gateway, SMB, LDAP, or domain controllers.
Failures stayed below the account lockout threshold.
Multiple honeytoken accounts were attempted.
```

Recommended thresholds:

```text
High severity: Any honeytoken authentication attempt.
Critical severity: Any successful honeytoken logon.
Medium/high correlation: Same source attempts 5 or more users within 10 minutes.
Medium/high correlation: Same source causes 10 or more failures within 30 minutes.
```

## Recommended PowerShell Creation Workflow

The creation script should perform the following steps:

```text
1. Import the ActiveDirectory module.
2. Validate the target OU exists.
3. Validate the honeytoken username does not already exist.
4. Generate a long random password.
5. Create the AD user with safe attributes.
6. Set CannotChangePassword and PasswordNeverExpires as required.
7. Disable delegation-related risks.
8. Create or validate the deny-logon security group.
9. Add the honeytoken user to the deny-logon group.
10. Validate group membership.
11. Validate the account is not privileged.
12. Validate the account has no SPNs.
13. Validate the account is not trusted for delegation.
14. Export a creation report.
15. Output SIEM/watchlist values for monitoring.
```

Suggested function names:

```text
New-ADHoneytokenUser
Test-ADHoneytokenUserSafety
Get-ADHoneytokenConfiguration
Remove-ADHoneytokenUser
```

## Recommended PowerShell Monitoring Workflow

The monitoring script should perform the following steps:

```text
1. Accept one or more honeytoken usernames.
2. Accept a time window, such as the last 24 hours.
3. Query all domain controllers or a specified list of DCs.
4. Search Security logs for relevant Event IDs.
5. Parse event fields such as TargetUserName, IpAddress, WorkstationName, LogonType, FailureCode, Status, and SubStatus.
6. Normalize results into a consistent object format.
7. Mark any successful logon as critical.
8. Correlate source IP or workstation against other failed logons in the same window.
9. Export results to CSV, JSON, Markdown, or HTML.
10. Optionally send output to a SIEM, webhook, email, or ticketing system.
```

Suggested function names:

```text
Search-ADHoneytokenAuthEvents
Get-ADHoneytokenPasswordSprayIndicators
Export-ADHoneytokenAlertReport
Test-ADHoneytokenAlerting
```

## Event Fields to Capture

The monitoring output should include:

```text
Timestamp
DomainController
EventID
HoneytokenAccount
TargetUserName
SourceIPAddress
WorkstationName
AuthenticationPackage
LogonType
FailureCode
Status
SubStatus
ProcessName
CallerComputerName
ResultSeverity
CorrelationSummary
RecommendedResponse
```

## Example Detection Rule Logic

Generic logic:

```text
IF EventID IN (4624, 4625, 4768, 4771, 4740)
AND TargetUserName IN HoneytokenAccounts
THEN Alert
```

Severity logic:

```text
IF EventID = 4624
THEN Critical

IF EventID IN (4768, 4771, 4625, 4740)
THEN High

IF source also attempted multiple other users
THEN increase severity
```

## Example Sigma-Style Rule

```yaml
title: Active Directory Honeytoken Account Authentication Attempt
id: ad-honeytoken-auth-attempt
status: experimental
description: Detects any authentication attempt against known Active Directory honeytoken accounts.
logsource:
  product: windows
  service: security
detection:
  selection_user:
    TargetUserName:
      - svc_backup_sync
      - svc_print_audit
      - vpn.healthcheck
  selection_event:
    EventID:
      - 4624
      - 4625
      - 4768
      - 4771
      - 4740
  condition: selection_user and selection_event
fields:
  - EventID
  - TargetUserName
  - IpAddress
  - WorkstationName
  - LogonType
  - FailureCode
  - Status
  - SubStatus
level: high
falsepositives:
  - Authorized test of honeytoken alerting
  - Misconfigured scanner
  - Legacy script using stale credentials
  - Identity audit tool
```

## Reporting Requirements

The system should produce a clear report showing:

```text
Honeytoken account name
DistinguishedName
OU path
Enabled status
Creation date
LastLogonTimestamp
BadPwdCount
LastBadPasswordAttempt
Group membership
SPN status
Delegation status
Privileged group membership status
Deny-logon group membership status
Recent authentication attempts
Source IPs and workstations
Severity rating
Recommended response actions
```

## Recommended Incident Response

When a honeytoken alert fires:

```text
1. Confirm the account is a honeytoken.
2. Identify the source IP, workstation, VPN session, or external service.
3. Search for other authentication attempts from the same source.
4. Identify other targeted users.
5. Check whether any logons from the source succeeded.
6. Investigate or isolate the source workstation if internal.
7. Block or restrict the source if external.
8. Reset passwords for targeted accounts if compromise is suspected.
9. Review MFA, lockout policy, smart lockout, and conditional access controls.
10. Document findings and tune detection rules if needed.
```

## Maintenance Requirements

Review honeytoken accounts regularly.

Monthly checks should verify:

```text
The account still exists.
The account is enabled if it is intended to detect active spraying.
The password has not been changed unexpectedly.
The account has no new group memberships.
The account has no SPNs.
The account is not trusted for delegation.
The account has no mailbox or application access.
The deny-logon group membership is intact.
The monitoring script still detects a controlled test event.
SIEM/watchlist entries are still accurate.
```

## Implementation Guidance

This functionality is best implemented as a detection/deception capability, not as a remediation-only feature.

Recommended module grouping:

```text
Active Directory Detection / Deception / Monitoring module
```

Possible module or command names:

```text
Invoke-ADHoneytokenAudit
New-ADPasswordSprayHoneytoken
Search-ADHoneytokenEvents
Test-ADHoneytokenAlerting
Remove-ADHoneytoken
```

## Safety Notes

The script must not create privileged honeytoken accounts by default.

The script must not store the generated password in plaintext unless explicitly requested and protected.

The script should clearly warn if the account receives:

```text
Privileged group membership
SPNs
Delegation rights
Mailbox access
VPN access
Application access
Local administrator rights
```

The script should support a dry-run or `-WhatIf` mode before creating or modifying AD objects.

## Final Design Goal

The final system should allow an administrator to safely create a believable Active Directory honeytoken user, harden it so it cannot be used productively, and continuously monitor for any authentication attempt against it. Any use of the account should be treated as a high-confidence indicator of password spraying, brute force activity, credential testing, or attacker reconnaissance.
