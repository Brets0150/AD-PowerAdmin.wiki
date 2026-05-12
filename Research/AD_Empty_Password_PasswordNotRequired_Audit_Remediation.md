# Active Directory Empty Password / PasswordNotRequired Vulnerability

## Purpose

This document provides concise guidance for building scripts that audit, detect, report, and remediate Active Directory accounts that may allow empty or weak password conditions through the `PasswordNotRequired` / `PASSWD_NOTREQD` flag.

## Vulnerability Summary

Active Directory accounts can be configured with the `PasswordNotRequired` flag. This maps to the `PASSWD_NOTREQD` bit in the `userAccountControl` attribute.

When this flag is enabled, the account may be allowed to exist without normal password requirements. In some environments, this can result in accounts with blank passwords or accounts that bypass expected password policy enforcement.

Important distinction:

```text
PasswordNotRequired = True does not prove the account currently has a blank password.
It means the account is allowed to bypass normal password requirements and should be treated as risky.
```

Known empty NT hash:

```text
31D6CFE0D16AE931B73C59D7E0C089C0
```

## Why It Matters

If an enabled account has an actual blank password, an attacker may authenticate as that user without knowing or cracking credentials.

Potential attacker impact:

- Domain authentication as the exposed user
- Access to file shares, internal applications, VPN, RDP, WinRM, or other AD-backed services
- Lateral movement using the account's permissions
- Privilege escalation if the account has delegated rights, local admin rights, or privileged group membership
- Expansion of attack paths through BloodHound-style relationships such as `AdminTo`, `GenericAll`, `GenericWrite`, `WriteDacl`, or `AddMember`

## Common Causes

- `PasswordNotRequired` manually enabled by an administrator
- Provisioning or IAM tools creating accounts with the flag enabled
- Automation failing to remove the flag after account creation
- Weak domain password policy allowing short or blank passwords
- Stale, disabled, or forgotten accounts retaining unsafe settings
- Pre-staged or misconfigured computer accounts

## Audit Goals

A script should identify:

- Enabled users with `PasswordNotRequired=True`
- Disabled users with `PasswordNotRequired=True`
- Privileged users with `PasswordNotRequired=True`
- Computer accounts with `PASSWD_NOTREQD` set
- Domain password policy settings that may allow weak or empty passwords
- Recent account changes related to userAccountControl updates

## User Account Discovery

### Find Enabled Users With PasswordNotRequired

```powershell
Get-ADUser -Filter {
    PasswordNotRequired -eq $true -and Enabled -eq $true
} -Properties PasswordNotRequired,Enabled,SamAccountName,UserPrincipalName,DistinguishedName,MemberOf,PasswordLastSet,LastLogonDate |
Select-Object SamAccountName,UserPrincipalName,Enabled,PasswordNotRequired,PasswordLastSet,LastLogonDate,DistinguishedName
```

### Find All Users With PasswordNotRequired

```powershell
Get-ADUser -Filter {
    PasswordNotRequired -eq $true
} -Properties PasswordNotRequired,Enabled,SamAccountName,UserPrincipalName,DistinguishedName,MemberOf,PasswordLastSet,LastLogonDate |
Select-Object SamAccountName,UserPrincipalName,Enabled,PasswordNotRequired,PasswordLastSet,LastLogonDate,DistinguishedName
```

### LDAP Filter Method

The `PASSWD_NOTREQD` flag has a decimal value of `32`.

```powershell
Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=32))" `
    -Properties userAccountControl,Enabled,PasswordNotRequired,PasswordLastSet,LastLogonDate,MemberOf |
Select-Object SamAccountName,Enabled,PasswordNotRequired,PasswordLastSet,LastLogonDate,DistinguishedName
```

## Computer Account Discovery

Computer accounts should also be checked.

```powershell
Get-ADComputer -LDAPFilter "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=32))" `
    -Properties userAccountControl,Enabled,PasswordNotRequired,PasswordLastSet,LastLogonDate |
Select-Object Name,Enabled,PasswordNotRequired,PasswordLastSet,LastLogonDate,DistinguishedName
```

## Domain Password Policy Audit

A script should check the default domain password policy.

```powershell
Get-ADDefaultDomainPasswordPolicy |
Select-Object `
    MinPasswordLength,
    ComplexityEnabled,
    PasswordHistoryCount,
    MaxPasswordAge,
    MinPasswordAge,
    LockoutThreshold,
    LockoutDuration,
    LockoutObservationWindow
```

Risk indicators:

```text
MinPasswordLength = 0
ComplexityEnabled = False
PasswordHistoryCount = 0
LockoutThreshold = 0
```

## Recommended Report Fields

Include these fields in script output:

- ObjectType
- SamAccountName / Name
- UserPrincipalName
- Enabled
- PasswordNotRequired
- PasswordLastSet
- LastLogonDate
- DistinguishedName
- PrivilegedGroupMember
- MemberOf
- RiskLevel
- RecommendedAction

## Risk Rating Logic

Suggested severity model:

```text
Critical:
Enabled privileged user with PasswordNotRequired=True

High:
Enabled standard user with PasswordNotRequired=True

Medium:
Disabled user with PasswordNotRequired=True and privileged group membership or recent activity

Low:
Disabled stale user with PasswordNotRequired=True and no known privilege

Review:
Computer account with PASSWD_NOTREQD set
```

Privileged groups to check may include:

- Domain Admins
- Enterprise Admins
- Schema Admins
- Administrators
- Account Operators
- Server Operators
- Backup Operators
- Print Operators
- DNSAdmins
- Group Policy Creator Owners

## Remediation Actions

### Remove PasswordNotRequired From One User

```powershell
Set-ADUser -Identity "username" -PasswordNotRequired $false
```

### Bulk Remove From Enabled Users

Run with `-WhatIf` first:

```powershell
Get-ADUser -Filter {
    PasswordNotRequired -eq $true -and Enabled -eq $true
} | Set-ADUser -PasswordNotRequired $false -WhatIf
```

After review:

```powershell
Get-ADUser -Filter {
    PasswordNotRequired -eq $true -and Enabled -eq $true
} | Set-ADUser -PasswordNotRequired $false
```

### Reset Password and Require Change at Next Logon

```powershell
Set-ADAccountPassword -Identity "username" -Reset -NewPassword (Read-Host "New temporary password" -AsSecureString)
Set-ADUser -Identity "username" -ChangePasswordAtLogon $true
Set-ADUser -Identity "username" -PasswordNotRequired $false
```

### Disable Unknown or Orphaned Accounts

```powershell
Disable-ADAccount -Identity "username"
Set-ADUser -Identity "username" -PasswordNotRequired $false
```

### Remove Flag From Computer Accounts

Run with `-WhatIf` first:

```powershell
Get-ADComputer -LDAPFilter "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=32))" |
Set-ADAccountControl -PasswordNotRequired $false -WhatIf
```

After review:

```powershell
Get-ADComputer -LDAPFilter "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=32))" |
Set-ADAccountControl -PasswordNotRequired $false
```

## Script Safety Requirements

Remediation scripts should include:

- `-WhatIf` or dry-run mode by default
- Confirmation prompt before changes
- Export of findings before remediation
- Export of remediation results after changes
- Clear error handling
- Logging to file
- Option to exclude accounts by name, OU, or group
- Option to exclude service accounts
- Option to target only enabled accounts
- Option to target users, computers, or both

## Detection and Monitoring

Monitor account-change events, especially Event ID `4738`, which indicates a user account was changed.

Detection should look for changes where `PasswordNotRequired` or equivalent userAccountControl values are enabled.

A scheduled audit job should run daily or weekly and produce a report of any accounts where:

```text
PasswordNotRequired=True
```

Recommended alert conditions:

- New enabled user found with `PasswordNotRequired=True`
- Privileged account found with `PasswordNotRequired=True`
- Computer account found with `PASSWD_NOTREQD`
- Domain password policy changed to allow weak or blank passwords

## Recommended Script Modes

A complete script should support these modes:

```text
AuditOnly
ReportOnly
RemediateUsers
RemediateComputers
RemediateAll
ExportCsv
ExportJson
VerboseLogging
WhatIf
```

## Recommended Output Files

Suggested outputs:

```text
AD-PasswordNotRequired-Findings.csv
AD-PasswordNotRequired-Findings.json
AD-PasswordNotRequired-RemediationLog.txt
AD-PasswordPolicy-Audit.txt
```

## Remediation Workflow

Recommended process:

1. Run audit-only mode.
2. Export findings.
3. Identify enabled and privileged accounts.
4. Review service account and application dependencies.
5. Remove `PasswordNotRequired` from affected accounts.
6. Reset passwords where appropriate.
7. Disable unknown or orphaned accounts.
8. Review and harden domain password policy.
9. Enable recurring monitoring.
10. Document exceptions with owner and expiration date.

## Developer Notes for AI Script Generation

When creating an auditing/remediation script, prioritize:

- PowerShell compatibility with the ActiveDirectory module
- Safe defaults
- Readable output
- CSV/JSON export
- Clear risk scoring
- Optional remediation
- Strong logging
- No destructive action unless explicitly requested
- Dry-run mode enabled by default

The script should never assume that `PasswordNotRequired=True` means the password is blank. It should report the condition as a dangerous misconfiguration and recommend remediation.
