# PasswordNotRequired Audit

## What It Does

The PasswordNotRequired audit capability is part of `AD-PowerAdmin_PasswordsCtl`. It audits
Active Directory for user and computer accounts that have the `PasswordNotRequired`
(`PASSWD_NOTREQD`) flag set. This flag allows an account to exist without a password that
meets the domain password policy, which in some configurations permits authentication without
any credential.

Capabilities:

- **Risk-rated discovery** -- finds all affected user and computer accounts domain-wide and
  classifies each as Critical, High, Medium, Low, or Review based on account state and
  privilege level.
- **Interactive remediation** -- displays the full audit report, requires explicit `YES`
  confirmation, then clears the flag from user accounts. Computer accounts are identified
  but require manual review before changes are made.
- **Daily unattended monitoring** -- a scheduled daily job that exports a dated CSV to
  `Reports/` and emails the administrator if Critical or High risk accounts are found.
- **Integration with AD Security Best Practices** -- the comprehensive `Test-ADSecurityBestPractices`
  audit automatically includes a PasswordNotRequired summary when `AD-PowerAdmin_PasswordsCtl`
  is loaded.

## Why It Was Built

The `PASSWD_NOTREQD` flag is a known Active Directory misconfiguration that can be exploited
to allow domain authentication without a password. It may be set intentionally by an attacker
who has already compromised an account, left behind by provisioning automation that fails to
clean up after itself, or inherited by stale accounts from legacy configurations.

An enabled, privileged account with this flag represents a Critical-severity risk: an attacker
who discovers it can authenticate as a Domain Admin or Enterprise Admin without a credential.
This is not a theoretical attack; it is a direct authentication bypass against one of the
most sensitive objects in the domain.

See the vulnerability dossier for full background:
[Vulnerabilities/ad_passwd_notreqd](Vulnerabilities/ad_passwd_notreqd)

## Module

These functions live in `AD-PowerAdmin_PasswordsCtl`. No separate module file is required.

## Menu Location

```
Main Menu
  -> Password Management
       -> PasswordNotRequired Audit
       -> PasswordNotRequired Remediation
```

## Functions

### Get-PasswordNotRequiredAccounts

Core discovery function. Returns a `PSCustomObject[]` with one entry per affected account.
Called by the other functions in this area and by `Test-ADSecurityBestPractices` in the
Audits module.

Output fields:

| Field | Description |
|---|---|
| ObjectType | User or Computer |
| SamAccountName | Account name |
| UserPrincipalName | UPN (users only) |
| Enabled | Whether the account is currently enabled |
| PasswordNotRequired | Always true for returned objects |
| PasswordLastSet | Date the password was last changed |
| LastLogonDate | Date of last logon |
| DistinguishedName | Full LDAP path |
| PrivilegedGroupMember | True if the account is in a high-privilege group |
| MemberOf | Semicolon-separated list of direct group memberships |
| RiskLevel | Critical, High, Medium, Low, or Review |
| RecommendedAction | Specific remediation guidance for this finding |

Risk level logic:

| Condition | Risk Level |
|---|---|
| Enabled user in a high-privilege group | Critical |
| Enabled standard user | High |
| Disabled user that is privileged or logged in within 90 days | Medium |
| Disabled stale user with no known privilege | Low |
| Computer account | Review |

Privileged groups checked: Domain Admins, Enterprise Admins, Schema Admins, Administrators,
Backup Operators, Account Operators, Server Operators, Domain Controllers, Print Operators,
Replicator, Enterprise Key Admins, Key Admins, DNSAdmins, Group Policy Creator Owners.

### Get-PasswordNotRequiredAudit

Interactive audit function called from the menu. Invokes `Get-PasswordNotRequiredAccounts`,
displays the full risk-rated report to the console, and calls `Export-AdPowerAdminData` to
offer CSV export to `Reports/`.

### Start-PasswordNotRequiredRemediation

Interactive remediation function. Displays the full audit report, then requires the operator
to type `YES` (exact) before clearing `PasswordNotRequired` from affected user accounts.

Safety properties:
- The audit report is always shown before any change is offered.
- The operator must type `YES` exactly. Empty input, `Y`, `y`, or anything else cancels
  with no changes made.
- Every operation (success and failure) is logged and exported via `Export-AdPowerAdminData`.
- Computer accounts are never modified automatically. They are listed with manual
  remediation instructions after the user account phase completes.
- Passwords are not touched; only the flag is cleared.

### Start-DailyPasswordNotRequiredAudit

Unattended daily job. Controlled by the `$global:PasswordNotRequiredAudit` feature flag
in `AD-PowerAdmin_settings.ps1`. When enabled:

1. Calls `Get-PasswordNotRequiredAccounts`.
2. Exports a dated CSV to `Reports/AD-PasswordNotRequired-Daily-<date>.csv`.
3. If any Critical or High findings exist, sends an email to `$global:ReportAdminEmailTo`
   with a summary of affected accounts and a path to the CSV.

## Settings

One setting in `AD-PowerAdmin_settings.ps1` controls the daily job:

```powershell
[bool]$global:PasswordNotRequiredAudit = $true
```

Set to `$false` to disable the daily unattended job. The interactive menu options remain
available regardless of this flag.

## Integration with Test-ADSecurityBestPractices

`Test-ADSecurityBestPractices` in the Audits module includes a PasswordNotRequired summary
section. It calls `Get-PasswordNotRequiredAccounts` directly (no export prompt) and reports
counts by risk level with a pointer to the Password Management sub-menu for full details and
remediation.

If `AD-PowerAdmin_PasswordsCtl` is not loaded, this section displays `[SKIP]` and does not fail.

## Notes on the Empty Password Check

This feature detects the `PasswordNotRequired` flag as a misconfiguration. It does not
verify whether an account currently has a blank password. Those are two distinct checks:

- **This feature** identifies accounts that are allowed to bypass password policy.
- **The Password Audit** (DSInternals + HIBP) identifies accounts whose actual NT hash
  matches the known empty-password hash `31D6CFE0D16AE931B73C59D7E0C089C0`.

Both checks should be run. An account can have the flag set with a strong password, and an
account can have a blank password without the flag set (if the domain password policy permits
it). Running both audits provides complete coverage.

## Remediation Workflow

1. Run `PasswordNotRequired Audit` from the Password Management sub-menu.
2. Export the findings to CSV for review.
3. Identify enabled and privileged accounts (Critical and High risk).
4. Review service account and application dependencies for any flagged accounts.
5. Run `PasswordNotRequired Remediation`, review the displayed report, and type `YES` to proceed.
6. Verify that remediated accounts have passwords meeting current policy.
7. For accounts that had blank passwords, reset with `Set-ADAccountPassword` and enable
   `ChangePasswordAtLogon`.
8. Disable any orphaned or unknown accounts.
9. Enable the daily job (`$global:PasswordNotRequiredAudit = $true`) for ongoing monitoring.
10. Review the domain password policy via `Test-PasswordPolicy` to ensure the policy itself
    does not permit weak or blank passwords.
