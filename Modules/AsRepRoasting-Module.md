# AS-REP Roasting Audit Module

## What It Does

The AS-REP Roasting audit capability is implemented in `AD-PowerAdmin_PasswordsCtl`.
It audits Active Directory for user accounts that have the `DoesNotRequirePreAuth` flag
set, which disables Kerberos preauthentication for the account. An attacker can exploit
this to request an AS-REP ticket for the account offline without authenticating, then
crack the encrypted response to recover the account password.

Capabilities:

- **Risk-rated discovery** -- finds all affected user accounts domain-wide and classifies
  each as Critical, High, Medium, or Low based on account state, privilege level, and
  service account indicators.
- **Interactive remediation** -- displays the full audit report, requires explicit `YES`
  confirmation, then re-enables preauthentication on all affected accounts via
  `Set-ADAccountControl`.
- **Daily unattended monitoring** -- a scheduled daily job that exports a dated CSV to
  `Reports/` and emails the administrator if any Critical or High risk accounts are found.

## Why It Is in PasswordsCtl

AS-REP Roasting is an authentication-bypass misconfiguration in the same category as
`PASSWD_NOTREQD`. Both flags allow an account to bypass normal credential verification:
`PASSWD_NOTREQD` allows authentication without a password; `DoesNotRequirePreAuth` allows
offline credential theft without initial access. They are siblings in the AD security model.

`AD-PowerAdmin_PasswordsCtl` already owns KRBTGT rotation, breached password auditing, and
the `PASSWD_NOTREQD` audit. Placing AS-REP Roasting detection in the same module:

- Reuses the existing `Get-PrivilegedAccountNames` private helper for privilege cross-reference.
- Follows the identical five-function pattern established by the PasswordNotRequired audit.
- Keeps all Kerberos credential security concerns in one sub-menu under Password Management.
- Requires no changes to `AD-PowerAdmin.ps1`.

## Menu Location

```
Main Menu
  -> Password Management
       -> AS-REP Roasting Audit
       -> AS-REP Roasting Remediation
```

## Functions

| Function | Type | Purpose |
|---|---|---|
| `Get-AsRepRoastableAccounts` | Data helper | AD query + risk rating; returns PSCustomObject[] |
| `Show-AsRepRoastingFindings` | Display helper | Console output for audit and remediation |
| `Get-AsRepRoastingAudit` | Interactive | Run audit, display results, offer CSV export |
| `Start-AsRepRoastingRemediation` | Interactive | Display, confirm, remediate, log |
| `Start-DailyAsRepRoastingAudit` | Unattended | Daily job: export CSV, email on Critical/High |

## Audit Methodology

`Get-AsRepRoastableAccounts` queries Active Directory using:

```powershell
Get-ADUser -Filter { DoesNotRequirePreAuth -eq $true }
```

Properties retrieved: `DoesNotRequirePreAuth`, `Enabled`, `SamAccountName`,
`UserPrincipalName`, `DistinguishedName`, `MemberOf`, `PasswordLastSet`, `LastLogonDate`,
`AdminCount`, `ServicePrincipalName`.

Computer accounts are not returned because `DoesNotRequirePreAuth` only applies to
user account objects.

Each result is cross-referenced against `Get-PrivilegedAccountNames`, which builds a
`HashSet` of `DistinguishedName` values for members (recursive) of the fourteen
high-privilege groups used across all PasswordsCtl audit functions.

## Risk Rating Model

| Condition | Risk Level | Rationale |
|---|---|---|
| Enabled + in a high-privilege group | Critical | Offline crack of a privileged password = domain compromise |
| Enabled + has SPN or AdminCount=1 | High | Service accounts and admin-adjacent accounts are high-value targets |
| Enabled + no special indicators | Medium | Exploitable but lower direct impact |
| Disabled | Low | No immediate network authentication risk; cleanup warranted |

`AdminCount -eq 1` indicates historical proximity to privileged groups through
the `AdminSDHolder` propagation process. Accounts retaining `AdminCount=1` after
removal from privileged groups remain higher-risk targets.

## Remediation Workflow

1. Run `AS-REP Roasting Audit` from the Password Management sub-menu.
2. Review the risk-rated report. Export to CSV for record-keeping.
3. Identify Critical and High accounts. For service accounts, verify the application
   dependency before remediating -- re-enabling preauthentication on a legacy service
   account may break the service if its Kerberos client does not support it.
4. Run `AS-REP Roasting Remediation`, review the displayed report, and type `YES` to proceed.
5. **Mandatory: Manually reset the password for every remediated account.**
   Re-enabling preauthentication does not invalidate AS-REP hashes already captured
   by an attacker. A password reset does.
6. For service accounts, evaluate migration to gMSA to eliminate the attack surface.
7. Re-run `AS-REP Roasting Audit` to confirm no accounts remain vulnerable.

## Post-Remediation Manual Steps

For every account remediated by `Start-AsRepRoastingRemediation`:

1. Confirm the account is still in use. If stale, consider disabling or removing it.
2. Reset the password:
   ```powershell
   Set-ADAccountPassword -Identity <SamAccountName> -Reset -NewPassword (Read-Host -AsSecureString)
   ```
3. For interactive user accounts, enable change-at-logon:
   ```powershell
   Set-ADUser -Identity <SamAccountName> -ChangePasswordAtLogon $true
   ```
4. For service accounts, evaluate migration to a gMSA.
5. Review group memberships and delegated permissions for any Critical or High accounts.

## Safety Design: Why Passwords Are Not Auto-Reset

The remediation function sets `DoesNotRequirePreAuth` to `false` but does not reset
passwords. This is intentional:

- Service accounts may have application-level dependencies on their current password.
  Auto-resetting could break running services.
- Some accounts are managed by external IAM systems that own the password lifecycle.
- The operator is better positioned than the script to assess the impact of a password
  reset for each specific account.

The trade-off is that the operator must perform manual password resets. The function
makes this explicit by displaying the password-reset mandate before the `YES` prompt and
again after remediation completes.

## Daily Job and Feature Flag

`Start-DailyAsRepRoastingAudit` runs as part of the daily unattended job schedule.
It is controlled by:

```powershell
[bool]$global:AsRepRoastingAudit = $true
```

in `AD-PowerAdmin_settings.ps1`. Set to `$false` to disable the daily job without
removing module functionality. The interactive menu items remain available regardless.

When enabled, the daily job:

1. Calls `Get-AsRepRoastableAccounts`.
2. Exports a dated CSV to `Reports\AD-AsRepRoasting-Daily-<yyyy-MM-dd>.csv`.
3. If any Critical or High accounts are found, emails `$global:ReportAdminEmailTo`
   with a summary and path to the CSV.

## Exception Handling Guidance

Some environments have accounts with preauthentication disabled for legitimate reasons
(legacy Kerberos clients, third-party integrations). For these accounts:

1. Document the exception with a business justification, technical owner, and review date.
2. Apply a Fine-Grained Password Policy (PSO) with a minimum password length of 20 or
   more characters to reduce offline cracking success probability.
3. Monitor Event ID 4768 for Pre-Authentication Type 0 events from unexpected source IPs.
4. Set `$global:AsRepRoastingAudit = $false` only if daily alert volume from documented
   exceptions is unacceptable. Ideally, accept the alert and filter known accounts manually.
5. Review exceptions quarterly to confirm the business justification is still valid.

## See Also

- [Vulnerability dossier: AS-REP Roasting](Vulnerabilities/AS-REP-Roasting)
- [PasswordNotRequired Audit](PasswordNotRequired-Audit-Module) -- sibling misconfiguration
- [AD User Password Audit](AD-UserPasswordAudit) -- breached and weak password audit
