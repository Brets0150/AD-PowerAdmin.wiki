# Hybrid Active Directory Inactive User Detection Methodology

## Background

Many Active Directory environments use an inactivity policy that disables user accounts after a defined period, such as 90 days without a logon. This works well for traditional domain users who regularly authenticate to domain-joined workstations, VPN, file shares, or other on-premises resources.

However, in a hybrid Active Directory and Microsoft 365 environment, this approach can incorrectly flag active users as inactive. For example, some sales users may work almost entirely through Microsoft 365, Outlook, Outlook Web Access, mobile email, Teams, or the Office portal. These cloud-based sign-ins may not update the on-premises Active Directory `lastLogonTimestamp` or `LastLogonDate` values.

As a result, a user may appear inactive from the on-premises Active Directory perspective while still actively using Microsoft 365 services. To avoid disabling legitimate active users, the inactive account detection process should be expanded to include Microsoft Entra ID and Microsoft 365 activity signals.

The purpose of this methodology is to augment existing on-premises Active Directory inactive-user detection with cloud-side validation before an account is disabled.

---

## Core Objective

Identify users who are truly inactive across both:

1. On-premises Active Directory
2. Microsoft Entra ID / Azure AD
3. Microsoft 365 workloads, especially Exchange Online mailbox activity

The final disable decision should only occur when the user has no valid activity in any trusted source within the inactivity threshold.

Default threshold:

```text
90 days
```

---

## High-Level Detection Workflow

```text
1. Search on-prem Active Directory for enabled users inactive for more than 90 days.
2. Treat those users as inactive candidates, not confirmed inactive users.
3. For each candidate, query Microsoft Entra ID sign-in activity.
4. Check Microsoft 365 workload activity, especially Exchange Online mailbox usage.
5. Determine the most recent activity date across all sources.
6. If all activity sources are older than 90 days or missing, mark the user as confirmed inactive.
7. Export a report before taking action.
8. Disable only confirmed inactive accounts after review or approved automation.
```

---

## Activity Sources

### 1. On-Premises Active Directory

Use on-premises Active Directory as the first-pass filter.

Relevant attributes:

```powershell
lastLogonTimestamp
LastLogonDate
Enabled
whenCreated
PasswordLastSet
userPrincipalName
mail
proxyAddresses
DistinguishedName
```

Important notes:

```text
lastLogon is not replicated between domain controllers.
lastLogonTimestamp is replicated, but it is not exact in real time.
LastLogonDate is a PowerShell-friendly conversion of lastLogonTimestamp.
```

Recommended use:

```text
Use AD LastLogonDate / lastLogonTimestamp to find inactive candidates.
Do not use it as the only source of truth in a hybrid Microsoft 365 environment.
```

---

### 2. Microsoft Entra ID Sign-In Activity

Microsoft Entra ID provides cloud-side sign-in activity through Microsoft Graph.

Primary property:

```text
signInActivity.lastSuccessfulSignInDateTime
```

Additional useful properties:

```text
signInActivity.lastSignInDateTime
signInActivity.lastNonInteractiveSignInDateTime
```

Recommended signal:

```text
lastSuccessfulSignInDateTime
```

Reason:

```text
This represents successful user activity in Microsoft Entra ID and is useful for identifying whether a cloud-synchronized user has recently authenticated to Microsoft 365 or another Entra-integrated service.
```

PowerShell module:

```powershell
Microsoft.Graph
```

Typical Graph permissions:

```text
User.Read.All
AuditLog.Read.All
```

Possible role:

```text
Reports Reader
```

Example methodology:

```powershell
Connect-MgGraph -Scopes "User.Read.All","AuditLog.Read.All"

Get-MgUser `
    -UserId "user@domain.com" `
    -Property "id,displayName,userPrincipalName,accountEnabled,signInActivity" |
Select-Object DisplayName, UserPrincipalName, AccountEnabled, SignInActivity
```

Decision logic:

```text
If lastSuccessfulSignInDateTime is within the inactivity threshold:
    Treat the user as active.
Else:
    Continue to Microsoft 365 workload checks.
```

---

### 3. Microsoft Entra ID Sign-In Logs

For deeper validation, Microsoft Graph sign-in logs can be queried.

PowerShell cmdlet:

```powershell
Get-MgAuditLogSignIn
```

Use case:

```text
Use sign-in logs for investigation, validation, or troubleshooting.
Avoid using this as the only large-scale bulk scan method unless performance and retention are understood.
```

Example methodology:

```powershell
$Cutoff = (Get-Date).AddDays(-90).ToUniversalTime().ToString("o")
$UPN = "user@domain.com"

Get-MgAuditLogSignIn -Filter "userPrincipalName eq '$UPN' and createdDateTime ge $Cutoff"
```

Recommended interpretation:

```text
Successful sign-in found within 90 days:
    Treat as active.

Only failed sign-ins found:
    Do not treat as active.

No sign-in logs found:
    Continue checking workload activity.
```

---

### 4. Exchange Online Mailbox Activity

For users who primarily work from Outlook, OWA, or mobile email, mailbox activity is a valuable signal.

Microsoft Graph report endpoint:

```text
/reports/getMailboxUsageDetail(period='D90')
```

Useful mailbox report fields:

```text
User Principal Name
Display Name
Last Activity Date
Item Count
Storage Used
Report Period
```

Required permission:

```text
Reports.Read.All
```

PowerShell methodology:

```powershell
Connect-MgGraph -Scopes "Reports.Read.All"

$MailboxReport = Invoke-MgGraphRequest `
    -Method GET `
    -Uri "https://graph.microsoft.com/v1.0/reports/getMailboxUsageDetail(period='D90')"
```

Implementation note:

```text
Microsoft Graph report endpoints often return CSV content.
The script should convert the returned CSV into PowerShell objects and match rows to users by UPN or mail address.
```

Decision logic:

```text
If Mailbox Last Activity Date is within 90 days:
    Treat the user as active.
Else:
    Continue final inactivity evaluation.
```

---

## Optional Microsoft 365 Workload Signals

Additional Microsoft 365 activity sources can be added later if needed.

Possible sources:

```text
Teams activity
OneDrive activity
SharePoint activity
Microsoft 365 active user report
Exchange Online mailbox usage
```

Recommended initial implementation:

```text
1. Entra ID lastSuccessfulSignInDateTime
2. Exchange Online mailbox Last Activity Date
```

These two sources are usually sufficient to prevent false positives for cloud-first email users.

---

## User Matching Methodology

Hybrid environments may have mismatches between on-premises and cloud identifiers.

Recommended matching order:

```text
1. userPrincipalName
2. mail
3. proxyAddresses
4. immutableId / sourceAnchor, if needed
```

Do not rely only on:

```text
sAMAccountName
```

Reason:

```text
The on-premises username may not match the Microsoft 365 UPN, especially after domain migrations, UPN suffix changes, aliases, or tenant changes.
```

---

## Recommended Decision Model

Each user should receive a final activity status based on the most recent trusted activity date.

Example activity fields:

```text
OnPremLastLogonDate
CloudLastSuccessfulSignInDateTime
CloudLastInteractiveSignInDateTime
CloudLastNonInteractiveSignInDateTime
MailboxLastActivityDate
MostRecentActivityDate
ActivitySource
Decision
Reason
```

Example active user:

```text
User: jane.sales@domain.com

OnPremLastLogonDate:        2025-12-10
CloudLastSuccessfulSignIn:  2026-04-20
MailboxLastActivityDate:    2026-04-24

Decision: ACTIVE
Reason: Cloud sign-in and mailbox activity found within 90 days.
Action: Do not disable.
```

Example inactive user:

```text
User: old.user@domain.com

OnPremLastLogonDate:        2025-10-01
CloudLastSuccessfulSignIn:  null
MailboxLastActivityDate:    2025-09-22

Decision: INACTIVE
Reason: No AD, Entra, or mailbox activity found within 90 days.
Action: Eligible for disable workflow.
```

---

## Recommended Algorithm

```text
1. If AD LastLogonDate is within 90 days:
       Mark user active.

2. Else if Entra lastSuccessfulSignInDateTime is within 90 days:
       Mark user active.

3. Else if Exchange mailbox Last Activity Date is within 90 days:
       Mark user active.

4. Else:
       Mark user as confirmed inactive.
```

Important distinction:

```text
AD inactivity alone should create an inactive candidate.
Hybrid inactivity confirmation should create a confirmed inactive user.
```

---

## Suggested PowerShell Function Design

### Get-InactiveADUserCandidates

Purpose:

```text
Find enabled on-premises AD users whose LastLogonDate / lastLogonTimestamp is older than the inactivity threshold.
```

Output should include:

```text
SamAccountName
DistinguishedName
UserPrincipalName
Mail
Enabled
LastLogonDate
PasswordLastSet
whenCreated
```

---

### Get-EntraUserActivity

Purpose:

```text
Query Microsoft Graph for cloud-side user sign-in activity.
```

Should return:

```text
UserPrincipalName
AccountEnabled
LastSuccessfulSignInDateTime
LastSignInDateTime
LastNonInteractiveSignInDateTime
```

---

### Get-MailboxActivity

Purpose:

```text
Pull Microsoft 365 mailbox usage detail and map Last Activity Date to user accounts.
```

Should return:

```text
UserPrincipalName
DisplayName
LastActivityDate
ReportPeriod
ItemCount
StorageUsed
```

---

### Resolve-HybridUserActivityStatus

Purpose:

```text
Combine AD, Entra ID, and Exchange Online activity signals into a final status.
```

Should calculate:

```text
MostRecentActivityDate
DaysSinceMostRecentActivity
ActivitySource
Decision
Reason
RecommendedAction
```

---

### Disable-ConfirmedInactiveUser

Purpose:

```text
Disable only accounts confirmed inactive across all configured activity sources.
```

Recommended safety behavior:

```text
Require WhatIf support.
Require report generation.
Support approval workflow.
Log all actions.
Move disabled users to a designated disabled-user OU if applicable.
Add disable reason to description/info attribute if approved by policy.
```

---

## Recommended Report Fields

```text
SamAccountName
DisplayName
DistinguishedName
UserPrincipalName
Mail
Enabled
OnPremLastLogonDate
CloudLastSuccessfulSignInDateTime
CloudLastInteractiveSignInDateTime
CloudLastNonInteractiveSignInDateTime
MailboxLastActivityDate
MostRecentActivityDate
DaysSinceMostRecentActivity
ActivitySource
Decision
Reason
RecommendedAction
Excluded
ExclusionReason
```

---

## Exclusion Handling

Certain accounts should not be automatically disabled without additional review.

Recommended exclusions:

```text
Break-glass accounts
Privileged admin accounts
Service accounts
Shared mailboxes
Resource mailboxes
Synchronized but unlicensed users
Recently created accounts
Accounts with mailbox delegation only
Accounts in excluded OUs
Accounts in an explicit exclusion group
```

Suggested exclusion controls:

```text
AD group: ADPA-InactiveAccountScan-Exclusions
OU exclusion list
extensionAttribute marker, such as DoNotDisable
Account naming pattern exclusions
Privileged group membership exclusion
```

---

## Safety and Rollout Guidance

Recommended rollout phases:

```text
Phase 1:
    Report-only mode.

Phase 2:
    Report-only mode with manager / department review.

Phase 3:
    Disable confirmed inactive accounts with WhatIf support.

Phase 4:
    Controlled automation for low-risk users.

Phase 5:
    Full automation only after multiple successful validation cycles.
```

Recommended safeguards:

```text
Always export a report before disabling accounts.
Keep a rollback plan.
Log all Graph and AD queries.
Do not disable users based only on missing cloud data.
Handle Graph permission or connection failures as inconclusive, not inactive.
Use explicit exclusions for privileged and service accounts.
```

---

## Failure Handling

If Microsoft Graph cannot be queried:

```text
Do not mark the user confirmed inactive.
Mark the result as inconclusive.
Log the error.
Continue processing other users.
```

If mailbox reports cannot be retrieved:

```text
Do not use mailbox activity as evidence of inactivity.
Mark mailbox activity as unavailable.
Continue using other signals.
```

If no cloud user match is found:

```text
Check UPN, mail, and proxyAddresses.
If still unmatched, mark cloud validation as unavailable or unmatched.
Do not automatically disable unless policy allows AD-only accounts to be handled separately.
```

---

## Final Methodology Summary

The inactive account process should be changed from:

```text
Disable users whose on-prem AD LastLogonDate is older than 90 days.
```

To:

```text
Find users whose on-prem AD LastLogonDate is older than 90 days.
Then verify whether they have recent Microsoft Entra ID or Microsoft 365 activity.
Only disable users when no trusted activity source shows activity within the threshold.
```

This prevents active Microsoft 365 users, such as cloud-first sales staff, from being incorrectly disabled simply because their on-premises Active Directory logon timestamp is stale.
