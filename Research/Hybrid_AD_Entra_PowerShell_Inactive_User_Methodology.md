# Hybrid Active Directory and Microsoft Entra ID Inactive User Detection Methodology

## Purpose

This document defines a PowerShell-focused methodology for expanding an existing Active Directory inactive-user audit into a hybrid identity audit that can validate activity from both on-premises Active Directory and Microsoft cloud services.

The immediate use case is preventing active Microsoft 365 users from being incorrectly disabled because their on-premises Active Directory logon timestamp is stale. The larger architectural goal is to establish a reusable PowerShell foundation layer for future Microsoft Entra ID / Azure AD and Microsoft 365 auditing functions.

---

## Background

Many Active Directory environments enforce a policy that disables user accounts after a defined period of inactivity, such as 90 days without a logon. This works well for users who regularly authenticate to domain-joined workstations, VPN, file shares, or other on-premises resources.

However, in a hybrid Active Directory and Microsoft 365 environment, this can produce false positives. Some users, such as sales staff, may work almost entirely from Outlook, Outlook Web Access, mobile mail, Teams, or the Office portal. Their Microsoft 365 activity may not update the on-premises Active Directory `lastLogonTimestamp` or `LastLogonDate`.

This means a user can appear inactive in on-premises Active Directory while still actively using Microsoft 365 services.

To prevent valid users from being disabled, the inactive-user process should be changed from an AD-only check into a hybrid activity validation workflow.

The updated methodology should:

```text
1. Use Active Directory to identify inactive candidates.
2. Use Microsoft Graph PowerShell to check Microsoft Entra ID activity.
3. Use Microsoft Graph reporting and/or Exchange Online PowerShell to check Microsoft 365 workload activity.
4. Make a final disable decision only after all configured activity sources are evaluated.
```

---

## Strategic Design Goal

Although this document focuses on inactive-user detection, the PowerShell design should support a broader Azure / Entra / Microsoft 365 module.

The cloud module should be built as a reusable foundation layer that other modules can call.

Example future use cases:

```text
Inactive user detection
License auditing
Mailbox auditing
Conditional Access reporting
MFA registration checks
Privileged role reviews
Guest user reviews
Stale device detection
Risky user review
Cloud-only user inventory
Hybrid identity consistency checks
```

The Azure / Entra PowerShell layer should not be written as a single-purpose inactive-user script. It should expose reusable connection, query, normalization, and reporting functions.

---

# Recommended PowerShell Module Strategy

## Preferred Modern Module

Use:

```powershell
Microsoft.Graph
```

The older modules should be avoided for new development:

```powershell
AzureAD
AzureADPreview
MSOnline
```

Reason:

```text
AzureAD and MSOnline are deprecated/retiring legacy modules.
Microsoft Graph PowerShell is the preferred long-term module for Microsoft Entra ID and Microsoft 365 automation.
```

## Supplemental Modules

For hybrid and Microsoft 365 activity checks, the following modules may be used:

```powershell
ActiveDirectory
Microsoft.Graph
ExchangeOnlineManagement
ImportExcel          # Optional, for richer XLSX reports
ThreadJob            # Optional, for controlled parallelism
Pester               # Optional, for testing functions
```

Recommended module purposes:

```text
ActiveDirectory:
    Query on-premises AD users, attributes, groups, and OUs.

Microsoft.Graph:
    Query Entra users, sign-in activity, audit logs, reports, licenses, directory roles, and cloud identity data.

ExchangeOnlineManagement:
    Query mailbox statistics, mailbox existence, mailbox type, and mailbox activity.

ImportExcel:
    Export review-ready reports without requiring Excel to be installed.

Pester:
    Validate function behavior and decision logic.
```

---

# Authentication Methodologies

## 1. Delegated Interactive Authentication

Use this for development, testing, and manual administrator runs.

Example:

```powershell
Connect-MgGraph -Scopes "User.Read.All","AuditLog.Read.All","Reports.Read.All"
```

Use cases:

```text
Manual testing
Development
One-off audit execution
Admin-driven report generation
```

Advantages:

```text
Easy to test.
Simple permission consent flow.
Good for early development.
```

Limitations:

```text
Requires interactive sign-in.
Not ideal for scheduled automation.
Depends on the signed-in admin's privileges and consent.
```

---

## 2. App-Only Certificate Authentication

Use this for production automation and scheduled tasks.

Example pattern:

```powershell
Connect-MgGraph `
    -TenantId "<tenant-id>" `
    -ClientId "<app-registration-client-id>" `
    -CertificateThumbprint "<certificate-thumbprint>"
```

Use cases:

```text
Scheduled audits
Server-side automation
CI/CD jobs
Non-interactive reporting
Framework-level Azure module functions
```

Advantages:

```text
No interactive login required.
Better for repeatable automation.
Can be permission-scoped.
Works well for scheduled tasks or service accounts.
```

Design requirement:

```text
The Azure module should support both delegated and app-only authentication modes.
```

Recommended function:

```powershell
Connect-ADPAMicrosoftGraph
```

Suggested parameters:

```powershell
-TenantId
-ClientId
-CertificateThumbprint
-Scopes
-UseDeviceCode
-Interactive
-AppOnly
```

---

## 3. Exchange Online Authentication

Exchange Online PowerShell may be used when mailbox statistics are needed.

Interactive example:

```powershell
Connect-ExchangeOnline
```

App-only example pattern:

```powershell
Connect-ExchangeOnline `
    -AppId "<app-registration-client-id>" `
    -CertificateThumbprint "<certificate-thumbprint>" `
    -Organization "<tenant-name>.onmicrosoft.com"
```

Recommended use:

```text
Use ExchangeOnlineManagement only when Graph reports do not provide sufficient mailbox-level detail.
Prefer Graph reports for tenant-wide activity reporting when possible.
```

---

# Required Permissions and Roles

## Microsoft Graph Permissions

Recommended Graph permissions for inactive-user validation:

```text
User.Read.All
AuditLog.Read.All
Reports.Read.All
Directory.Read.All
```

Optional permissions for future expansion:

```text
Group.Read.All
RoleManagement.Read.Directory
Policy.Read.All
IdentityRiskyUser.Read.All
UserAuthenticationMethod.Read.All
Device.Read.All
Organization.Read.All
```

## Least Privilege Guidance

Use the smallest permission set needed for the function.

Examples:

```text
User inventory:
    User.Read.All or Directory.Read.All

Sign-in activity:
    User.Read.All + AuditLog.Read.All

Microsoft 365 usage reports:
    Reports.Read.All

Directory role reviews:
    RoleManagement.Read.Directory

Authentication method checks:
    UserAuthenticationMethod.Read.All
```

## Runtime Permission Validation

The module should include a function to validate the current Graph context.

Recommended function:

```powershell
Test-ADPAGraphConnection
```

Should check:

```text
Connected tenant
Authentication type
Granted scopes or app roles
Required scopes for the requested operation
Current Graph profile/version
Graph endpoint availability
```

---

# Core Hybrid Inactivity Methodology

## High-Level Workflow

```text
1. Connect to on-premises Active Directory.
2. Connect to Microsoft Graph.
3. Optionally connect to Exchange Online.
4. Query enabled AD users.
5. Identify AD users whose LastLogonDate is older than the inactivity threshold.
6. For each candidate, locate the matching cloud user.
7. Query Microsoft Entra ID sign-in activity.
8. Query Microsoft 365 mailbox activity.
9. Calculate the most recent activity date across all available sources.
10. Classify the account as Active, Inactive, Excluded, Unmatched, or Inconclusive.
11. Export the report.
12. Disable accounts only if confirmed inactive and approved by policy.
```

---

# PowerShell Methods for Each Activity Source

## 1. On-Prem Active Directory User Scan

PowerShell module:

```powershell
ActiveDirectory
```

Primary cmdlets:

```powershell
Get-ADUser
Search-ADAccount
Get-ADDomainController
Get-ADPrincipalGroupMembership
Disable-ADAccount
Set-ADUser
Move-ADObject
```

Recommended primary method:

```powershell
Get-ADUser -Filter * -Properties LastLogonDate,lastLogonTimestamp,mail,proxyAddresses,whenCreated,PasswordLastSet,Enabled,userPrincipalName
```

Useful AD properties:

```text
SamAccountName
ObjectGUID
SID
DistinguishedName
UserPrincipalName
mail
proxyAddresses
Enabled
LastLogonDate
lastLogonTimestamp
whenCreated
PasswordLastSet
memberOf
adminCount
description
info
extensionAttribute*
```

Candidate logic:

```text
If Enabled equals True
And LastLogonDate is older than threshold
And account is not excluded
Then mark as AD inactive candidate
```

Important note:

```text
lastLogon is not replicated between domain controllers.
lastLogonTimestamp is replicated but not immediate.
LastLogonDate is a converted PowerShell convenience property based on lastLogonTimestamp.
```

Optional high-accuracy method:

```text
Query all domain controllers for lastLogon and select the newest value.
```

PowerShell methodology:

```powershell
$DomainControllers = Get-ADDomainController -Filter *

foreach ($DC in $DomainControllers) {
    Get-ADUser -Server $DC.HostName -Identity $User -Properties lastLogon
}
```

Use this only when precision is required because it is more expensive.

---

## 2. Microsoft Entra ID User Lookup

PowerShell module:

```powershell
Microsoft.Graph.Users
```

Primary cmdlets:

```powershell
Get-MgUser
Get-MgUserMemberOf
Get-MgUserLicenseDetail
```

Recommended lookup methods:

```powershell
Get-MgUser -UserId "user@domain.com" -Property "id,displayName,userPrincipalName,mail,accountEnabled,onPremisesSyncEnabled,onPremisesImmutableId,signInActivity"

Get-MgUser -Filter "userPrincipalName eq 'user@domain.com'" -Property "id,displayName,userPrincipalName,mail,accountEnabled,signInActivity"

Get-MgUser -Filter "mail eq 'user@domain.com'" -Property "id,displayName,userPrincipalName,mail,accountEnabled,signInActivity"
```

Recommended matching order:

```text
1. userPrincipalName
2. mail
3. proxyAddresses
4. onPremisesImmutableId / sourceAnchor
5. Object mapping table, if maintained by the organization
```

Do not rely only on:

```text
sAMAccountName
```

Recommended function:

```powershell
Find-ADPAEntraUser
```

Should accept:

```powershell
-UserPrincipalName
-Mail
-ProxyAddresses
-OnPremObjectGuid
-OnPremImmutableId
```

Should return:

```text
EntraUserId
UserPrincipalName
Mail
AccountEnabled
OnPremisesSyncEnabled
OnPremisesImmutableId
MatchMethod
MatchConfidence
```

---

## 3. Microsoft Entra ID Sign-In Activity

PowerShell module:

```powershell
Microsoft.Graph.Users
```

Primary cmdlet:

```powershell
Get-MgUser
```

Key property:

```text
signInActivity
```

Recommended selected properties:

```text
id
displayName
userPrincipalName
mail
accountEnabled
onPremisesSyncEnabled
signInActivity
```

Most important sign-in activity fields:

```text
signInActivity.lastSuccessfulSignInDateTime
signInActivity.lastSignInDateTime
signInActivity.lastNonInteractiveSignInDateTime
```

Preferred field:

```text
lastSuccessfulSignInDateTime
```

Reason:

```text
It is the best indicator that the account was actually accessed successfully.
```

PowerShell methodology:

```powershell
Get-MgUser `
    -UserId "user@domain.com" `
    -Property "id,displayName,userPrincipalName,mail,accountEnabled,onPremisesSyncEnabled,signInActivity"
```

Bulk methodology:

```powershell
Get-MgUser `
    -All `
    -Property "id,displayName,userPrincipalName,mail,accountEnabled,onPremisesSyncEnabled,signInActivity"
```

Recommended implementation pattern:

```text
For performance, pull all required Entra users into a hashtable keyed by UPN and mail.
Avoid making one Graph request per AD user when processing large environments.
```

Example conceptual pattern:

```powershell
$CloudUsers = Get-MgUser -All -Property "id,displayName,userPrincipalName,mail,accountEnabled,onPremisesSyncEnabled,signInActivity"

$CloudUserByUPN = @{}
foreach ($CloudUser in $CloudUsers) {
    $CloudUserByUPN[$CloudUser.UserPrincipalName.ToLower()] = $CloudUser
}
```

Decision logic:

```text
If lastSuccessfulSignInDateTime is within threshold:
    User is active.
Else:
    Continue checking Microsoft 365 workload activity.
```

---

## 4. Microsoft Entra ID Sign-In Log Search

PowerShell module:

```powershell
Microsoft.Graph.Reports
```

Primary cmdlet:

```powershell
Get-MgAuditLogSignIn
```

Use case:

```text
Investigative validation.
Troubleshooting specific users.
Reviewing recent successful and failed sign-ins.
Checking application-specific sign-in behavior.
```

Example methodology:

```powershell
$Cutoff = (Get-Date).AddDays(-90).ToUniversalTime().ToString("o")
$UPN = "user@domain.com"

Get-MgAuditLogSignIn -Filter "userPrincipalName eq '$UPN' and createdDateTime ge $Cutoff"
```

Successful-only conceptual filter:

```text
Filter sign-in records where status/errorCode equals 0.
```

Implementation guidance:

```text
Do not treat failed sign-in attempts as valid user activity.
Use successful sign-ins only when confirming account usage.
Use sign-in logs as a secondary or investigative source because retention and query volume can affect reliability.
```

Recommended function:

```powershell
Search-ADPAEntraSignInLog
```

Suggested parameters:

```powershell
-UserPrincipalName
-DaysBack
-SuccessOnly
-AppDisplayName
-InteractiveOnly
-NonInteractiveOnly
```

Should return:

```text
UserPrincipalName
CreatedDateTime
AppDisplayName
ClientAppUsed
IPAddress
Status
ConditionalAccessStatus
IsInteractive
```

---

## 5. Microsoft 365 Mailbox Usage via Microsoft Graph Reports

PowerShell module:

```powershell
Microsoft.Graph.Reports
```

Method:

```powershell
Invoke-MgGraphRequest
```

Graph endpoint:

```text
/reports/getMailboxUsageDetail(period='D90')
```

Supported report periods:

```text
D7
D30
D90
D180
```

Permission:

```text
Reports.Read.All
```

PowerShell methodology:

```powershell
$Uri = "https://graph.microsoft.com/v1.0/reports/getMailboxUsageDetail(period='D90')"
$MailboxUsageCsv = Invoke-MgGraphRequest -Method GET -Uri $Uri
```

Implementation note:

```text
Graph report endpoints commonly return CSV content.
The function should normalize the CSV into PowerShell objects.
```

Example conceptual normalization:

```powershell
$MailboxUsage = $MailboxUsageCsv | ConvertFrom-Csv
```

Useful fields:

```text
User Principal Name
Display Name
Last Activity Date
Item Count
Storage Used (Byte)
Report Period
Is Deleted
Deleted Date
Assigned Products
```

Recommended function:

```powershell
Get-ADPAMailboxUsageReport
```

Should support:

```powershell
-Period D7
-Period D30
-Period D90
-Period D180
```

Decision logic:

```text
If Last Activity Date is within threshold:
    Treat the user as active.
Else:
    Continue final evaluation.
```

Recommended implementation pattern:

```text
Pull the mailbox usage report once per run.
Convert to objects.
Store in a hashtable keyed by User Principal Name.
Do not query the report once per user.
```

---

## 6. Exchange Online Mailbox Statistics

PowerShell module:

```powershell
ExchangeOnlineManagement
```

Primary cmdlets:

```powershell
Connect-ExchangeOnline
Get-EXOMailbox
Get-EXOMailboxStatistics
Get-EXOMobileDeviceStatistics
Disconnect-ExchangeOnline
```

Use case:

```text
Alternative or supplemental mailbox activity validation.
Mailbox-specific troubleshooting.
Environments where Exchange Online statistics are preferred over Graph reports.
```

Example methodology:

```powershell
Connect-ExchangeOnline

Get-EXOMailboxStatistics -Identity "user@domain.com" -Properties LastLogonTime
```

Useful fields:

```text
LastLogonTime
DisplayName
ItemCount
TotalItemSize
MailboxGuid
DisconnectDate
```

Important caution:

```text
Mailbox LastLogonTime may reflect mailbox access patterns and should be interpreted carefully.
For tenant-wide reporting, Graph mailbox usage reports are usually cleaner for activity summaries.
```

Recommended function:

```powershell
Get-ADPAExchangeMailboxActivity
```

Should return:

```text
UserPrincipalName
MailboxExists
RecipientTypeDetails
LastLogonTime
ItemCount
TotalItemSize
MailboxActivitySource
```

---

## 7. Microsoft 365 Active User Reports

PowerShell module:

```powershell
Microsoft.Graph.Reports
```

Useful Graph report families:

```text
Microsoft 365 active users
Exchange activity
OneDrive activity
SharePoint activity
Teams user activity
Mailbox usage
```

Methodology:

```text
Use these reports as optional workload evidence when the organization wants broader activity validation beyond mailbox use.
```

Recommended future functions:

```powershell
Get-ADPAM365ActiveUserReport
Get-ADPATeamsUserActivityReport
Get-ADPAOneDriveUserActivityReport
Get-ADPASharePointUserActivityReport
```

Use case:

```text
If a user does not show recent AD logon or mailbox activity but is active in Teams or SharePoint, they may still be a valid active user.
```

---

# Final Hybrid Activity Decision Logic

## Recommended Classification Values

```text
Active
InactiveCandidate
ConfirmedInactive
Excluded
CloudUnmatched
Inconclusive
Error
```

## Recommended Activity Evaluation Order

```text
1. Exclusion check
2. On-prem AD activity check
3. Entra sign-in activity check
4. Mailbox usage report check
5. Exchange Online mailbox statistics check, if enabled
6. Optional M365 workload activity checks
7. Final status calculation
```

## Recommended Algorithm

```text
If account matches an exclusion rule:
    Decision = Excluded

Else if AD LastLogonDate is within threshold:
    Decision = Active
    ActivitySource = ActiveDirectory

Else if Entra lastSuccessfulSignInDateTime is within threshold:
    Decision = Active
    ActivitySource = MicrosoftEntraID

Else if Mailbox Last Activity Date is within threshold:
    Decision = Active
    ActivitySource = MicrosoftGraphMailboxUsage

Else if Exchange LastLogonTime is within threshold:
    Decision = Active
    ActivitySource = ExchangeOnline

Else if required cloud checks failed:
    Decision = Inconclusive

Else:
    Decision = ConfirmedInactive
```

## Most Recent Activity Calculation

Calculate the newest date from all trusted sources:

```text
AD LastLogonDate
Entra lastSuccessfulSignInDateTime
Entra lastSignInDateTime, optional
Entra lastNonInteractiveSignInDateTime, optional
Mailbox Last Activity Date
Exchange LastLogonTime
Other Microsoft 365 workload dates
```

Recommended result fields:

```text
MostRecentActivityDate
MostRecentActivitySource
DaysSinceMostRecentActivity
```

---

# Recommended PowerShell Function Architecture

## Connection Layer

### Connect-ADPAMicrosoftGraph

Purpose:

```text
Connect to Microsoft Graph using delegated or app-only authentication.
```

Responsibilities:

```text
Support interactive auth.
Support device-code auth.
Support app-only certificate auth.
Accept required scopes.
Validate connection.
Return context details.
```

---

### Test-ADPAGraphConnection

Purpose:

```text
Validate that the current Microsoft Graph session is usable.
```

Checks:

```text
Tenant ID
Account / app identity
Required scopes or app roles
Graph connectivity
Required module availability
```

---

### Connect-ADPAExchangeOnline

Purpose:

```text
Connect to Exchange Online PowerShell when mailbox statistics are required.
```

---

## Query Layer

### Get-ADPAADUserInventory

Purpose:

```text
Collect on-prem AD users and required attributes.
```

---

### Get-ADPAInactiveADUserCandidate

Purpose:

```text
Return enabled AD users whose on-prem activity is older than the threshold.
```

---

### Find-ADPAEntraUser

Purpose:

```text
Match an on-prem AD user to a Microsoft Entra ID user.
```

---

### Get-ADPAEntraUserActivity

Purpose:

```text
Return signInActivity for a Microsoft Entra ID user.
```

---

### Search-ADPAEntraSignInLog

Purpose:

```text
Search detailed Entra sign-in logs for a user.
```

---

### Get-ADPAMailboxUsageReport

Purpose:

```text
Pull and normalize Microsoft Graph mailbox usage reports.
```

---

### Get-ADPAExchangeMailboxActivity

Purpose:

```text
Pull mailbox statistics from Exchange Online PowerShell.
```

---

## Normalization Layer

### Convert-ADPACloudDate

Purpose:

```text
Normalize Graph, Exchange, and AD dates into comparable DateTime values.
```

Should handle:

```text
Null dates
UTC dates
Local dates
String dates from CSV reports
Invalid date formats
Time zone differences
```

---

### Resolve-ADPAHybridUserMatch

Purpose:

```text
Resolve identity matches between AD and Entra ID.
```

Should return:

```text
MatchFound
MatchMethod
MatchConfidence
CloudUserId
CloudUPN
CloudMail
```

---

### Resolve-ADPAHybridActivityStatus

Purpose:

```text
Combine all activity evidence into one final decision object.
```

---

## Reporting Layer

### New-ADPAInactiveUserReport

Purpose:

```text
Create CSV, JSON, Markdown, or XLSX reports.
```

Recommended output formats:

```text
CSV
JSON
Markdown
XLSX
```

---

## Action Layer

### Disable-ADPAConfirmedInactiveUser

Purpose:

```text
Disable only confirmed inactive users.
```

Required safety features:

```text
Supports -WhatIf
Supports -Confirm
Requires explicit decision status of ConfirmedInactive
Logs every action
Optionally moves user to disabled-user OU
Optionally updates description/info attribute
Never disables Excluded or Inconclusive users
```

---

# Data Handling and Performance Methodology

## Avoid One Request Per User When Possible

Preferred pattern:

```text
1. Pull AD candidates.
2. Pull all relevant cloud users once.
3. Pull mailbox usage report once.
4. Store cloud data in hashtables.
5. Match and evaluate locally.
```

Avoid:

```text
Calling Get-MgUser individually for thousands of users when a bulk query can be used.
Calling mailbox report endpoints once per user.
```

## Hashtable Indexing

Recommended lookup tables:

```text
Cloud users by UPN
Cloud users by mail
Cloud users by proxy address
Mailbox report rows by UPN
Exchange mailbox results by UPN
AD users by ObjectGUID
```

## Paging

Graph queries can be paged.

Recommended method:

```powershell
Get-MgUser -All
```

For direct REST calls:

```text
Handle @odata.nextLink until all pages are retrieved.
```

## Throttling

Graph and Exchange Online can throttle requests.

Recommended handling:

```text
Catch throttling errors.
Respect Retry-After headers when available.
Use exponential backoff.
Avoid excessive parallelism.
Cache tenant-wide report data.
Prefer batch/bulk retrieval where possible.
```

## Error Handling

Cloud failures should not automatically create inactive decisions.

Rules:

```text
If Graph connection fails:
    Mark cloud validation as Inconclusive.

If mailbox report fails:
    Mark mailbox validation as Unavailable.

If user cannot be matched:
    Mark as CloudUnmatched.

If required checks fail:
    Do not disable the account automatically.
```

---

# Recommended Report Schema

```text
RunId
RunDate
ThresholdDays
SamAccountName
DisplayName
DistinguishedName
UserPrincipalName
Mail
Enabled
WhenCreated
PasswordLastSet
OnPremLastLogonDate
OnPremDaysInactive
CloudUserMatched
CloudMatchMethod
CloudUserId
CloudUserPrincipalName
CloudAccountEnabled
CloudOnPremisesSyncEnabled
CloudLastSuccessfulSignInDateTime
CloudLastInteractiveSignInDateTime
CloudLastNonInteractiveSignInDateTime
MailboxLastActivityDate
ExchangeLastLogonTime
MostRecentActivityDate
MostRecentActivitySource
DaysSinceMostRecentActivity
Decision
Reason
RecommendedAction
Excluded
ExclusionReason
ErrorSource
ErrorMessage
```

---

# Exclusion Methodologies in PowerShell

## Exclusion by AD Group

Method:

```powershell
Get-ADGroupMember "ADPA-InactiveAccountScan-Exclusions" -Recursive
```

Use case:

```text
Administrators can place accounts into an exclusion group to prevent automated disablement.
```

---

## Exclusion by OU

Method:

```text
Compare DistinguishedName against configured OU paths.
```

Example excluded OUs:

```text
OU=Service Accounts,DC=example,DC=com
OU=Privileged Accounts,DC=example,DC=com
OU=Break Glass,DC=example,DC=com
```

---

## Exclusion by Attribute

Method:

```text
Check extensionAttribute or description/info field for a configured marker.
```

Example markers:

```text
DoNotDisable
ADPA-Exclude-InactiveScan
ServiceAccount
BreakGlass
```

---

## Exclusion by Privileged Group Membership

Method:

```powershell
Get-ADPrincipalGroupMembership
```

Privileged groups to consider:

```text
Domain Admins
Enterprise Admins
Schema Admins
Administrators
Account Operators
Server Operators
Backup Operators
Protected Users
Custom privileged access groups
```

---

# Disable and Remediation Methodology

## Report-First Mode

Initial implementation should be report-only.

```text
No accounts are disabled.
All decisions are exported.
Administrators review output.
False positives are tuned with exclusions.
```

---

## Controlled Disable Mode

Disable only accounts with:

```text
Decision = ConfirmedInactive
Excluded = False
Cloud validation complete
No unresolved errors
No privileged group membership
No service account marker
```

PowerShell cmdlet:

```powershell
Disable-ADAccount
```

Optional supporting actions:

```powershell
Set-ADUser
Move-ADObject
```

Example actions:

```text
Disable AD account.
Move to Disabled Users OU.
Update description with disable reason and date.
Remove from nonessential groups only if policy allows.
Export rollback information.
```

Rollback data should include:

```text
Original DistinguishedName
Original Enabled state
Original group memberships
Original description/info value
Disable timestamp
Operator or automation identity
```

---

# Testing Methodologies

## Unit Testing

Use Pester to test:

```text
Date comparison logic
Null date handling
MostRecentActivityDate selection
Exclusion rules
Cloud match logic
Decision classification
Report output schema
```

## Integration Testing

Test against:

```text
Known active AD user
Known cloud-only active user
Known mailbox-active sales user
Known inactive user
Known service account
Known excluded account
Known unmatched cloud user
Known disabled account
```

## Safe Production Validation

Recommended rollout:

```text
1. Run report-only mode.
2. Compare output against HR/user manager knowledge.
3. Add exclusions.
4. Run again for multiple cycles.
5. Enable WhatIf disable mode.
6. Enable controlled disable mode for low-risk users only.
```

---

# Recommended Foundation Functions for Future Azure / Entra Tooling

The following functions should be considered foundational for the broader PowerShell Azure module.

## Authentication

```powershell
Connect-ADPAMicrosoftGraph
Disconnect-ADPAMicrosoftGraph
Test-ADPAGraphConnection
Get-ADPAGraphContext
```

## Generic Graph Query Helpers

```powershell
Invoke-ADPAGraphGet
Invoke-ADPAGraphPagedRequest
Invoke-ADPAGraphReportRequest
ConvertFrom-ADPAGraphCsvReport
```

## User Inventory

```powershell
Get-ADPAEntraUser
Find-ADPAEntraUser
Get-ADPAEntraUserLicense
Get-ADPAEntraUserGroupMembership
Get-ADPAEntraUserDirectoryRole
```

## Activity and Audit

```powershell
Get-ADPAEntraUserActivity
Search-ADPAEntraSignInLog
Get-ADPAM365ActiveUserReport
Get-ADPAMailboxUsageReport
Get-ADPATeamsUserActivityReport
Get-ADPAOneDriveUserActivityReport
Get-ADPASharePointUserActivityReport
```

## Exchange Online

```powershell
Connect-ADPAExchangeOnline
Get-ADPAExchangeMailbox
Get-ADPAExchangeMailboxActivity
Get-ADPAExchangeMobileDeviceActivity
```

## Hybrid Identity

```powershell
Get-ADPAADUserInventory
Resolve-ADPAHybridUserMatch
Resolve-ADPAHybridActivityStatus
Compare-ADPAADAndEntraUser
```

## Reporting

```powershell
New-ADPAReportObject
Export-ADPAReportCsv
Export-ADPAReportJson
Export-ADPAReportMarkdown
Export-ADPAReportExcel
```

---

# Recommended Final Implementation Pattern

The inactive-user feature should be implemented as a consumer of the Azure / Entra foundation layer.

Recommended structure:

```text
Azure / Entra Foundation Module
    Handles Graph connection, user lookup, reports, sign-in logs, mailbox activity.

AD Audit Module
    Handles AD candidate discovery and AD-specific logic.

Inactive User Audit Module
    Combines AD and cloud signals into final decisions.

Manager / Remediation Module
    Disables confirmed inactive users after policy checks.
```

This keeps the Microsoft cloud integration reusable for future AD Power Admin modules.

---

# Summary

The correct hybrid inactive-user approach is:

```text
Use on-prem AD activity only to identify inactive candidates.
Use Microsoft Graph PowerShell to validate Microsoft Entra ID sign-in activity.
Use Microsoft Graph reports and/or Exchange Online PowerShell to validate mailbox activity.
Calculate the most recent activity across all trusted sources.
Disable only users confirmed inactive across all configured sources.
```

This methodology solves the immediate issue of cloud-first sales users being incorrectly flagged as inactive while also creating a reusable PowerShell foundation for future Azure, Entra ID, and Microsoft 365 auditing features.

---

# Reference Links

```text
Microsoft Graph PowerShell SDK:
https://learn.microsoft.com/en-us/powershell/microsoftgraph/overview

Connect-MgGraph:
https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.authentication/connect-mggraph

Microsoft Graph app-only authentication:
https://learn.microsoft.com/en-us/powershell/microsoftgraph/app-only

Microsoft Entra inactive user management:
https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-manage-inactive-user-accounts

signInActivity resource:
https://learn.microsoft.com/en-us/graph/api/resources/signinactivity

List sign-ins:
https://learn.microsoft.com/en-us/graph/api/signin-list

Mailbox usage detail report:
https://learn.microsoft.com/en-us/graph/api/reportroot-getmailboxusagedetail

Exchange Online PowerShell:
https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell
```
