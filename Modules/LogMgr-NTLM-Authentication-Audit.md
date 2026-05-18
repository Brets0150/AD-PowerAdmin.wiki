# Log Manager: NTLM Authentication Audit

## Purpose

This feature enables administrators to discover which systems, users, and service accounts still authenticate using NTLMv1 or NTLMv2 in the domain. Identifying active NTLM consumers is a required first step before enforcing any NTLM restriction policy, since blocking without auditing can break legacy devices and applications unexpectedly.

For background on why NTLMv1 and NTLMv2 are risks, see [NTLMv1 and NTLMv2 Authentication Risks](Vulnerabilities/NTLMv1_NTLMv2_Authentication_Risks.md).

---

## Features

### Interactive NTLM Authentication Search

Menu path: **Event Log Manager** > **Search NTLM Auth Events**

Queries the `Microsoft-Windows-NTLM/Operational` log on every domain controller for the selected time window and displays:

- Total event count, NTLMv1 count, NTLMv2 count, unique source systems, and unique users.
- Per-event detail grouped by NTLM version (NTLMv1 displayed first as the higher-risk category).
- Fields: TimeCreated, UserName, DomainName, SourceComputer, SourceIpAddress, TargetServer, DomainController.
- Option to export full results to CSV in the Reports directory.

When no events are found, the output explicitly reports each version separately (`[OK] NTLMv1 : No events detected` / `[OK] NTLMv2 : No events detected`) rather than a generic "no events" message, making it unambiguous which protocol versions were audited and found clear.

### Daily Automated Summary Report

Unattended job key: `NTLMAuthDailySummary`

When enabled, runs as part of the daily scheduled job set. Queries all domain controllers for the past 24 hours of NTLM events, builds a grouped summary by NTLM version and source, exports a full CSV, and emails the summary to the administrator.

The email subject always includes per-version status so the security posture is visible from the inbox without opening the message:

- Events found: `[AD-PowerAdmin] Daily NTLM Auth Summary - YYYY-MM-DD - NTLMv1: 3 DETECTED | NTLMv2: 47`
- No events: `[AD-PowerAdmin] Daily NTLM Auth Summary - YYYY-MM-DD - No NTLMv1 or NTLMv2 Detected`

The email body NTLMv1 and NTLMv2 count lines append `[NOT DETECTED]` when a version's count is zero, providing an explicit clear status. When no events at all are recorded, the body lists NTLMv1 and NTLMv2 status on separate lines to match the interactive display.

NTLMv1 events are flagged explicitly as high risk. NTLMv2 events are listed separately. The report groups activity by user and source computer, with first-seen and last-seen timestamps, to help identify recurring dependencies.

---

## Prerequisite: Enable NTLM Audit Policy

The `Microsoft-Windows-NTLM/Operational` log is not populated by default. Before NTLM authentication events will appear, the following GPO settings must be applied to domain controllers:

| Setting | Registry Path | Recommended Value |
|---|---|---|
| Audit NTLM authentication in this domain | HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\AuditNTLMInDomain | 7 (Enable all) |
| Audit Incoming NTLM Traffic | HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\AuditReceivingNTLMTraffic | 2 (All accounts) |

These settings are deployed via the **Enable NTLM Audit Policy** option in the **Best Practices GPO Deployer** module. See [GPO Best Practices Deployer](GPO-BestPracticesDeployer-Module.md) for deployment instructions.

After applying the GPO, allow **14 to 30 days** of data collection before drawing conclusions. Systems that authenticate infrequently (monthly backups, scheduled tasks, appliances) may not appear in shorter windows.

---

## Enabling the Daily Report

The daily NTLM report is disabled by default. To enable it:

1. Open `AD-PowerAdmin_settings.ps1`.
2. Set `$global:NTLMAuthDailyReport = $true`.
3. Verify `$global:ADAdminEmail` and SMTP settings are configured.
4. The report will run automatically with the next daily scheduled job execution.

---

## Recommended Workflow

```
1. Deploy NTLM Audit Policy GPO to Domain Controllers OU
2. Wait 14-30 days for authentication events to accumulate
3. Run Show-NTLMAuthEvents to review NTLM activity
4. Enable daily report for ongoing visibility
5. Identify and remediate each NTLMv1 consumer (legacy devices, applications, scripts)
6. After all NTLMv1 sources are remediated, deploy the Disable NTLMv1 GPO
7. Continue monitoring NTLMv2 and reduce dependency incrementally
8. When NTLMv2 dependencies are resolved, apply the Restrict Domain NTLM GPO
```

See [Best Practices GPO Deployer](GPO-BestPracticesDeployer-Module.md) for the GPO enforcement options.

---

## Framework Integration

**Module:** `AD-PowerAdmin_LogMgr`

**Menu registration:** The `SearchNTLMAuthEvents` item is added to the `LogMgrMenu` submenu in `Initialize-Module`. It appears under **Event Log Manager** alongside the existing lockout and failed logon search options.

**Scheduled job registration:** The `NTLMAuthDailySummary` job is registered in `$global:UnattendedJobs` with `Daily = $true`. It runs as part of the daily job set when `-Unattended -JobName Daily` is invoked.

**Settings dependency:** `$global:NTLMAuthDailyReport` (bool, default `$false`) gates the daily report. Set to `$true` in `AD-PowerAdmin_settings.ps1` to activate.

**Shared utilities used:**

- `Get-DatePickerGui` (Utils) -- date range selection in interactive search.
- `Export-AdPowerAdminData` (Utils) -- CSV export to `$global:ReportsPath`.
- `Send-Email` (Utils) -- email delivery for the daily report.

**Private helper:** `Get-NTLMAuthEvents` enumerates domain controllers, queries the NTLM Operational log, and normalizes event XML into structured records. It is not exported and not directly callable by other modules.

---

## Output Fields

| Field | Source |
|---|---|
| DomainController | Hostname of the DC queried |
| TimeCreated | Event timestamp |
| EventId | NTLM Operational log event ID |
| UserName | Authenticating account name |
| DomainName | Domain of the authenticating account |
| SourceComputer | Workstation or client hostname |
| SourceIpAddress | Client IP address |
| TargetServer | Server the client was authenticating to |
| NTLMVersion | NTLMv1, NTLMv2, or Unknown |
| LogonType | Logon type integer |
| ProcessName | Calling process name |
