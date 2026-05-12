# Daily Lockout Summary Report

## What It Does

`Start-DailyLockoutSummaryReport` runs as a scheduled daily job. It queries the PDC Emulator's Security Event Log for account lockout events (Event ID 4740) from the preceding 24 hours, aggregates the results by username, and emails a formatted summary to the administrator address defined in `$global:ADAdminEmail`. A full CSV export of all raw lockout events is written to `$global:ReportsPath`.

The email report includes:

- Total lockout event count for the period
- Count of unique accounts affected
- Per-account breakdown: lockout count, first and last occurrence timestamps, and the caller system that triggered the lockout
- Path to the CSV export for deeper investigation

If no lockout events are found the job still sends a confirmation email ("No Lockouts Detected") so the administrator has a daily record that the job ran successfully.

The job is controlled by the `$global:LockoutDailyReport` boolean in `AD-PowerAdmin_settings.ps1`. Set it to `$false` to suppress execution without removing the job registration.

---

## Why It Was Built

Account lockout events are a primary indicator of several threat categories:

- **Credential stuffing / brute-force attacks** — repeated lockout events against one or more accounts, often from a single source IP, signal an automated password-spray or brute-force attempt.
- **Compromised or misconfigured service accounts** — a service running with stale credentials will lock out its associated account repeatedly and consistently, often targeting the same calling system each cycle.
- **Insider threats and lateral movement** — unusual lockout patterns (off-hours, unfamiliar source systems) can indicate an attacker moving laterally through the environment with stolen credentials.

Without a daily baseline, lockout activity accumulates silently in event logs and is only reviewed after a user complaint or a visible outage. By the time an administrator looks, the relevant log window may have rolled over. A proactive daily digest ensures that patterns are visible before they escalate and that the log retention window is never an obstacle.

This feature addresses the following operational security requirements:

- Continuous monitoring of authentication failure indicators
- Early detection of brute-force and credential-spray activity
- Daily accountability for account lockout volume across the domain

---

## Integration with the AD-PowerAdmin Framework

| Aspect | Detail |
|---|---|
| Module | `AD-PowerAdmin_LogMgr` (`Modules/AD-PowerAdmin_LogMgr.psm1`) |
| Function | `Start-DailyLockoutSummaryReport` |
| Unattended job key | `LockoutDailySummary` |
| Daily flag | `Daily = $true` — included in every `-JobName 'Daily'` run |
| Feature flag | `$global:LockoutDailyReport` in `AD-PowerAdmin_settings.ps1` |
| Email recipient | `$global:ADAdminEmail` (from settings) |
| Email sender | `$global:ReportsEmailFrom` (from settings) |
| CSV output | `$global:ReportsPath\DailyLockoutReport_<yyyyMMdd>.csv` |

### Underlying functions reused

- `Search-WindowsEventLogs` (LogMgr module) — called directly with explicit `-StartTime` and `-EndTime` parameters to avoid interactive prompts. The PDC Emulator is resolved automatically via `(Get-ADDomain).PDCEmulator`.
- `Export-AdPowerAdminData` (Utils module) — writes the raw event array to CSV.
- `Send-Email` (Utils module) — delivers the formatted report using global SMTP settings.

### Execution paths

```powershell
# Run as part of the daily scheduled task (normal production path)
.\AD-PowerAdmin.ps1 -Unattended -JobName 'Daily'

# Run in isolation for testing or on-demand reporting
.\AD-PowerAdmin.ps1 -Unattended -JobName 'LockoutDailySummary'
```

### Menu visibility

The job does not add an entry to the interactive main menu or the Event Log Manager sub-menu. It is a background automation function only. Interactive lockout investigation remains available through the existing "Event Log Manager" sub-menu via `Show-ADUserLockouts`.
