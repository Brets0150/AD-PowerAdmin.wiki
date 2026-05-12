# Unattended Task Logging

## What It Is

AD-PowerAdmin writes a dedicated log file for every unattended execution. When the script
runs in unattended mode (`-Unattended -JobName ...`), all console output produced by the
scheduled job is captured to:

```
Reports\AD-PowerAdmin_Unattended.log
```

The file is opened in **append mode** on every run. Each run is delimited by a timestamped
boundary marker so individual executions can be located quickly:

```
=== Unattended Run Start: Daily | 2026-05-06 08:00:01 ===
... all job output ...
=== Unattended Run End: Daily | 2026-05-06 08:02:44 ===
```

---

## Why It Exists

Unattended jobs run as scheduled tasks on domain controllers or management servers. The
scheduled task process discards its console output after the process exits unless something
captures it. Before this feature existed, the only way to retain output was to set
`$global:Debug = $true`, which wrote everything to `AD-PowerAdmin_Debug.log` -- a shared
append log used by both interactive and unattended sessions simultaneously.

This created two problems:

1. **Silent failure.** When `$global:Debug = $false`, unattended job output went nowhere.
   Errors, warnings, and audit findings from nightly jobs were invisible unless someone
   happened to check the scheduled task's run history (which records only exit codes, not
   output).

2. **Mixed log.** When `$global:Debug = $true`, a single `AD-PowerAdmin_Debug.log` file
   interleaved output from interactive menu sessions and multiple unattended runs, making
   it difficult to trace the output of a specific scheduled execution.

The dedicated unattended log solves both problems: it is always written when unattended mode
runs, and it contains only the output of those runs.

---

## Controlling the Log

The log is controlled by a single setting in `AD-PowerAdmin_settings.ps1`:

```powershell
[bool]$global:UnattendedLog = $true
```

| Value | Behavior |
|---|---|
| `$true` (default) | Unattended runs write to `Reports\AD-PowerAdmin_Unattended.log` |
| `$false` | Falls back to `$global:Debug` behavior (debug log only, or no log) |

The unattended log is **independent of `$global:Debug`**. Both flags can be set independently:

| `$global:UnattendedLog` | `$global:Debug` | Unattended Output Goes To |
|---|---|---|
| `$true` | `$true` | `AD-PowerAdmin_Unattended.log` only |
| `$true` | `$false` | `AD-PowerAdmin_Unattended.log` only |
| `$false` | `$true` | `AD-PowerAdmin_Debug.log` (legacy behavior) |
| `$false` | `$false` | nowhere |

---

## How It Works

`Initialize-UnattendedLog` is a function in `AD-PowerAdmin.ps1` modeled after the existing
`Initialize-Debug` function. It is called at three points inside `Start-Automation`:

1. **At the start of the run** -- before the boundary marker and before any job executes.
2. **Before the Daily-path end marker** -- restores the log if a module function stopped the
   transcript during its own execution.
3. **Before the named-job-path end marker** -- same guard for single-job runs.

After writing the end boundary marker at points 2 and 3, `Stop-AllTranscripts` is called to
close the log cleanly before the process exits.

### PowerShell 5 / PowerShell 7 Transcript Behavior

PowerShell 5 supports only one concurrent transcript. PowerShell 7 supports nested
transcripts (multiple can run simultaneously). `Initialize-UnattendedLog` handles both
versions by calling `Stop-AllTranscripts` before starting the unattended log. This stops any
previously-started debug transcript in PS5 (ensuring only the unattended log is active) and
is a no-op in PS7 if no competing transcript is running.

After `Initialize-UnattendedLog` completes, `Initialize-Debug` is called immediately
afterward. In both PS5 and PS7, `Initialize-Debug` detects that a transcript is already
running and does nothing -- the unattended log remains the active transcript for the duration
of the run.

### Module-Started Transcripts

Some module functions start their own temporary transcript (e.g., to write a point-in-time
report), then stop it when the function exits. After such a function returns, the unattended
log transcript is no longer active. The `Initialize-UnattendedLog` calls before each end
marker handle this: they detect no transcript running and restart the unattended log so the
boundary marker is captured.

---

## Finding the Log

The log file is at:

```
<AD-PowerAdmin install directory>\Reports\AD-PowerAdmin_Unattended.log
```

Default install: `C:\Scripts\AD-PowerAdmin\Reports\AD-PowerAdmin_Unattended.log`

The file accumulates across runs. Search for a specific execution by date/time using the
boundary markers:

```powershell
Select-String -Path ".\Reports\AD-PowerAdmin_Unattended.log" -Pattern "Unattended Run Start"
```

The `Reports\` directory is excluded from the git repository and is never committed.

---

## Framework Integration

- `Initialize-UnattendedLog` lives in `AD-PowerAdmin.ps1` alongside `Initialize-Debug` and
  `Stop-AllTranscripts` -- the other transcript-management functions.
- `$global:UnattendedLog` is set in `AD-PowerAdmin_settings.ps1` alongside `$global:Debug`.
- The log file writes to `$global:ReportsPath` -- the same directory used by all other
  AD-PowerAdmin output files.
- No module code changes are required. The log is managed entirely by `Start-Automation` in
  the main script.
