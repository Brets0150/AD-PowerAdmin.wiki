# Have I Been Pwned Module

The `AD-PowerAdmin_HIBP_PwndPwMgr` module manages the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) NTLM password hash database used by the AD password quality audit. It detects when AD user accounts have passwords that have appeared in known data breaches.

The module also manages a weak password dictionary downloaded from [weakpasswords.net](https://weakpasswords.net/), which is used alongside the breach database to catch commonly used weak passwords.

All module actions are grouped under a single **Manage HIBP Database** entry in the main menu, which opens a dedicated sub-menu.

**No external tools or runtimes are required.** The downloader is embedded directly in the module as pure PowerShell 5.1. There is nothing to install before running a download.

---

## Sub-Menu Options

To reach these options: from the **Main Menu**, select **Manage HIBP Database**. The sub-menu will open with the following choices.

| Option | Description |
|---|---|
| Update HIBP Database | Downloads or incrementally refreshes the NTLM hash database and weak password list. Shows available disk space and warns about the ~70 GB first-time download before proceeding. |
| Update Weak Passwords | Downloads only the latest weak password list from weakpasswords.net. The full database update runs this automatically, but it can also be run independently. |
| Test HIBP Readiness | Verifies API reachability against `api.pwnedpasswords.com` and reports whether local hash data has been downloaded. |
| Remove HIBP Hash Data | Deletes the downloaded NTLM hash database files from this system to reclaim disk space (~70 GB). |
| Troubleshooting Guide | Displays a built-in step-by-step guide for diagnosing and resolving common downloader failures. See the [Troubleshooting](#troubleshooting) section below for a summary. |
| Configure Auto-Update | Set the automatic HIBP database update schedule: Monthly (1st of each month), Weekly (every Monday), or Disabled. Persists the choice to `AD-PowerAdmin_settings.ps1`. |

---

## Architecture

The downloader is implemented as a set of private helper functions inside `AD-PowerAdmin_HIBP_PwndPwMgr.psm1`, exposed through the public `Start-HibpDownload` function. It uses:

- `System.Net.HttpWebRequest` directly for all HTTP requests (no `Invoke-WebRequest` dependency)
- `Start-Job` for parallel worker processes that download range files concurrently
- `.part` file safety pattern: each download writes to a `.part` file first and is only renamed to its final name after passing validation
- ETag-based incremental updates: the manifest TSV tracks each range file's ETag so subsequent runs only download files that have changed on the server

Because there are no external processes involved, the downloader runs in the same PowerShell session as the rest of AD-PowerAdmin. There are no PATH, environment variable, or `DOTNET_ROOT` requirements.

### Worker Scriptblock Pattern

`Start-Job` creates new PowerShell processes that do not inherit the parent module's functions. The parallel download logic therefore re-declares all required helpers inside a self-contained `$workerScript` scriptblock. This is an implementation detail that requires no configuration.

---

## Download Modes

The module supports two ways of storing the NTLM hash data. The mode is selected by a single setting in `AD-PowerAdmin_settings.ps1`. The password audit detects which mode is in use automatically -- no changes to the audit configuration are needed.

### Single-File Mode

All NTLM hashes are downloaded into one large sorted flat file. This is the simplest configuration.

**As of 2026 the full file is approximately 70 GB.**

The downside is that every update replaces the entire file, re-downloading all 70 GB even when only a small number of hashes have changed. This makes routine weekly updates expensive in both time and bandwidth.

**To use single-file mode**, leave `$global:NtlmHashDataDir` empty in `AD-PowerAdmin_settings.ps1`:

```powershell
[string]$global:NtlmHashDataFile = 'pwned-passwords-ntlm-ordered-by-hash-v8.txt'
[string]$global:NtlmHashDataDir  = ''
```

### Directory Mode (Recommended)

Hash data is stored as approximately one million individual range files, each named by its 5-character hex prefix (for example, `A3B4C.txt`). Each file contains `SUFFIX:count` lines for all hashes in that prefix range.

#### Why directory mode is the preferred architecture

**Audit performance.** The password audit does not enumerate all one million files. Instead it collects the NT hashes of your AD user accounts, groups them by their 5-character hash prefix, and then reads only the range files whose names match those prefixes. Every other file in the directory is skipped entirely. A typical AD environment with hundreds or thousands of users has at most a few hundred unique 5-character prefixes, so the audit reads a few hundred files rather than scanning a 70 GB flat file from start to finish. This is why directory-mode audits complete in seconds. Fast completion is by design and does not indicate partial or incomplete processing -- every AD account is evaluated; only the irrelevant range files are never opened.

**Efficient incremental updates.** On the first run the full ~70 GB is downloaded. On subsequent runs the downloader compares each range file's ETag with the server and downloads only the files that have changed since the last update. A typical weekly refresh transfers a small fraction of the total dataset. Single-file mode has no equivalent mechanism -- every update replaces the entire 70 GB file.

**To use directory mode**, set `$global:NtlmHashDataDir` to a folder name in `AD-PowerAdmin_settings.ps1`:

```powershell
[string]$global:NtlmHashDataFile = 'pwned-passwords-ntlm-ordered-by-hash-v8.txt'
[string]$global:NtlmHashDataDir  = 'hibp-ntlm-hashes'
```

The folder is created automatically inside the script's root directory on the first download.

The manifest file (`hibp-ntlm-hashes\_manifest\ntlm-manifest.tsv`) tracks the ETag for every downloaded range file. This file is how the module determines whether a run is a first-time download or an incremental update.

---

## Getting Started

### Step 1 -- Choose a download mode

Edit `AD-PowerAdmin_settings.ps1` and decide whether to use single-file or directory mode as described above. Directory mode is recommended for any deployment that will run weekly updates.

### Step 2 -- Download the hash database

From the **Main Menu**, select **Manage HIBP Database** to open the sub-menu, then select **Update HIBP Database**.

On the first run you will see a warning about the ~70 GB download size. The warning also displays the available free space on the target drive so you can confirm there is enough room before proceeding. After you confirm, the download begins. Depending on your connection speed this may take several hours.

After the hash database is downloaded, the module automatically downloads the latest weak password list from weakpasswords.net.

### Step 3 -- Verify readiness

From the **Manage HIBP Database** sub-menu, select **Test HIBP Readiness**. This confirms that the API is reachable and that local hash data is present.

### Step 4 -- Configure automatic database updates

The `HibpUpdateHashes` unattended job runs as part of the daily `AD-PowerAdmin_Daily` scheduled task. The job calls `Start-HibpAutoUpdate`, which checks `$global:HibpAutoUpdateSchedule` and proceeds only on the configured day:

| Schedule value | When the update runs |
|---|---|
| `'Monthly'` | On the 1st of each month at 9:00 AM (the daily task time) |
| `'Weekly'` | Every Monday at 9:00 AM |
| `'Disabled'` | Never automatically; manual trigger only |

**Configure the schedule during installation:** The installer wizard (`Install-ADPowerAdmin`) prompts for this setting in the post-install phase.

**Change the schedule after installation:** From the **Main Menu**, select **Manage HIBP Database**, then select **Configure Auto-Update**. The new choice is written to `AD-PowerAdmin_settings.ps1` immediately.

**Trigger a manual update at any time regardless of schedule:**

```
.\AD-PowerAdmin.ps1 -Unattended -JobName 'HibpUpdateHashes'
```

Or from the interactive menu: **Manage HIBP Database** -- **Update HIBP Database**.

### Step 5 -- Understand the automated audit schedule

Once the hash database is in place and AD-PowerAdmin is installed as a scheduled task, the password audit runs automatically every day at **9:00 AM** with no additional configuration required.

**Daily at 9:00 AM -- User notification check**

Every day the scheduled task runs `Start-MonthlyPasswordAudit`. If any user accounts are found to have breached or weak passwords, those users receive an automated email notification and are given a grace period to remediate. The grace period length is set by `$global:PwAuditPwChangeGracePeriod` in `AD-PowerAdmin_settings.ps1`. Accounts that do not change their password within the grace period have "User must change password at next logon" enforced automatically.

This daily check is controlled by the `$global:WeakPasswordAudit` flag in `AD-PowerAdmin_settings.ps1`. Set it to `$true` to enable or `$false` to disable.

**Monthly on the 1st -- Full admin report**

On the first day of each month, in addition to the regular user notification check, a complete password audit report is generated and emailed to the administrator address configured in `AD-PowerAdmin_settings.ps1` (`$global:ADAdminEmail`). This report covers all breached and weak password findings across every domain account.

**Manual audit -- report only, no email**

To run the password audit on demand and view the results in the console without sending any emails:

> From the **Main Menu**, select **Password Management** -- then select **Password Audit Report**

**Manual audit -- report with admin email**

To run the password audit on demand and immediately email the full findings report to the administrator:

> From the **Main Menu**, select **Password Management** -- then select **Password Audit Report and Email**

---

## How the Password Audit Uses the Data

The password audit module (`AD-PowerAdmin_PasswordsCtl`) reads the HIBP data when checking AD user passwords. It detects the active mode from the same settings variables.

**Single-file mode**: The sorted flat file is passed directly to DSInternals `Test-PasswordQuality` via the `-WeakPasswordHashesSortedFile` parameter. DSInternals binary-searches the sorted file to locate each account's NT hash. Because the file is 70 GB, this takes considerably longer than directory mode.

**Directory mode**: A custom function (`Test-NtlmHashesInDirectory`) performs a prefix-based lookup rather than scanning the full dataset. It collects all AD account NT hashes and groups them by their 5-character hash prefix. It then opens only the range files whose names match those prefixes; the remaining 999,000+ files are never read.

Because a typical AD environment has at most a few hundred unique 5-character prefixes, the function reads only a few hundred files even when the directory contains roughly one million. This is the core architectural advantage of directory mode for auditing: search scope is bounded by the number of unique prefixes present in the AD accounts being audited, not by the total size of the dataset. Audits complete in seconds regardless of the total database size, and fast completion is correct behavior -- it reflects how few files actually need to be opened, not incomplete processing.

Results are merged into the audit output alongside any dictionary-matched weak passwords. The notification workflow -- user emails, follow-up tasks, and the monthly admin report -- is identical in both modes.

---

## Configuration Reference

All settings are in `AD-PowerAdmin_settings.ps1` under the **Password Quality Test Settings** section.

| Setting | Type | Default | Description |
|---|---|---|---|
| `$global:NtlmHashDataFile` | string | `'pwned-passwords-ntlm-ordered-by-hash.txt'` | Filename for the NTLM hash flat file used in single-file mode. |
| `$global:NtlmHashDataDir` | string | `'hibp-ntlm-hashes'` | Directory name for range files used in directory mode. Set to `''` to use single-file mode. |
| `$global:WeakPassDictFile` | string | `'weak-passwords.txt'` | Filename for the weak password dictionary downloaded from weakpasswords.net. |
| `$global:HibpAutoUpdateSchedule` | string | `'Disabled'` | Controls on which days the daily task runs `Start-HibpAutoUpdate`. Valid values: `'Monthly'` (1st of each month), `'Weekly'` (every Monday), `'Disabled'` (manual only). Configure via the installer wizard or the Configure Auto-Update submenu option. |

---

## Troubleshooting

If the downloader fails, select **Troubleshooting Guide** from the sub-menu for the full built-in reference. The guide covers these common scenarios:

**CloudFlare rate limiting**
The HIBP API is served through CloudFlare. Very high parallelism can trigger rate limiting. The default parallelism of 4 workers is conservative and should avoid this. If rate limiting occurs, the per-range retry logic will back off and retry automatically.

**Network timeout during a large first run**
The wrapper sets a 180-second per-request timeout for the initial run. If a range download consistently times out, check network stability. Interrupted runs are safe to restart -- the `.part` file pattern and manifest ensure that already-completed ranges are not re-downloaded.

**"Output file already exists" in single-file mode**
The wrapper passes `-Overwrite` automatically. This error should not appear in normal operation; if it does, delete the `.part` file (if present) and retry.

**Partial download / interrupted job**
In directory mode, the manifest records which ranges completed successfully. Re-running **Update HIBP Database** after an interruption will resume from where the previous run left off, skipping completed ranges.

**First run takes many hours**
This is expected for the ~70 GB initial download. In directory mode, all subsequent runs are incremental and transfer only changed ranges (typically a few hundred MB per week).

**Resolution procedure (when errors persist)**

1. Select **Test HIBP Readiness** to confirm API reachability and data presence.
2. Check the failure log in the `Reports\` directory (named `ntlm-hibp-failures-<timestamp>.log`) for specific range failures.
3. Re-run **Update HIBP Database** -- the manifest-based resume logic will retry only the failed ranges.
4. If the manifest is suspected to be corrupt, delete the `_manifest\` folder inside the hash data directory. The next run will perform a full re-download.
