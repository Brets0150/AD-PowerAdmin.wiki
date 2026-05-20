# Main Script Update Wizard

## What It Does

`Update-ADPowerAdminMainScript` downloads the latest `AD-PowerAdmin.ps1` from GitHub and applies
it to the local installation. It checks the configured update channel, compares the remote file
against the local copy, displays the current and available version numbers, prompts for
confirmation, creates a protected backup, then replaces the local file.

The running PowerShell session is not interrupted. PowerShell reads the full script into memory
before execution begins, so overwriting the file mid-session is safe. The updated script takes
effect on the next launch.

---

## Why It Was Built

AD-PowerAdmin has separate automated update paths for its component types:

| Component | Update mechanism |
|---|---|
| Module files (`.psm1` / `.psd1`) | `Update-ADPowerAdminModules` |
| Settings file (`AD-PowerAdmin_settings.ps1`) | `Update-ADPowerAdminSettingsFile` |
| Main script (`AD-PowerAdmin.ps1`) | `Update-ADPowerAdminMainScript` (this) |

Before this function existed, `AD-PowerAdmin.ps1` was the only component with no automated update
path. Administrators had to manually download the file from GitHub, verify it, back up the old
copy, and replace it -- a process prone to skipped backups and version drift. This wizard brings
the main script in line with the rest of the update infrastructure.

---

## How to Use

From the AD-PowerAdmin interactive menu:

1. Select **AD-PowerAdmin Management**.
2. Select **Update Main Script**.

Or call directly from a PowerShell session after importing the module:

```powershell
Update-ADPowerAdminMainScript
```

The function will:

1. Query GitHub for the latest release tag (Release channel) or use the `main` branch
   (Development channel).
2. Download the remote `AD-PowerAdmin.ps1` and compare it against the local copy.
3. If the files are identical, report **[UP TO DATE]** and exit.
4. If the files differ, display the current and available version numbers and prompt:
   ```
   Apply update? (y/N)
   ```
5. On confirmation: create a timestamped backup, replace the local file, and display a
   restart notice.
6. On cancellation: exit with no changes.

---

## Update Channels

The update channel is controlled by `$global:UpdateChannel` in `AD-PowerAdmin_settings.ps1`:

| Value | Source |
|---|---|
| `Release` (default) | Latest tagged GitHub Release |
| `Beta` | Latest pre-release tagged GitHub Release |
| `Development` | `main` branch (latest uncommitted work) |

Use `Beta` to receive pre-release builds packaged as GitHub Releases without pulling raw
development code from the main branch. Use `Development` only in lab or staging environments.
Production deployments should use `Release`.

---

## Backup Security Model

Every backup created by AD-PowerAdmin's update functions is hardened with two controls:

1. **`.txt` extension appended** -- the backup filename becomes `AD-PowerAdmin.ps1.txt`. PowerShell
   will not execute or dot-source a `.txt` file, removing the executable association from the
   archived copy.

2. **Read-only attribute set** -- `Set-BackupFileProtection` applies `IsReadOnly = $true` to the
   backup file immediately after creation. This prevents accidental overwrite and makes the intent
   clear to anyone browsing the backup directory.

This model is applied consistently across all three backup-creating functions:

| Function | Backup location | Backup filename |
|---|---|---|
| `Update-ADPowerAdminMainScript` | `Reports\MainScriptBackups\yyyyMMdd_HHmmss\` | `AD-PowerAdmin.ps1.txt` |
| `Update-ADPowerAdminModules` | `Reports\ModuleBackups\yyyyMMdd_HHmmss\` | `<module>.psm1.txt` / `<module>.psd1.txt` |
| `Update-ADPowerAdminSettingsFile` | Same directory as settings file | `AD-PowerAdmin_settings.ps1.txt` |
| `Start-SettingsWizard` | Same directory as settings file | `AD-PowerAdmin_settings.ps1.txt` |

The primary protection is the extension change. The read-only flag adds a second, visible layer.
To inspect or restore a backup, rename it (removing the `.txt` suffix) after clearing the
read-only attribute:

```powershell
Set-ItemProperty -Path .\AD-PowerAdmin.ps1.txt -Name IsReadOnly -Value $false
Rename-Item -Path .\AD-PowerAdmin.ps1.txt -NewName AD-PowerAdmin.ps1
```

---

## Framework Integration

- **Module:** `AD-PowerAdmin_Installer`
- **Menu path:** AD-PowerAdmin Management > Update Main Script
- **Exported:** Yes (`FunctionsToExport` in `AD-PowerAdmin_Installer.psd1`)
- **Depends on:** `Get-ADPowerAdminLatestReleaseTag` (private, same module) for Release channel
  tag resolution; `Get-ADPowerAdminLatestPrereleaseTag` (private, same module) for Beta channel
  tag resolution; `Set-BackupFileProtection` (private, same module) for backup hardening.
- **No unattended job:** This operation requires interactive confirmation and is not registered
  in `$global:UnattendedJobs`.
