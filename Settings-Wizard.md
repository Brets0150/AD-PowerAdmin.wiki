# Settings Configuration Wizard

## What It Does

The Settings Configuration Wizard (`Start-SettingsWizard`) guides an administrator through every
configurable variable in `AD-PowerAdmin_settings.ps1`, section by section, from a single menu
selection. It displays each variable's current value as the default, prompts for a new value, and
writes the updated file only after explicit confirmation.

Before writing, the wizard creates a read-only backup of the original file (`.txt` extension,
read-only attribute set). The wizard never modifies
any variable that the user does not explicitly change.

---

## Why This Was Built

`AD-PowerAdmin_settings.ps1` is a ~350-line PowerShell file that every new deployment must
configure before the tool can function. Mandatory settings -- email addresses, OU paths, and SMTP
configuration -- are left blank in the default file. Missed or incorrectly entered values cause
silent failures in daily audit jobs: no errors appear, but reports are never sent and accounts are
never processed.

Common failure modes observed in fresh deployments:
- `ADAdminEmail` and `SMTPServer` left blank -- audit reports are generated but never delivered.
- `InactiveComputersLocations` and `InactiveUsersLocations` left at example `DC=EXAMPLE,DC=COM`
  values -- the inactive account cleanup runs against a non-existent domain root and silently
  processes nothing.
- OU paths typed incorrectly -- AD queries fail at runtime with non-obvious errors.

The wizard eliminates the manual-edit barrier, validates OU Distinguished Names against the live
AD environment before accepting them, and reduces the risk of misconfiguration on first deployment.

---

## How to Use

### Launching the Wizard

From the AD-PowerAdmin interactive menu:

1. Select **AD-PowerAdmin Management**.
2. Select **Configure Settings Wizard**.

Or call directly from a PowerShell session after importing the module:

```powershell
Start-SettingsWizard
```

### Navigating Sections

The wizard walks through sections in a fixed order matching the layout of `AD-PowerAdmin_settings.ps1`:

1. Debugging
2. Mandatory Configuration (email, MSA account name, install directory)
3. Optional Module Settings (update channel)
4. Optional Daily Tasks (enable/disable each automated job)
5. Kerberos KRBTGT Settings
6. Inactive Computer Cleanup (inactivity threshold, OU location pairs)
7. Inactive Users Cleanup (OU location pairs)
8. Password Quality Test Settings (HIBP mode, OU scope, email settings)
9. Email / SMTP Settings
10. SYSVOL Security Audit
11. Exchange AD Security Audit
12. Honeytoken Account Settings

At every prompt:
- **Press Enter** to keep the current value and move on. The current value is always displayed
  before the prompt.
- **Type a new value** and press Enter to change it.

### OU Search

For settings that require an Organizational Unit DistinguishedName (OU path), the wizard offers
three input methods:

1. **Press Enter** -- keep the current value.
2. **Type `?`** -- browse all OUs in Active Directory. The wizard queries
   `Get-ADOrganizationalUnit -Filter *`, sorts results by DistinguishedName, and presents a
   numbered list. Type the number of the desired OU to select it.
3. **Type a DN directly** -- the wizard validates the DN against AD before accepting it. If the DN
   is not found, a warning is shown and you are asked whether to use it anyway.

Settings that use OU Search:
- `InactiveComputersLocations` (SearchOUbase and DisabledOULocal per entry)
- `InactiveUsersLocations` (SearchOUbase and DisabledOULocal per entry)
- `PasswordQualityTestSearchOUbase` (optional; empty = audit all users)
- `HoneypotOU` is managed by the Honeypot wizard; not prompted here.

### Array Settings (Inactive Computer and User Locations)

`InactiveComputersLocations` and `InactiveUsersLocations` are arrays of hashtables, each
containing a search path and a disabled-OU destination. The wizard:

1. Displays the current entries.
2. Asks whether to replace all entries (`y/N`; default No).
3. If yes: collects one or more new entries in a loop. Each entry requires a `SearchOUbase` and
   a `DisabledOULocal`. After each entry, the wizard asks whether to add another.
4. All new entries replace the existing array when the file is written.

To keep the current entries unchanged, press Enter (accept the No default) at the replacement
prompt.

### HIBP Hash Data Mode

`AD-PowerAdmin_settings.ps1` supports two modes for the Have I Been Pwned NTLM hash database:

| Mode | Variable | Description |
|---|---|---|
| Single-file | `NtlmHashDataFile` | One large sorted flat file (~70 GB). Simple but requires re-downloading the entire file on each update. |
| Directory (recommended) | `NtlmHashDataDir` | One file per 5-character hash prefix. First download is ~70 GB; subsequent updates are incremental (only changed range files are re-downloaded). |

The wizard prompts for both variables. To use single-file mode, leave `NtlmHashDataDir` empty.
To use directory mode, set `NtlmHashDataDir` to the desired folder name.

### SMTP Password Warning

`SMTPPassword` is stored in plaintext in the settings file. Before prompting for it, the wizard
displays:

```
WARNING: Restrict access to AD-PowerAdmin_settings.ps1 to Domain Admins only.
Press ENTER to keep the current value without displaying it.
```

Pressing Enter at this prompt leaves the existing value unchanged (the password is not displayed
or re-entered).

### Variables Skipped by the Wizard

The following variables are not prompted because they are managed by other wizards or require
manual editing:

| Variable | Reason skipped |
|---|---|
| `PwAuditAlertEmailMessage` | Multi-line string with variable interpolation; must be edited manually. |
| `ExchangeGroupsToAudit` | Pre-configured array of Exchange group names; modify only if your environment uses non-standard Exchange group names. |
| `HoneypotUsername` | Set automatically by the Honeypot install wizard. |
| `HoneypotDenyGroup` | Set automatically by the Honeypot install wizard. |
| `HoneypotOU` | Set automatically by the Honeypot install wizard. |

The wizard displays a note when it skips these variables.

### Confirming and Writing

After all sections are complete, the wizard displays a summary of every value that was changed
(unchanged values are not listed). The summary shows the variable name and new value for all
changes except `SMTPPassword` and array entries (which are summarized without displaying the
full content).

You are then asked:

```
Write these changes to AD-PowerAdmin_settings.ps1? (y/N)
```

The default is **No**. Pressing Enter without typing `y` discards all changes and exits without
modifying any file.

### The Backup File

When you confirm the write, the wizard creates a backup at:

```
AD-PowerAdmin_settings.ps1.bak
```

in the same directory as the settings file. The backup is an exact copy of the file as it existed
before the write. If the backup cannot be created, the wizard warns you and offers a choice to
continue anyway or abort.

---

## Integration with AD-PowerAdmin

- **Module:** `AD-PowerAdmin_Installer.psm1`
- **Menu path:** AD-PowerAdmin Management > Configure Settings Wizard
- **Command:** `Start-SettingsWizard`
- **Unattended job:** None. The wizard is interactive only.

The settings file is located using `$global:ThisScriptDir`, which points to the directory
containing `AD-PowerAdmin.ps1`. This is always the active settings file regardless of whether
AD-PowerAdmin is running from its source directory or its installed location.

---

## After Running the Wizard

1. Restart AD-PowerAdmin (or open a new PowerShell session and re-import) for the new settings
   to take effect. The settings file is dot-sourced at startup; changes are not applied to an
   already-running session.
2. Verify the installation using **AD-PowerAdmin Management > Test Installation**.
3. If email settings were changed, use **Utils > Send Test Email** to confirm delivery.
