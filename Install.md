## Installing AD-PowerAdmin

Installing AD-PowerAdmin involves three required steps:

1. **Download** -- obtain the latest release ZIP or clone the repository.
2. **Configure settings** -- populate all mandatory configuration variables. The recommended approach is the interactive Configuration Wizard; direct file editing is also supported.
3. **Run the installer** -- use the Installer sub-menu to create the managed service account, Group Policy Object, and scheduled task required for unattended operation.

### Requirements

 - PowerShell v5 or higher.
 - Domain Admin rights.
 - Install the script on a Domain Controller.
 - The `ActiveDirectory` (RSAT), `GroupPolicy` (RSAT/GPMC), and `DSInternals` PowerShell modules.

The **Install Dependencies** option installs all three for you and reports the status of each --
see [Dependency Installation](Dependency-Installation). The `ActiveDirectory` module is a hard
requirement of the main script: if it is missing, PowerShell refuses to launch AD-PowerAdmin at
all. On a host where the script will not start, install RSAT first with the manual command for
your platform:

    # Windows Server
    PS C:\> Install-WindowsFeature -Name RSAT-AD-PowerShell

    # Windows 10/11
    PS C:\> Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0

### Optional

 - Download the Have I Been Pwned NTLM breach hash database for breached password detection. The `AD-PowerAdmin_HIBP_PwndPwMgr` module handles this automatically — see the [Have I Been Pwned Module](HaveIBeenPwned_Module) wiki page for setup instructions. As of 2026 the full database is approximately 70 GB; directory mode is recommended for ongoing deployments.
 - Build or extend a list of organisation-specific weak passwords in `weak-passwords.txt`. The HIBP module downloads a baseline weak password list from weakpasswords.net automatically.

---

### Step 1 -- Download

Download the latest release ZIP file from GitHub for a stable production deployment, or clone the repository to get the current development version from the `main` branch.

    PS C:\Scripts> git clone https://github.com/Brets0150/AD-PowerAdmin.git
    PS C:\Scripts> cd AD-PowerAdmin

---

### Step 2 -- Configure Settings

All configuration is stored in `AD-PowerAdmin_settings.ps1` in the script directory. Every value marked `[Mandatory]` must be filled in before the installer will function correctly.

There are two ways to configure settings:

#### Recommended: Configuration Wizard

The Configuration Wizard is the recommended approach. It guides you through every settings section interactively, validates Active Directory OU distinguished names live, and automatically backs up the settings file before writing any changes.

Launch the script, then navigate to the wizard using the following menu path:

    PS C:\Scripts> ./AD-PowerAdmin.ps1

Main menu --> **AD-PowerAdmin Management** --> **Configure Settings Wizard**

Work through each settings section and fill in every value marked `[Mandatory]`. When the wizard is complete, **exit the script entirely** before proceeding to Step 3. This is required so that the next launch reads the updated global variable values from the freshly written settings file.

#### Alternative: Manual Edit

Open `AD-PowerAdmin_settings.ps1` in any text editor and update every value marked `[Mandatory]`. Save the file when done, then proceed to Step 3.

---

### Step 3 -- Run the Installer

Relaunch the script and run the installer from the Installer sub-menu:

    PS C:\Scripts> ./AD-PowerAdmin.ps1

If you have not already installed the required PowerShell modules, do that first:

Main menu --> **AD-PowerAdmin Management** --> **Install Dependencies**

This installs only the supporting software AD-PowerAdmin needs and makes no changes to Active
Directory. It is optional here -- **Install AD-PowerAdmin** installs `DSInternals` on its own --
but running it first surfaces any missing RSAT component before the installer starts making
changes to the domain. See [Dependency Installation](Dependency-Installation).

Then navigate to the installer using the following menu path:

Main menu --> **AD-PowerAdmin Management** --> **Install AD-PowerAdmin**

The installer makes the following changes to Active Directory to enable unattended scheduled execution:

 - A standalone Managed Service Account (sMSA) named "ADPowerAdmMSA" is created and restricted to the computer it is installed on.
 - The sMSA account "ADPowerAdmMSA" is granted Domain Admins rights. This is required; no more limited permission set supports all tasks performed by the script.
 - A Group Policy Object named "AD-PowerAdminGPO" is created and grants the sMSA account "Log on as a service" rights.
 - A Scheduled Task is created under the sMSA account that launches AD-PowerAdmin daily at 9 AM.

---

## Updating Modules

AD-PowerAdmin modules receive security fixes, new audit checks, and operational improvements independently of the core script. The **Update Modules** option in the AD-PowerAdmin Management submenu fetches the latest module files from GitHub and applies them locally without requiring a manual file comparison or replacement.

### Update Channels

The update source is controlled by `$global:UpdateChannel` in `AD-PowerAdmin_settings.ps1`.

| Channel | Value | Source |
|---|---|---|
| Release (default) | `'Release'` | Latest officially tagged GitHub release |
| Development | `'Development'` | Live `main` branch (latest committed work) |

Use `'Release'` in production environments. Use `'Development'` if you are running a pre-release build and need fixes that have not yet been packaged into a release.

### What the Update Process Does

1. Reads `$global:UpdateChannel` to determine the Git ref (`main` or the latest release tag).
2. For the Release channel, queries the GitHub Releases API to resolve the current tag.
3. Discovers every `.psm1` and `.psd1` file in the local `Modules/` directory.
4. Downloads each file from `raw.githubusercontent.com` using the resolved ref.
5. Compares the remote content to the local copy.
   - If identical: reports the file as up to date; no changes are made.
   - If different: backs up the existing local file to `Reports\ModuleBackups\{timestamp}\`, then overwrites it with the downloaded version.
   - If the file does not exist on the remote (local-only module): skips with a warning.
6. Prints a summary of updated, up-to-date, and skipped files.

### After Updating

PowerShell loads module code at import time. Updated files on disk are not reflected in a running session until the session is restarted. After running an update, close and reopen the PowerShell console before relying on the new module behaviour.

### Backup Location

Pre-update copies of changed files are saved to:

```
Reports\ModuleBackups\{yyyyMMdd_HHmmss}\
```

The `Reports\` directory is created automatically by AD-PowerAdmin at startup. Each update run creates its own timestamped subfolder so multiple update histories are preserved side by side.