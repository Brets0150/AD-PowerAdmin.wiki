## Installing AD-PowerAdmin
### Requirements
 - PowerShell v5 or higher.
 - Domain Admin rights.
 - Install the script on a Domain Controller.
### Optional
 - Download the Have I Been Pwned NTLM breach hash database for breached password detection. The `AD-PowerAdmin_HIBP_PwndPwMgr` module handles this automatically — see the [Have I Been Pwned Module](HaveIBeenPwned_Module) wiki page for setup instructions. As of 2026 the full database is approximately 70 GB; directory mode is recommended for ongoing deployments.
 - Build or extend a list of organisation-specific weak passwords in `weak-passwords.txt`. The HIBP module downloads a baseline weak password list from weakpasswords.net automatically.

### Installing
To get started download the latest release ZIP file or clone this repositories.

    PS C:\Scripts> git clone https://github.com/Brets0150/AD-PowerAdmin.git
    PS C:\Scripts> cd AD-PowerAdmin

You need to edit the settings file, "AD-PowerAdmin_settings.ps1", that resides within the "AD-PowerAdmin" folder. The settings that you need to change are indicated with a "`[Mandatory]`" flag.

After updating the AD-PowerAdmin file you can then run the AD-PowerAdmin scripts.

    PS C:\Scripts> ./AD-PowerAdmin.ps1

AD-PowerAdmin can be run manually on-demand, or installed for full unattended automation. To install the fully automated version, follow this sequence:

1. Launch the script.

       PS C:\Scripts> ./AD-PowerAdmin.ps1

2. From the main menu, open the **Configuration Wizard** and work through each settings section. At minimum, fill in every value marked `[Mandatory]`. The wizard validates OU distinguished names live and creates a backup of the settings file before writing any changes.

3. When the wizard is complete, **exit the script entirely** (do not proceed to the installer from the same session). This step is required so that the next launch picks up the updated global variable values from the freshly written settings file.

4. Relaunch the script.

       PS C:\Scripts> ./AD-PowerAdmin.ps1

5. From the main menu, navigate to the **Installer** sub-menu.

6. Select the **Install** option. The installer will configure Active Directory and create the scheduled task using the settings you just saved.

 The install process does a few things that are required to manage Windows Scheduled Tasks automatically. To manage schedule tasks, the following configurations are made to Active Directory.

 - A standalone Managed Service(sMSA) account named "ADPowerAdmMSA" is created. The sMSA account, "ADPowerAdmMSA", user account is restricted to the one computer it is installed on.
 - The sMSA account, "ADPowerAdmMSA", is given Domain Admins rights. Its is required, and no, there is not a more limited permissions set to preformed the tasks needed.
 - A new Group Policy is created named "AD-PowerAdminGPO". This GPO gives the "ADPowerAdmMSA" user account the "Log on as a service" permissions.
 - A Scheduled Task is created with the sMSA account, "ADPowerAdmMSA", that will launch the AD-PowerAdmin script daily at 9AM.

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