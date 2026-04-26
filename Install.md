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

AD-PowerAdmin can be run manually, on-demand, or installed for full automation. To install the fully automated version, manually run the script, and in the main menu, enter "i" and enter to start the installer process.
 The install process does a few things that are required to manage Windows Scheduled Tasks automatically. To manage schedule tasks, the following configurations are made to Active Directory.

 - A standalone Managed Service(sMSA) account named "ADPowerAdmMSA" is created. The sMSA account, "ADPowerAdmMSA", user account is restricted to the one computer it is installed on.
 - The sMSA account, "ADPowerAdmMSA", is given Domain Admins rights. Its is required, and no, there is not a more limited permissions set to preformed the tasks needed.
 - A new Group Policy is created named "AD-PowerAdminGPO". This GPO gives the "ADPowerAdmMSA" user account the "Log on as a service" permissions.
 - A Scheduled Task is created with the sMSA account, "ADPowerAdmMSA", that will launch the AD-PowerAdmin script daily at 9AM.

#