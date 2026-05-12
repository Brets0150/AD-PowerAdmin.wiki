# Welcome to the AD-PowerAdmin wiki!

<div align="center">
    <div style="display: flex; align-items: flex-start;">
        <img align=top src="https://cybergladius.com/wp-content/uploads/2023/02/ADPowerAdmin_Logo_half.png" />
    </div>
</div>

#  AD-PowerAdmin Overview
AD-PowerAdmin is a tool to help Active Directory administrators secure and manage their AD. Automating security checks ranging from User and Computer cleanup, password audits, security misconfiguration audits, and much more. The core philosophy is to automate daily testing of AD security and email when there is an issue. This tool focuses on common weaknesses, and attack-vectors adversaries use and defends against them.

# Features
Here is a quick list of features
- A module PowerShell framework so you can add your own custom functions to AD-PowerAdmin! Modules self-register their menu entries, sub-menus, and scheduled jobs — no changes to the main script are needed.
- **AD-PowerAdmin Management sub-menu**: install, test, or remove AD-PowerAdmin as a scheduled service (using an sMSA account), and install PowerShell 7, all grouped under a single main menu entry.
- **AD Audits sub-menu**: AD admin and user reports, inactive computer and user searches (report-only or with automatic disable and decommission), AD object search, and AD security best-practice checks.
- **Password Management sub-menu**: KRBTGT password rotation (age-checked or forced), breached and weak password audit report, and scheduled monthly email report.
- **AD Access Rights Audits sub-menu**: high-risk AD ACE audit and DCSync delegation risk audit.
- **Event Log Manager sub-menu**: account lockout search, currently locked-out user lookup with unlock option, and failed logon event search.
- **Have I Been Pwned sub-menu**: automated install of the .NET SDK and HIBP downloader tool, download and incremental update of the NTLM breach hash database (~70 GB), weak password list download from weakpasswords.net, installation verification, and a built-in troubleshooting guide.
- Disable and decommission User accounts manually, or automatically, that have not been used within X days.
- Disable and decommission Computer accounts manually, or automatically, that have not been used within X days.
- Audit Accounts within a high-privilege group. A complete view of users with or the ability to escalate to Domain Admin group rights.
- Breached or weak User password audit. Users with breached or weak passwords will automatically be emailed telling them to update their password within a grace period. Users who do not update their password then have the attribute "User must change password at next logon" set. Supports both single-file and directory-based incremental HIBP downloads.
- Monthly email report of weak passwords and settings. The report can be run on-demand as well.
- Rotate the Kerberos KRBTGT Active Directory user password automatically. Golden Ticket attack defense.
- Audit Active Directory security settings. This includes checking for weak settings and misconfigurations.
- AD Searching tools.
- Decommission AD user accounts on demand: strips all group memberships (preserving a record of former groups in the account description), rotates the password, disables the account, and moves it to the disabled OU.
