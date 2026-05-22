
# Password Audit for Users
The Password Audit checks for the following.
- Weak or breached passwords.
- Groups of User accounts that all have the same password.
- User accounts will never expire.
- Administrative accounts are allowed to be delegated to a service account.

## Breach Detection — Have I Been Pwned Database

To check for known breached passwords, AD-PowerAdmin uses the Have I Been Pwned (HIBP) NTLM password hash database. The `AD-PowerAdmin_HIBP_PwndPwMgr` module automates the installation and maintenance of this database — you do not need to download or manage the files manually.

See the [Have I Been Pwned Module](HaveIBeenPwned_Module) wiki page for full setup instructions, including how to choose between single-file and directory mode, how to install the required tools, and how to download and schedule regular database updates.

**As of 2026 the full hash database is approximately 70 GB.** Directory mode is recommended for ongoing deployments for two reasons:

- **Incremental updates**: only changed range files are downloaded on each refresh, making weekly updates far more efficient than replacing the entire 70 GB dataset.
- **Fast prefix-based lookups**: the audit groups AD accounts by their 5-character NTLM hash prefix and reads only the range files that match those prefixes. A typical AD environment produces at most a few hundred unique prefixes, so the audit reads only a few hundred files out of roughly one million -- rather than scanning the full flat file. Audits complete in seconds. This fast completion is by design and reflects the bounded search scope, not incomplete processing.

## Weak Password Dictionary

In addition to the breach database, the audit checks passwords against a weak password dictionary. The HIBP module downloads this list automatically from [weakpasswords.net](https://weakpasswords.net/) as part of the regular update process. You can also update it independently by selecting **Update Weak Passwords** from the **Manage HIBP Database** sub-menu.

You can supplement the downloaded list with company-specific weak passwords by editing the `weak-passwords.txt` file directly. Consider adding passwords that are common within your organisation, such as entries based on the company name, city, founding year, or well-known internal nicknames. One password per line.

Example: `CompanyName2024!`, `CompanyInitials2024!`, `CityName@YearFounded`, etc.

The file must be named `weak-passwords.txt` and reside in the same directory as `AD-PowerAdmin.ps1`.

## Interactive Audit Search Scope

When running the **Password Audit Report** or **Password Audit Report and Email** options from the interactive menu, the audit will first display the currently configured search scope and prompt:

```
  Configured search scope: OU=Users,DC=example,DC=com
  Expand search to all of Active Directory? [y/N] (default: No = use configured scope)
```

- **Pressing Enter (or any non-yes input)**: uses the OU configured in `$global:PasswordQualityTestSearchOUbase` in `AD-PowerAdmin_settings.ps1`. This is the default and the recommended option for targeted audits in large domains.
- **Entering `y` or `yes`**: overrides the OU filter and runs the audit against all user accounts in the domain. Use this when you need a complete domain-wide view, such as before a security review or when the configured OU does not cover all accounts of interest.

If no OU is configured (the setting is empty), both options produce the same result: a full-domain audit. The scheduled `Start-MonthlyPasswordAudit` unattended job is not affected by this prompt and always uses the configured scope.

## Notification and Enforcement Workflow

When the password audit is enabled in `AD-PowerAdmin_settings.ps1`, the audit runs every day at 9 AM as part of the daily scheduled task. Each daily run checks all user accounts against the weak password dictionary and the HIBP breach database. Any user whose password is found to be weak or breached is notified by email at that time.

After notification, users have a configurable number of days to change their password (default is 3 days). If they have not changed it within that window, the **User must change password at next logon** flag is set on their account automatically.

The daily audit detects and notifies -- it does not send a summary report every day. On the first day of each month the script sends a separate summary email to the configured admin address with a full password audit report covering all findings.

# Process Flow
<div align="center">
    <div style="display: flex; align-items: flex-start;">
        <img align=top src="https://cybergladius.com/wp-content/uploads/2023/02/ADPowerAdmin_WeakPWTest.png" />
    </div>
</div>

# Notes
- You must update the settings in `AD-PowerAdmin_settings.ps1` to match your AD setup before running the audit.
- The follow-up process to ensure users change their password is handled via a Windows scheduled task created automatically by the script.
- The process by which password data is pulled uses a DCSync. This can trigger an alert in your SIEM. A DCSync is not an attack — it is a normal replication process — but attackers are known to abuse it to retrieve password hashes.
- If non-user accounts show the warning 'These administrative accounts are allowed to be delegated to a service', this may be a false positive. See this post for more details: https://social.cybergladius.com/@CyberGladius/109649278142902592

#
