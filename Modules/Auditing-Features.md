# AD Adudit and Hardening Tools

## Audit for AD Security Best Practices
This audit will look for many small security and best practices recommendations. Most of the tests are simple but could leave an AD server open to attack. Test performed include the following.

    - High-privilege account membership (Domain Admins, Enterprise Admins, and the other high-value target groups), with each account's enabled state and last logon. This is the same data as the "Audit AD Admin Account Report" below and runs as the first section of the check.
    - Unprivileged accounts with "adminCount=1" attribute set. [REF-LINK](https://social.cybergladius.com/@CyberGladius/109649278142902592)
    - Users and computers with non-default Primary Group IDs.
    - Disabled accounts with Group Membership other than 'Domain Users' group.
    - Check if default "Computer" folder in AD has computer objects in it.
    - Check the domain password & lockout policy setting and make recommendations.
    - Audit for AD objects with DCSync rights ACEs on the root domain.
    - Audit for AD objects with high-risk ACEs on the root domain.
    - Check for inactive computer accounts.
    - Check for inactive user accounts.
    - Check for user accounts with weak or breached passwords.
    - Check for user accounts with the "Password never expires" option set.
    - Check for passwords stored with reversible encryption.
    - Check for accounts with the same password.
    - Check for accounts with deligated rights to a service account.


## Audit AD Admin Account Report
This admin audit report will generate a list of all user accounts within the domain that have group membership in highly privileged groups. These groups should be used as little as possible, and membership should only be given if required by a job role. Here is a list of the groups audited.

 - Domain Admins
 - Enterprise Admins
 - Administrators
 - Schema Admins
 - Backup Operators
 - Account Operators
 - Server Operators
 - Domain Controllers
 - Print Operators
 - Replicator
 - Enterprise Key Admins
 - Key Admins

The audit includes Domain Controllers, and Managed Service Accounts. Any account that have group membership that could be used to escalate to Domain Admins will be listed in the report. This is a good way to find rogue domain controllers, and managed service accounts that have been compromised.

## Force KRBTGT password Update
This option will update the KRBTGT password for all domain controllers.
During normal operation, the KRBTGT password needs to be updated every 90 days, twice.
Every 90 days, update the KRBTGT password, wait 10 hours, then update it again.
Alternatively, use this scripts '-Daily' option to automate this process.

See my blog post for more details: https://cybergladius.com/ad-hardening-against-kerberos-golden-ticket-attack/

## Search for inactive computers
Search for computers that have been inactive for more than X days; default is 90 days. This will disable the computer,
strip all group membership, and move it to the Disabled.Desktop OU. This can be run manually or automated
via the 'Daily' option.

See my blog post for more details: https://cybergladius.com/ad-hardening-inactive-computer-objects/

!!NOTE!!: You must update the settings in 'AD-PowerAdmin_settings.ps1' to matches your AD setup.

## Search for inactive Users
Search for User that have been inactive for more than X days; default is 90 days. This will disable the user,
strip all group membership, and move it to the Disabled.Users OU. This can be run manually or automated
via the 'Daily' option.

See my blog post for more details: https://cybergladius.com/ad-hardening-inactive-computer-objects/

!!NOTE!!: You must update the settings in 'AD-PowerAdmin_settings.ps1' to matches your AD setup.

## Search Scope Handling When the OU Settings Are Not Configured

### What it does

The inactive user and inactive computer checks are scoped by the `SearchOUbase` value in each
entry of `$global:InactiveUsersLocations` and `$global:InactiveComputersLocations`. Those settings
ship with placeholder values (`OU=Desktops,DC=EXAMPLE,DC=COM` and similar), so on a fresh install
they do not resolve to anything in the domain.

How AD-PowerAdmin reacts to an unset or unresolvable `SearchOUbase` depends entirely on whether the
operation is **informational** or **destructive**:

| Mode | Caller | Unset / invalid `SearchOUbase` |
|---|---|---|
| Report only | AD Security Check, "Search Inactive Users", "Search Inactive Computers" | Operator is prompted: *"Search ALL of Active Directory for inactive users/computers for this report?"* Default is **Yes**. Answering No skips the check. |
| Disable | "Disable Inactive Users", "Disable Inactive Computers", the daily scheduled jobs | **Always fails.** No prompt, no fallback. Nothing is disabled, stripped, or moved. |

The prompt is asked **once per check**, not once per configured location. If every configured
location is unresolvable, the whole setting is treated as unconfigured and a single domain-wide
search runs. If at least one location resolves, a scope is genuinely configured -- the valid
locations are reported on and each unresolvable one is named in a warning, rather than silently
widening the search over the top of a real configuration.

`DisabledOULocal` is only validated in disable mode. A report moves nothing, so its value is
irrelevant there and no longer blocks the report from running.

### Why it was built

**The operational need.** The AD Security Audit is the first thing an administrator runs on a new
install, and it is purely informational. Before this change, the placeholder OU values caused both
inactive-account checks to abort with a configuration error, so the single most common finding in
AD -- stale, enabled accounts -- was reported as nothing at all. An audit that silently omits a
check because of an unconfigured setting is worse than one that reports a bad number, because the
operator has no signal that the check did not run.

**The best practice being enforced.** Stale enabled accounts are standing credentials nobody is
watching. They are a well-established initial-access and persistence foothold: nobody notices the
logons, nobody rotates the passwords, and the accounts frequently retain group memberships long
after the person or machine is gone. Disabling them is basic account lifecycle hygiene, and an
operator cannot act on what the audit never counted.

**Why disable mode must never fall back.** The asymmetry between the two modes is deliberate and is
the security-relevant part of this design. A domain-wide fallback in report mode costs a longer LDAP
query. The same fallback in disable mode would disable every inactive account in the domain, strip
its group memberships, and relocate it -- from nothing more than a typo in a settings file. Service
accounts, break-glass accounts, and infrequently used machine accounts would all be caught. The
blast radius of a wrong scope is not symmetric between reading and writing, so the handling of a
wrong scope is not symmetric either.

This also corrected a pre-existing hazard. `Search-InactiveUsers` previously fell back to scanning
the entire domain on an invalid `SearchOUbase` **in both modes**, with only a warning. That meant
the daily `Start-DailyInactiveUserAudit` job, which runs with `-ReportOnly $false`, would disable
every inactive user in the domain if the user OU settings were left at their defaults. Disable mode
now refuses outright.

### How it integrates

- **Module:** `AD-PowerAdmin_Audits`. The decision is made in the private helper
  `Resolve-InactiveSearchScope`, which is the single place both `Search-InactiveUsers` and
  `Search-InactiveComputers` consult. It returns whether to proceed, whether to search domain-wide,
  the search base to use, and human-readable scope text for console output.
- **Prompt-once behavior** lives in the `Search-MultipleInactiveUsers` and
  `Search-MultipleInactiveComputers` wrappers, which evaluate the whole location list before
  delegating.
- **Utils dependency:** `Get-ConfirmYesNo` (Yes/No prompt with an explicit default) and
  `Test-AdContainerPath` (DN existence and container-type validation) are exported from
  `AD-PowerAdmin_Utils` for framework-wide reuse.
- **Unattended safety:** `Get-ConfirmYesNo` returns its default without prompting when the session
  is non-interactive, so a scheduled task never blocks on input. This path is not reachable for the
  destructive jobs, which never prompt in the first place.

### A note on `Test-AdContainerPath`

The previous existence checks used `Get-ADOrganizationalUnit`, which only matches OUs. A correctly
configured search base is not always an OU -- the domain root (`DC=EXAMPLE,DC=COM`, which is the
shipped default for `InactiveUsersLocations`) and the default `CN=Computers` container are both
legitimate values that an OU-only check reports as non-existent. `Test-AdContainerPath` resolves the
DN with `Get-ADObject` and accepts `organizationalUnit`, `container`, `domainDNS`, and
`builtinDomain`, so a valid domain-root scope is no longer rejected as a misconfiguration.

#