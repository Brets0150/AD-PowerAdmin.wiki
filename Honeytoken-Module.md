# Honeytoken Module

## What It Does

The Honeytoken module (`AD-PowerAdmin_Honeypot`) deploys and monitors a hardened Active Directory user account specifically designed to be targeted by attackers. The account looks like a realistic service account but is never used legitimately. Any authentication attempt against it -- failed or successful -- is treated as a high-confidence indicator of malicious activity.

The module manages the full lifecycle:

- **Install:** Interactive wizard provisions the account with hardened attributes, creates a deny-logon security group, writes configuration to the settings file, and schedules automated monitoring on a configurable interval (default: 15 minutes).
- **Monitor:** A scheduled task runs on a configurable interval, queries the Windows Security Event Log on all domain controllers for events involving the honeytoken account, and sends an email alert if any are detected.
- **Review:** An interactive report lets administrators manually query honeytoken activity across any time range and export results to CSV.
- **Verify:** A safety check validates the account has not accumulated dangerous privileges since deployment.
- **Remove:** A step-by-step decommissioning workflow removes the scheduled task, group memberships, the account itself (optionally), and clears the configuration.

---

## Why This Was Built

### The Threat: Password Spraying

Password spraying is a low-and-slow brute-force technique that bypasses account lockout policies by attempting a small number of passwords against a large number of accounts. A typical spray looks like this:

1. Attacker enumerates valid Active Directory usernames through LDAP, Kerberos pre-auth errors, OWA, or other enumeration paths.
2. Attacker selects one or two common passwords.
3. Attacker tries those passwords against every enumerated username, spacing attempts by minutes or hours.
4. Because only one or two attempts are made per account, lockout thresholds (typically 5-10 failures) are never crossed.
5. No individual account generates enough failed logons to trigger conventional alerts.

The attack is largely invisible in standard event log monitoring because volume-based thresholds are never crossed. Without cross-account correlation, a single failed logon per account looks like a forgotten password.

Password spraying is a primary initial-access method used by nation-state actors, ransomware operators, and commodity threat actors. It has been the root cause of numerous high-profile breaches.

### The Detection Gap

Conventional Active Directory monitoring detects password spraying through:

- Account lockout events (4740) -- ineffective if the spray stays below the lockout threshold.
- Failed logon volume thresholds -- requires cross-account correlation and tuning; high false-positive rate.
- SIEM correlation rules -- requires infrastructure that many organizations lack.

These controls detect spraying reactively and noisily. They require either a large number of attempts before alerting or extensive tuning to suppress false positives.

### The Honeytoken Solution

A honeytoken account creates a zero-false-positive detection point:

- The account is never used by any legitimate user, service, or application.
- Any authentication attempt is therefore illegitimate by definition.
- A single 4625 (failed logon) or 4768 (Kerberos TGT request) against the account is immediately actionable.

This shifts the detection from probabilistic (many events may indicate an attack) to deterministic (any event is an attack indicator). The honeytoken acts as a tripwire embedded in the credential space.

Because the account's username is indistinguishable from a real service account to an external observer who has enumerated it, it catches spray attempts that would never trigger lockout-based controls. A single attempt generates an alert.

---

## Deployment Design

### Username Selection

The provisioning wizard presents seven curated usernames designed to look like plausible service accounts:

| Username | Display Name | Department |
|---|---|---|
| svc_backup_sync | Backup Sync Service | Infrastructure |
| svc_print_audit | Print Audit Service | IT Operations |
| svc_file_index | File Index Service | Infrastructure |
| svc_report_reader | Report Reader Service | Finance |
| vpn.healthcheck | VPN Health Check | Network Operations |
| adm_helpdesk_temp | Helpdesk Admin Temp | IT Support |
| sql_report_reader | SQL Report Reader | Business Intelligence |

These names were selected because they resemble real service accounts found in enterprise environments. An attacker who has enumerated AD usernames will not be able to distinguish them from legitimate accounts.

Names that reveal the account's purpose (honeypot, trap, security_test, do_not_use) are deliberately excluded. The deception only works if the account looks real.

### Account Hardening

The provisioned account is configured to be useless if compromised:

| Attribute | Value | Reason |
|---|---|---|
| AccountPassword | 32-char cryptographically random | Unguessable; stored only in AD |
| PasswordNeverExpires | True | Prevents disruption to the detection control |
| CannotChangePassword | True | Prevents accidental or malicious password change |
| ChangePasswordAtLogon | False | Prevents interaction with logon flows |
| Enabled | True | Required to generate detection events |
| TrustedForDelegation | False | Prevents Kerberos delegation abuse |
| AccountNotDelegated | True | Prevents constrained delegation abuse |
| ServicePrincipalNames | None | Prevents Kerberoasting |
| Privileged group membership | None | Validated by Test-HoneytokenUserSafety |

### Deny-Logon Group and GPO

The module creates a Domain Local Security group (default: GG_Honeytoken_DenyLogon) and adds the honeytoken account to it. A Group Policy Object named `AD-PowerAdmin_HoneypotDenyLogon` is automatically created by the provisioning wizard, linked to the domain root, and configured with the following User Rights Assignments for the deny-logon group:

```
Deny log on locally                         (SeDenyInteractiveLogonRight)
Deny log on through Remote Desktop Services (SeDenyRemoteInteractiveLogonRight)
Deny log on as a batch job                  (SeDenyBatchLogonRight)
Deny log on as a service                    (SeDenyServiceLogonRight)
Deny access to this computer from the network (SeDenyNetworkLogonRight)
```

This GPO configuration ensures that even if an attacker guesses the password, the account cannot be used to authenticate successfully to any system. The account can still generate authentication attempt events (4625, 4768, 4771) which is the desired behavior for detection. A 4624 (successful logon) would indicate the GPO restriction is not in effect and should be treated as a critical finding.

The GPO is written directly to SYSVOL via `GptTmpl.inf` (the Security Configuration Engine format, written as UTF-16 LE). The GPT.INI version counter and the GPO's AD object (`versionNumber`, `gPCMachineExtensionNames`) are also updated so that domain controllers recognize the change and clients apply it automatically. Group Policy propagation typically takes 5-10 minutes after the wizard completes.

No manual GPO configuration is required. The deny-logon group, its GPO, and the privilege rights are all provisioned by the install wizard without administrator intervention.

---

## Monitored Events

The automated monitor and the interactive report both search for these Windows Security Event Log event IDs:

| Event ID | Source | Meaning | Severity |
|---|---|---|---|
| 4624 | Domain Controller | Successful logon | CRITICAL |
| 4625 | Domain Controller | Failed logon | HIGH |
| 4768 | Domain Controller | Kerberos TGT requested | HIGH |
| 4771 | Domain Controller | Kerberos pre-auth failed | HIGH |
| 4740 | Domain Controller | Account locked out | HIGH |

Event 4624 (successful logon) is classified as CRITICAL because the account should never successfully authenticate. Its occurrence means either the GPO deny-logon restriction is missing or was bypassed, or an attacker has found a logon path not covered by the policy.

All other events indicate an authentication attempt was made but did not succeed. A single attempt is sufficient to trigger an alert.

---

## Detection Methodology

### Configurable-Interval Monitor (Start-HoneypotMonitor)

The unattended monitor runs via the AD-PowerAdmin_HoneypotMonitor Windows scheduled task, created during installation. The task fires at the interval configured in `$global:HoneypotMonitorIntervalMinutes` (default: 15 minutes). The monitor:

1. Verifies that $global:HoneypotAudit is $true and $global:HoneypotUsername is set.
2. Enumerates all domain controllers in the domain using Get-ADDomainController -Filter *.
3. For each domain controller, searches the **Windows Security Event Log** (`Security` channel) on that DC for event IDs 4624, 4625, 4768, 4771, and 4740 using Get-WinEvent with a FilterHashtable. The lookback window is the configured interval plus one minute (e.g., 16 minutes when the interval is 15) to prevent timing gaps between consecutive task runs.
4. Enriches each event with XML EventData field extraction (TargetUserName, IpAddress, WorkstationName, LogonType, AuthenticationPackageName, ProcessName).
5. Filters results to events where TargetUserName matches the configured honeytoken username.
6. If events are found, classifies each as CRITICAL or HIGH based on event ID.
7. Builds a structured alert email with event details and recommended response actions.
8. Sends the alert via Send-Email to $global:ADAdminEmail.
9. Exports a timestamped CSV of full event details to $global:ReportsPath.

The monitor takes no action when no events are found, which is the expected normal state.

Each domain controller is queried independently because Active Directory authentication events are written to the Security Event Log on the DC that handled the authentication request. A password spray that reaches the domain may be processed by any DC, so all DCs must be queried to ensure complete coverage.

### Alert Contents

Each alert email includes:

- Total event count and CRITICAL count
- Per-event details: timestamp, domain controller, event ID, target account, source IP, workstation, logon type, auth package, process name
- Recommended immediate response actions
- Path to the exported CSV

### Interactive Report (Show-HoneypotReport)

The interactive report queries the same events (IDs 4624, 4625, 4768, 4771, 4740) from the **Windows Security Event Log** on every domain controller, using the same `Get-ADDomainController -Filter *` enumeration as the automated monitor. The time range is user-selected (1 hour, 24 hours, 7 days, or custom) rather than driven by the scheduled-task interval. Results are displayed in a severity-classified summary table. Full details can be exported to CSV.

---

## Safety Validation

The Test-HoneytokenUserSafety function checks nine criteria after provisioning and on demand:

1. Account is enabled (disabled account cannot generate detection events)
2. No SPNs configured (SPNs would expose the account to Kerberoasting)
3. Not trusted for unconstrained Kerberos delegation (enables full impersonation if compromised)
4. AccountNotDelegated flag is set (defense-in-depth against constrained delegation abuse)
5. Account is a member of the deny-logon group (ensures the GPO restriction is applied to this account)
6. Deny-logon GPO exists (`AD-PowerAdmin_HoneypotDenyLogon` is present in the domain)
7. Deny-logon GPO is linked to the domain root (restriction is in scope for all domain computers)
8. No membership in privileged groups (Domain Admins, Enterprise Admins, Schema Admins, Administrators, Backup Operators, Account Operators, Server Operators, Print Operators, Replicator, Enterprise Key Admins, Key Admins)
9. Scheduled task repetition interval matches `$global:HoneypotMonitorIntervalMinutes` (confirms the task was not modified outside the wizard and the lookback window is correctly aligned to the task frequency)

The safety check is run automatically at the end of the provisioning wizard and is available from the menu on demand for ongoing verification.

The research document recommends monthly verification to confirm the account has not been inadvertently modified, received new group memberships, or had its configuration drift. Running Test-HoneytokenUserSafety from the menu satisfies this requirement.

---

## Incident Response Guidance

When an alert fires:

1. Identify the source IP address and workstation name from the event details.
2. Search Security logs for other failed logons from the same source IP in the same time window. A single source attempting multiple accounts confirms a spray pattern.
3. Determine whether any successful logons (4624) from the same source occurred against other accounts.
4. If the source is an internal workstation: investigate that workstation for malware, credential theft, or misconfigured scripts using stale credentials.
5. If the source is external (VPN gateway, OWA, ADFS): block the source IP and review VPN or web authentication logs.
6. If other accounts were targeted by the same source: consider whether any of those accounts may have been compromised.
7. Reset passwords for any targeted accounts if compromise is suspected.
8. Review lockout policy, MFA coverage, and conditional access controls.
9. If the alert is from a known authorized scanner or identity audit tool: add the source to an exception list and document it.
10. Document findings, response actions, and outcome.

A 4624 (successful logon) is a critical finding requiring immediate escalation. The account should not be able to log on anywhere if GPO is correctly applied.

---

## Framework Integration

### Module Location

```
Modules/AD-PowerAdmin_Honeypot.psm1
Modules/AD-PowerAdmin_Honeypot.psd1
```

The module is discovered automatically by the AD-PowerAdmin module loader. No changes to AD-PowerAdmin.ps1 are required.

**Module dependency:** The Honeypot module calls `Install-ADPAGPOBaseline`, `Find-ADPAGPO`, `Remove-ADPAGPO`, and `Test-ADPAGPO` from `AD-PowerAdmin_GPOMgr`. Both modules must be present in `Modules/` for GPO automation to function. If GPOMgr is absent, the `Install-HoneypotGPO` call in the provisioning wizard will fail with a command-not-found error; account and group provisioning will still succeed.

### Menu Registration

The module registers a single main menu entry (Honeytoken Management) that opens a submenu with four actions:

```
Main Menu
  |-- Honeytoken Management
        |-- Install Honeypot Account
        |-- View Activity Report
        |-- Verify Account Safety
        |-- Remove Honeypot Account
```

### Unattended Job Registration

The module registers one entry in $global:UnattendedJobs:

| Job Key | Daily | Description |
|---|---|---|
| HoneypotHourlyMonitor | $false | Configurable-interval monitor; triggered by its own scheduled task |

The HoneypotHourlyMonitor job is not included in the Daily run (Daily = $false). It has its own Windows scheduled task (AD-PowerAdmin_HoneypotMonitor) that fires every `$global:HoneypotMonitorIntervalMinutes` minutes (default: 15) and calls:

```
PowerShell.exe -NonInteractive -NoProfile -File "AD-PowerAdmin.ps1" -Unattended -JobName 'HoneypotHourlyMonitor'
```

### Settings File

The module reads five variables from AD-PowerAdmin_settings.ps1:

| Variable | Type | Default | Purpose |
|---|---|---|---|
| $global:HoneypotAudit | bool | $false | Enables or disables the automated monitor |
| $global:HoneypotMonitorIntervalMinutes | int | 15 | How often the scheduled task fires (minutes); also controls the Security Event Log lookback window (interval + 1 minute) |
| $global:HoneypotUsername | string | '' | sAMAccountName of the honeytoken account |
| $global:HoneypotDenyGroup | string | 'GG_Honeytoken_DenyLogon' | Name of the deny-logon security group |
| $global:HoneypotOU | string | '' | OU DN where the account was created |

The provisioning wizard writes all five variables during installation. The removal workflow resets them to defaults. No other module writes to these variables.

### Scheduled Task

The AD-PowerAdmin_HoneypotMonitor scheduled task is created by New-HoneypotScheduledTask during installation. It runs under the sMSA account (ADPowerAdmMSA$) if the AD-PowerAdmin installer has been run, or under the current user as a fallback. The task triggers `$global:HoneypotMonitorIntervalMinutes` minutes after installation and repeats on that same interval indefinitely. Changing `$global:HoneypotMonitorIntervalMinutes` in the settings file and re-running the installation wizard (which recreates the task) applies the new interval. The task is removed during Remove-HoneypotAccount or can be removed manually from Task Scheduler.

---

## Architectural Justification

This capability is implemented as a dedicated module rather than being added to the Audits module for three reasons:

1. **Lifecycle complexity.** The honeytoken feature has a distinct installation workflow that writes to the settings file and creates a Windows scheduled task. This installation logic belongs in a dedicated module, not in a general-purpose audit module.

2. **Independent scheduling.** The monitor must run on a short, configurable interval (default: 15 minutes). The existing daily runner ($global:UnattendedJobs with Daily = $true) runs once per day. A dedicated scheduled task gives the monitor its own independent trigger without coupling it to the daily runner's timing.

3. **Scope separation.** Audit functions in AD-PowerAdmin_Audits.psm1 are passive observers of existing AD state. The Honeypot module actively creates and manages an AD object for deception purposes. This operational distinction warrants a separate module boundary.
