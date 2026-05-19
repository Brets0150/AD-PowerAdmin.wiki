# Honeytoken Module

## What It Does

The Honeytoken module (`AD-PowerAdmin_Honeypot`) deploys and monitors a hardened Active Directory user account specifically designed to be targeted by attackers. The account looks like a realistic service account but is never used legitimately. Any authentication attempt against it -- failed or successful -- is treated as a high-confidence indicator of malicious activity.

The module manages the full lifecycle:

- **Install:** Interactive wizard provisions the account with hardened attributes, creates a deny-logon security group, writes configuration to the settings file, and schedules automated monitoring on a configurable interval (default: 15 minutes).
- **Configure:** Post-install configuration wizard to adjust runtime settings (monitoring enable/disable, check interval, Kerberoasting SPN, monitor mode) without removing and reinstalling the account.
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
| ServicePrincipalNames | None (or one bait SPN) | No SPN = no Kerberoasting; optional bait SPN adds Event 4769 detection |
| AllowReversiblePasswordEncryption | Optional | Makes account a DCSync high-value target; password is random and useless |
| lastLogonTimestamp | Set to 5-21 days before provisioning | Account appears actively used to enumerating attackers |
| Description | Fake credential hint | Enticing text attracts attackers who are looking for password clues |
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

## Deception Enhancements

A basic honeytoken account -- a freshly created service account with no history -- can be identified by skilled attackers who are actively profiling AD objects. The module applies four additional deception layers to make the account indistinguishable from a real, carelessly administered service account. These are optional but strongly recommended because they increase both the probability of detection and the range of attack techniques covered.

### Enticing Description (Fake Credential Hint)

Each profile carries a `Description` field that looks like a careless administrator's password note:

```
"Backup sync svc acct - temp pw: Backup@2024"
"SQL reports svc - default install pw: SqlR3p0rt!"
```

These descriptions are visible to any user with read access to the AD object -- including any attacker who has enumerated the account via LDAP. An attacker looking for easy wins may attempt to authenticate with the hinted password, generating an immediate detection event. The descriptions are intentionally realistic: they match the kind of informal documentation that real administrators sometimes put in account description fields.

### Realistic Last Logon Timestamp

During provisioning, `New-HoneytokenUser` sets `lastLogonTimestamp` to a value 5-21 days prior to installation. This attribute replicates domain-wide and is visible to any AD enumeration tool. An account with a recent logon timestamp looks like an active service account; a freshly created account with no logon history is more likely to be recognized as a trap.

Note: `lastLogonTimestamp` (replicated) is distinct from `lastLogon` (per-DC, not replicated). Setting the replicated attribute ensures the realistic history is visible from any DC.

### Kerberoasting Bait SPN (Event 4769 Detection)

The provisioning wizard offers to set a Service Principal Name (SPN) on the honeytoken account. An account with an SPN is targetable by Kerberoasting tools: any attacker who has enumerated the account and its SPN can request a Kerberos service ticket for it without any special privileges. The resulting ticket is encrypted with the account's password hash.

Adding an SPN to the honeytoken provides two benefits:

1. **The account becomes more convincing.** Real service accounts frequently have SPNs. An account with a plausible service class SPN (e.g., `MSExchangeMBx/svc-backup-sync.corp.example.com`) looks like a real running service.
2. **Kerberoasting tooling generates an additional detection event.** Any Kerberoast attempt against the SPN produces Event 4769 in the Security log on the DC that processed the ticket request. Because the account's password is a random 32-character string, the resulting ticket hash is computationally infeasible to crack -- but the 4769 event is an immediate, high-confidence indicator that Kerberoasting tooling is in use in the environment.

The wizard auto-suggests an SPN based on the profile's service class and the domain FQDN (e.g., `MSExchangeMBx/svc-backup-sync.corp.example.com`). The admin can accept the suggestion, enter a custom value, or skip SPN assignment.

When a bait SPN is configured, the SPN value is stored in `$global:HoneypotSPN` in the settings file and propagated to decentralized DC deployments. The monitor runs a second XPath query for Event 4769 alongside the standard authentication event query.

### Reversible Password Encryption (DCSync Bait)

The provisioning wizard offers to enable `AllowReversiblePasswordEncryption` on the account. This attribute stores the account's password in a recoverable form in Active Directory, making the account a priority target for any operator with DCSync rights. Any adversary performing a DCSync attack who extracts the reversible-encrypted password will recover a cryptographically random 32-character string that cannot be used for further access -- but the act of targeting the attribute is detectable through DCSync monitoring.

This is an optional setting for environments that also monitor for DCSync activity (Event 4662 with extended right `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`). It increases the account's attractiveness as a target without introducing any real credential risk.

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
| 4769 | Domain Controller | Kerberos service ticket requested (Kerberoasting attempt) | HIGH |

Event 4624 (successful logon) is classified as CRITICAL because the account should never successfully authenticate. Its occurrence means either the GPO deny-logon restriction is missing or was bypassed, or an attacker has found a logon path not covered by the policy.

Event 4769 (Kerberos service ticket request) is monitored only when a Kerberoasting bait SPN is configured (`$global:HoneypotSPN` is non-empty). Any tool that requests a Kerberos service ticket for the honeytoken's SPN is performing a Kerberoasting attack. Because the account's password is a random 32-character string, the resulting ticket hash is computationally infeasible to crack -- but the event itself is a high-confidence indicator that Kerberoasting tooling is in use. Event 4769 uses `ServiceName` to identify the target account rather than `TargetUserName`; the monitor runs a second independent XPath query to capture these events.

All other events indicate an authentication attempt was made but did not succeed. A single attempt is sufficient to trigger an alert.

---

## Monitor Modes

The honeytoken monitor supports two operational modes controlled by `$global:HoneypotMonitorMode` in `AD-PowerAdmin_settings.ps1`. The mode determines where the Security Event Log is queried and how alerts are generated.

### Centralized Mode (default)

One central AD-PowerAdmin installation remotely queries every domain controller's Security Event Log over RPC/DCOM. This is the default mode (`HoneypotMonitorMode = 'Centralized'`) and requires no additional deployment beyond the main AD-PowerAdmin installation.

**When to use:** Environments where DCs respond to remote event log queries within a few seconds. Most environments with reasonably capable DCs work well in this mode.

**Limitation:** Remote Security Event Log queries go through the Windows Remote Event Log Service, which must scan the Security log on the DC even with server-side XPath filtering. On resource-constrained DCs (limited CPU, slow disks, very large Security logs) this scan can take 60-90 seconds or more per DC, making a full domain sweep slow.

### Decentralized Mode

A lightweight AD-PowerAdmin copy runs locally on each domain controller. It queries only the local Security log using direct file access -- no RPC, no DCOM, no Remote Event Log Service overhead. Each DC sends its own email alert independently when honeytoken activity is detected.

**When to use:** Environments where the centralized mode is unacceptably slow due to resource-constrained DCs. If a single DC takes 80+ seconds to respond to a remote Security Event Log query, the decentralized mode eliminates that overhead entirely by running the query on the DC itself.

**How it works:**
1. Run `Install-HoneypotDecentralized` from the Honeytoken Management menu.
2. Select which DCs to copy files to (individual selection or all DCs).
3. Choose a deployment path on each DC (default: `C:\Scripts\AD-PowerAdmin`).
4. The wizard copies the minimum required files to each selected DC via the UNC admin share (`\\DC\C$\...`), then creates or updates the `AD-PowerAdmin_HoneypotDCMonitor` Group Policy Object linked to the Domain Controllers OU. Group Policy delivers the `AD-PowerAdmin_HoneypotMonitor` scheduled task (running as `NT AUTHORITY\System`) to every DC automatically — no PSRemoting or WinRM required.
5. Run `gpupdate /force` on each DC to apply immediately, or wait for the next GP refresh (up to ~90 minutes).

**No PSRemoting required.** The file copy uses standard UNC admin share access. The scheduled task is deployed via Group Policy, which uses the same AD/SYSVOL channels already required for domain membership. WinRM does not need to be enabled on any DC.

**Deployment directory permissions.** Immediately after creating the root deployment directory, `Invoke-HoneypotDCDeploy` sets a restrictive NTFS ACL: inheritance is disabled, inherited ACEs are discarded, and only `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators` are granted Full Control (with `ContainerInherit,ObjectInherit` propagation so all subdirectories and files inherit the same ACL). Because the scheduled task runs as SYSTEM, SYSTEM is the only principal that needs access at runtime. Restricting write access to Administrators prevents any non-administrative account from replacing or tampering with the scripts, which would otherwise be a privilege-escalation path -- an attacker who could write to the script file could execute arbitrary code as SYSTEM on the next task run.

**Lite deployment file set (per DC):**
```
C:\Scripts\AD-PowerAdmin\
  AD-PowerAdmin.ps1              (main entry point)
  AD-PowerAdmin_settings.ps1     (generated lite version -- Decentralized mode, SMTP + honeytoken vars only)
  Modules\
    AD-PowerAdmin_Honeypot.psm1
    AD-PowerAdmin_Honeypot.psd1
    AD-PowerAdmin_Utils.psm1
    AD-PowerAdmin_Utils.psd1
  Reports\                       (auto-created; CSV exports written here)
```

The lite settings file sets `HoneypotMonitorMode = 'Decentralized'`, which causes the local scheduled task to query only `$env:COMPUTERNAME` (the local DC) instead of enumerating and querying all DCs.

**GPO details:** The `AD-PowerAdmin_HoneypotDCMonitor` GPO is linked to the Domain Controllers OU and contains a Group Policy Preferences Scheduled Task (TaskV2, `action="R"` Replace) that deploys `AD-PowerAdmin_HoneypotMonitor` running as `NT AUTHORITY\System` with an S4U logon (no stored password). The GPP CSE GUIDs `{AADCED64-746C-4633-A97C-D61349046527}` and `{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}` are registered in the GPO AD object so clients know to process the Scheduled Tasks preference. Re-running `Install-HoneypotDecentralized` updates the same GPP entry (fixed uid) — no duplicate tasks are created.

**Coexistence:** Centralized and decentralized modes can run simultaneously. The central server continues its own scheduled task while each decentralized DC also runs its own. To rely solely on decentralized monitoring, set `HoneypotMonitorMode = 'Decentralized'` in the central `AD-PowerAdmin_settings.ps1` to disable the central DC sweep.

**Removal:** Run `Remove-HoneypotDecentralized` from the Honeytoken Management menu. The wizard removes the `AD-PowerAdmin_HoneypotDCMonitor` GPO (removing the scheduled task from all DCs on the next GP refresh) and optionally deletes the deployment directory from selected DCs via UNC admin share. No PSRemoting required.

---

## Detection Methodology

### Configurable-Interval Monitor (Start-HoneypotMonitor)

The unattended monitor runs via the AD-PowerAdmin_HoneypotMonitor Windows scheduled task, created during installation. The task fires at the interval configured in `$global:HoneypotMonitorIntervalMinutes` (default: 15 minutes). The monitor:

1. Verifies that $global:HoneypotAudit is $true and $global:HoneypotUsername is set.
2. Determines the target DC list based on `$global:HoneypotMonitorMode`: in Centralized mode, enumerates all domain controllers with `Get-ADDomainController -Filter *`; in Decentralized mode, queries only the local machine (`$env:COMPUTERNAME`).
3. For each domain controller, searches the **Windows Security Event Log** (`Security` channel) for event IDs 4624, 4625, 4768, 4771, and 4740 using `Get-WinEvent` with a server-side XPath filter. If `$global:HoneypotSPN` is set, a second independent XPath query searches for Event 4769 (Kerberos service ticket request) filtered on `ServiceName` matching the honeytoken username. In Decentralized mode all queries run locally (no `-ComputerName` parameter, direct log access). The lookback window is the configured interval plus one minute (e.g., 16 minutes when the interval is 15) to prevent timing gaps between consecutive task runs.
4. Enriches each event with XML EventData field extraction (TargetUserName, IpAddress, WorkstationName, LogonType, AuthenticationPackageName, ProcessName; ServiceName and TicketOptions for Event 4769).
5. Filters results to events where TargetUserName (or ServiceName for 4769) matches the configured honeytoken username.
6. If events are found, classifies each as CRITICAL or HIGH based on event ID.
7. Builds a structured alert email with event details and recommended response actions.
8. Sends the alert via Send-Email to $global:ADAdminEmail.
9. Exports a timestamped CSV of full event details to $global:ReportsPath.

The monitor takes no action when no events are found, which is the expected normal state.

Each domain controller is queried independently because Active Directory authentication events are written to the Security Event Log on the DC that handled the authentication request. A password spray that reaches the domain may be processed by any DC, so all DCs must be queried to ensure complete coverage. In Decentralized mode, each DC's local task covers only that DC's log; coverage across the domain is achieved by deploying to all DCs.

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
2. SPN validation -- context-aware. If `$global:HoneypotSPN` is empty: any SPN is reported as `[FAIL]` (unexpected Kerberoasting exposure). If `$global:HoneypotSPN` is set: the configured bait SPN reports `[OK]`, a missing bait SPN reports `[WARN]`, and any additional unexpected SPNs report `[FAIL]`.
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

## End-to-End Detection Testing

### Why Testing Matters

A correctly provisioned honeytoken account and a correctly configured scheduled task are necessary but not sufficient for reliable detection. Several failure modes are invisible until an actual event occurs:

- SMTP settings misconfigured -- monitor runs and finds events but fails to send the alert email silently.
- Account name mismatch -- `$global:HoneypotUsername` does not match the actual account's sAMAccountName; all events are filtered out.
- Security Event Log audit policy not enabled -- the DC is not generating 4625/4768/4769 events at all.
- Monitor scheduled task not running -- task exists but fails to start due to account permission issues.
- 4769 query misconfigured -- `$global:HoneypotSPN` is set in settings but the account has no SPN, or vice versa.

`Invoke-HoneypotDetectionTest` provides a single-command smoke test that exercises all of these failure paths at once.

### Audit Policy Prerequisite Check

Before the test menu is shown, `Invoke-HoneypotDetectionTest` calls `Test-HoneypotAuditPolicy` to verify that the local DC is configured to log the relevant event types. It checks four audit subcategories via `auditpol.exe` (using GUIDs rather than localized names):

| Subcategory | Events | GUID |
|---|---|---|
| Logon | 4624, 4625 | `{0cce9215-69ae-11d9-bed3-505054503030}` |
| Account Lockout | 4740 | `{0cce9217-69ae-11d9-bed3-505054503030}` |
| Kerberos Authentication Service | 4768, 4771 | `{0cce9242-69ae-11d9-bed3-505054503030}` |
| Kerberos Service Ticket Operations | 4769 | `{0cce9240-69ae-11d9-bed3-505054503030}` |

Any subcategory reporting "No Auditing" will cause those events to be silently discarded by the DC regardless of how many authentication attempts are made. **On default Windows Server installations, "Kerberos Authentication Service" and "Kerberos Service Ticket Operations" are typically not enabled.** The remediation command for each disabled subcategory is printed directly, for example:

```
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
```

Tests run regardless of the policy check result, but the monitor will find 0 events until the policy is corrected.

### How It Works

The test menu presents three triggerable event types and an immediate monitor run option:

**[1] Trigger Authentication Attempt**

Sends a deliberate failed LDAP bind as the honeytoken account using `System.DirectoryServices.Protocols.LdapConnection.Bind(NetworkCredential)` with `AuthType.Negotiate` and a randomly generated wrong password. This explicitly forces use of the provided credentials via a new SSPI context — unlike `System.DirectoryServices.DirectoryEntry` with `AuthenticationTypes.Secure`, which can silently fall back to using the current session's Kerberos TGT on a domain-joined machine. Using the current session's TGT would cause authentication to succeed under the admin's identity rather than the honeytoken's, generating no events for the honeytoken account and falsely reporting CRITICAL.

With `LdapConnection.Bind(NetworkCredential)`, the SSPI `AcquireCredentialsHandle` call receives the honeytoken's credentials explicitly, preventing any session-credential substitution. The domain processes a real Kerberos or NTLM authentication attempt as the honeytoken account, which generates:

- Event 4768 (Kerberos TGT request) and Event 4771 (Kerberos pre-authentication failure) for Kerberos paths
- Event 4625 (failed network logon) for NTLM paths or when Kerberos pre-auth fails

If the bind unexpectedly succeeds (authentication was not rejected), the test reports `[CRITICAL]`, indicating the deny-logon GPO is not in effect on the authenticating DC. This is itself a useful safety check: it confirms the deny-logon restriction is working as expected.

**[2] Request Service Ticket (Kerberoasting)**

Invokes `klist.exe get <SPN>` against the configured bait SPN. `klist.exe` forces a new TGS-REQ to the KDC for the named SPN, bypassing the local Kerberos ticket cache. The KDC resolves the SPN in Active Directory (not via DNS, so the non-existent service hostname does not matter) and issues a service ticket. This generates:

- Event 4769 (Kerberos service ticket requested) with `ServiceName` set to the honeytoken account's sAMAccountName

This is precisely the event that Kerberoasting tools generate. The test confirms the entire 4769 detection pipeline: SPN is correctly set on the account, the monitor's second XPath query is correctly filtering on `ServiceName`, and the alert path for 4769 events is working.

This option is skipped with a `[SKIP]` message when `$global:HoneypotSPN` is empty (no bait SPN configured).

**[3] Trigger Both**

Runs option [1] followed by option [2] in sequence.

**[4] Run Monitor Now**

Calls `Start-HoneypotMonitor` immediately. If triggered after option [1], [2], or [3], a 3-second wait is inserted before the monitor runs to allow the Security Event Log to finish writing the events.

### Interpreting Results

| Observed Outcome | Diagnosis |
|---|---|
| Audit policy check: `[WARN]` for any subcategory | Events for those event IDs will not be logged; enable the subcategory with the printed auditpol command before expecting events in the monitor |
| Auth attempt: `[OK] Authentication rejected as expected` | GPO deny-logon is in effect and honeytoken credentials were correctly rejected |
| Auth attempt: `[CRITICAL] Authentication SUCCEEDED` | Deny-logon GPO is not applied or has not propagated to this DC -- run Verify Account Safety to diagnose |
| Service ticket: `[OK] Service ticket requested successfully` | SPN is correctly registered; Event 4769 was generated on the KDC |
| Service ticket: `[SKIP]` | No bait SPN configured -- 4769 detection is not active |
| Monitor run: alert email received | Full detection pipeline confirmed working end-to-end |
| Monitor run: no alert after `[OK]` auth rejection | Audit policy for Logon or Kerberos Authentication Service is disabled -- events were not logged despite the rejected bind |
| Monitor run: no alert after `[OK]` service ticket | Audit policy for Kerberos Service Ticket Operations is disabled -- Event 4769 was not logged even though the ticket was issued |
| Monitor run: no alert, audit policy OK | SMTP settings incorrect, or `$global:HoneypotUsername` does not match the account's actual sAMAccountName |

---

## Post-Install Configuration Wizard

`Edit-HoneypotSettings` provides a step-by-step wizard for changing honeytoken runtime settings after the account has been provisioned. It is available from the Honeytoken Management submenu as **Configure Settings**.

### What Can Be Changed

| Setting | What It Does | AD Side Effect |
|---|---|---|
| `HoneypotAudit` | Enable or disable the monitoring scheduled task | None |
| `HoneypotMonitorIntervalMinutes` | How often the monitor checks Security logs | Recreates the scheduled task with the new interval |
| `HoneypotSPN` | Add, change, or remove the Kerberoasting bait SPN | Updates `ServicePrincipalNames` on the AD account |
| `HoneypotMonitorMode` | Switch between Centralized and Decentralized | None (controls which DCs are queried at runtime) |

### What Cannot Be Changed Here

Settings that require creating a new AD account, moving the account, or restructuring the deny-logon group must be done via **Remove Honeypot Account** followed by **Install Honeypot Account**:

- `HoneypotUsername` -- changing the monitored account requires creating a new account and removing the old one
- `HoneypotOU` -- moving the account to a different OU requires an AD move operation
- `HoneypotDenyGroup` -- changing the deny-logon group requires updating the GPO and group memberships

The wizard displays these as read-only values with a note to remove and reinstall.

### SPN Update Behavior

When adding, changing, or removing the Kerberoasting bait SPN, the wizard applies the AD change immediately (via `Set-ADUser -ServicePrincipalNames`) before prompting for final confirmation. This is necessary because the AD operation can fail (e.g., SPN conflict on another account) and the result needs to be known before the settings file is updated. If the administrator cancels the settings file write after the SPN was already changed in AD, a warning is displayed and the wizard can be re-run to sync the settings file.

When adding a new SPN, the wizard checks for SPN conflicts on other accounts before proceeding. If the requested SPN is already registered elsewhere, the operation is skipped with a warning.

### Scheduled Task Recreation

When `HoneypotMonitorIntervalMinutes` is changed, the wizard calls `New-HoneypotScheduledTask` automatically after writing the settings file. This removes the existing `AD-PowerAdmin_HoneypotMonitor` task and creates a new one with the updated interval and trigger time. No manual Task Scheduler changes are required.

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

The module registers a single main menu entry (Honeytoken Management) that opens a submenu with eight actions:

```
Main Menu
  |-- Honeytoken Management
        |-- Install Honeypot Account
        |-- Configure Settings
        |-- View Activity Report
        |-- Verify Account Safety
        |-- Remove Honeypot Account
        |-- Deploy Decentralized Monitor
        |-- Remove Decentralized Monitor
        |-- Test Detection System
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

The module reads seven variables from AD-PowerAdmin_settings.ps1:

| Variable | Type | Default | Purpose |
|---|---|---|---|
| $global:HoneypotAudit | bool | $false | Enables or disables the automated monitor |
| $global:HoneypotMonitorIntervalMinutes | int | 15 | How often the scheduled task fires (minutes); also controls the Security Event Log lookback window (interval + 1 minute) |
| $global:HoneypotUsername | string | '' | sAMAccountName of the honeytoken account |
| $global:HoneypotDenyGroup | string | 'GG_Honeytoken_DenyLogon' | Name of the deny-logon security group |
| $global:HoneypotOU | string | '' | OU DN where the account was created |
| $global:HoneypotMonitorMode | string | 'Centralized' | Monitor mode: 'Centralized' (remote query all DCs) or 'Decentralized' (local query only) |
| $global:HoneypotSPN | string | '' | Kerberoasting bait SPN set on the account; gates Event 4769 monitoring and the detection test SPN trigger; empty means no bait SPN was configured |

The provisioning wizard (`Install-HoneypotAccount`) writes the first five variables and `$global:HoneypotSPN` during installation. The removal workflow resets them to defaults. The post-install configuration wizard (`Edit-HoneypotSettings`) can update all seven variables without reinstalling. `$global:HoneypotMonitorMode` is also written by the lite settings file generated by `Install-HoneypotDecentralized` for decentralized DC deployments. No other module writes to these variables.

### Scheduled Task

**Centralized (central server):** The AD-PowerAdmin_HoneypotMonitor scheduled task is created by New-HoneypotScheduledTask during installation. It runs under the sMSA account (ADPowerAdmMSA$) if the AD-PowerAdmin installer has been run, or under the current user as a fallback. The task triggers `$global:HoneypotMonitorIntervalMinutes` minutes after installation and repeats on that same interval indefinitely. Changing the interval via the **Configure Settings** wizard (`Edit-HoneypotSettings`) automatically recreates the task with the new interval. The task is removed during Remove-HoneypotAccount or can be removed manually from Task Scheduler.

**Decentralized (per DC):** The AD-PowerAdmin_HoneypotMonitor scheduled task on each DC is deployed by the `AD-PowerAdmin_HoneypotDCMonitor` GPO via Group Policy Preferences. No PSRemoting or WinRM is required. The task always runs as `NT AUTHORITY\System` (S4U logon, no stored password) with highest run level. It fires on the same `$global:HoneypotMonitorIntervalMinutes` interval used by the central installation. The task is removed by deleting the GPO via `Remove-HoneypotDecentralized`, which triggers GP to remove the task from all DCs on the next refresh.

---

## Architectural Justification

This capability is implemented as a dedicated module rather than being added to the Audits module for three reasons:

1. **Lifecycle complexity.** The honeytoken feature has a distinct installation workflow that writes to the settings file and creates a Windows scheduled task. This installation logic belongs in a dedicated module, not in a general-purpose audit module.

2. **Independent scheduling.** The monitor must run on a short, configurable interval (default: 15 minutes). The existing daily runner ($global:UnattendedJobs with Daily = $true) runs once per day. A dedicated scheduled task gives the monitor its own independent trigger without coupling it to the daily runner's timing.

3. **Scope separation.** Audit functions in AD-PowerAdmin_Audits.psm1 are passive observers of existing AD state. The Honeypot module actively creates and manages an AD object for deception purposes. This operational distinction warrants a separate module boundary.
