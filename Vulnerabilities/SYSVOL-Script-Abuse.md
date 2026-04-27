# SYSVOL Script Abuse

## Overview

SYSVOL is a shared folder replicated across all domain controllers that stores Group Policy
objects, scripts, and related configuration files for distribution to domain clients. Because
Group Policy must function for every authenticated domain member, SYSVOL and the NETLOGON
share (a symlink to the scripts subfolder of SYSVOL) are broadly readable by all authenticated
domain users by default.

This broad read access is by design -- but it means that any sensitive content stored in
SYSVOL is readable by every domain account, including low-privileged users and compromised
workstations. When scripts or preference files contain credentials, or when write permissions
are misconfigured, SYSVOL becomes a reliable source of credential theft, code execution, and
lateral movement for attackers.

---

## Root Causes

SYSVOL script abuse typically traces to one of four conditions:

### 1. Secrets in Scripts or GPP XML Files

Scripts stored in SYSVOL may contain plaintext credentials placed there for convenience:
service account passwords for mapped drives, database credentials, API keys, tokens, or
deployment secrets. Legacy Group Policy Preferences XML files may contain `cpassword`
values -- a format that appears encrypted but whose AES-256 decryption key was publicly
published by Microsoft.

Any authenticated domain user can read these files. An attacker with a single low-privileged
account can enumerate the entire SYSVOL tree and extract all stored credentials without
triggering security alerts.

### 2. Weak Write Permissions on SYSVOL Content

SYSVOL content should be writable only by domain administrators and the SYSVOL replication
service. When write or modify rights are granted to broad principals -- Everyone, Authenticated
Users, Domain Users, Domain Computers, or Helpdesk groups -- an attacker with any domain
account can alter logon scripts, startup scripts, or shutdown scripts. Because these scripts
run under the security context of the user logging on (logon scripts) or as SYSTEM (startup
and shutdown scripts), modifying them achieves code execution across every machine the GPO
applies to.

### 3. Excessive GPO Delegation

A script file may have correct permissions, but the GPO that references it may be editable by
non-Tier-0 accounts. GPO edit rights (GpoEdit, GpoEditDeleteModifySecurity) allow an identity
to change which scripts a GPO runs, add new scripts, or modify Group Policy settings entirely.
If a helpdesk group, application team, or legacy service account has edit rights on a GPO
linked to a high-value OU -- Domain Controllers, servers, or the domain root -- that delegation
represents a privilege escalation path.

### 4. External Script References Pointing to Insecure Locations

GPOs may reference scripts stored outside SYSVOL, such as UNC paths on file servers, NAS
devices, or decommissioned servers. If the external share has weak permissions, an attacker
can replace the script. If the DNS name of a decommissioned server can be re-registered, the
attacker can stand up a rogue server and serve a malicious script to any computer that fetches
it at startup or logon.

---

## GPP cpassword -- Special Case

Group Policy Preferences (GPP) is a feature that allows administrators to configure settings
including local user accounts, mapped drives, scheduled tasks, services, printers, and data
sources via Group Policy. Older versions of GPP stored credentials in XML files within SYSVOL
using an AES-256 encrypted value called `cpassword`.

In 2014, Microsoft published security advisory MS14-025 and released KB2962486, which removed
the ability to set new `cpassword` values in Group Policy Preferences. However, existing XML
files were not automatically deleted, and many environments still have legacy GPP files
containing `cpassword` values in their SYSVOL today.

The AES-256 key used to generate all `cpassword` values is static and publicly documented
in the Microsoft Open Specifications (MS-GPPREF). Any authenticated domain user can:

1. Read the XML file from SYSVOL
2. Extract the `cpassword` value
3. Decrypt it using the published key

There is no ambiguity in a `cpassword` finding. Any instance must be treated as a plaintext
credential exposure until the original password is rotated and the GPP file is removed.

The affected GPP file types are:
- `Groups.xml` -- local group membership and local user account passwords
- `Services.xml` -- service account credentials
- `ScheduledTasks.xml` -- scheduled task run-as credentials
- `DataSources.xml` -- database or data source credentials
- `Drives.xml` -- mapped drive credentials
- `Printers.xml` -- printer configuration credentials

---

## Attack Chains

### Attack Chain 1: Credential Discovery

```
Low-privileged domain user
  -> Reads SYSVOL
  -> Finds script with service account password
  -> Authenticates as service account
  -> Accesses admin share or deployment system
  -> Moves laterally or escalates privileges
```

### Attack Chain 2: Weak Script Write Permission

```
Compromised delegated user (e.g., helpdesk)
  -> Has Modify rights to a SYSVOL logon or startup script
  -> Alters the script to execute malicious code
  -> Script runs on user logon or computer startup
  -> Code executes under user context (logon) or SYSTEM (startup/shutdown)
  -> Large-scale domain compromise becomes possible
```

### Attack Chain 3: Writable External Script Share

```
Domain user
  -> Finds GPO referencing external startup script on a file server
  -> External share has weak permissions (e.g., Domain Users: Write)
  -> Replaces or modifies the script
  -> Computers fetch and execute the malicious script as SYSTEM
```

### Attack Chain 4: GPP cpassword Recovery

```
Domain user
  -> Searches SYSVOL for cpassword pattern
  -> Finds legacy Groups.xml or Services.xml
  -> Decrypts cpassword using published AES-256 key (MS-GPPREF)
  -> Authenticates as the embedded service or local admin account
  -> Uses credentials for lateral movement or privilege escalation
```

---

## Findings Classification

### Critical

- `cpassword` found in any SYSVOL GPP XML file
- Plaintext domain credentials (passwords, tokens, API keys) found in scripts
- Startup or shutdown script writable by non-Tier-0 principals
- GPO linked to Domain Controllers OU or domain root editable by non-Tier-0 users
- External startup script path writable by broad principals

### High

- Service account credentials in logon or deployment scripts
- Broad GPO edit delegation (helpdesk, server teams, application accounts)
- Scripts using `ExecutionPolicy Bypass` without signed-code justification
- Scripts downloading tools or content over HTTP
- Scripts referencing decommissioned or stale server names
- Scripts executing content from temporary or user-writable directories
- Any SYSVOL folder writable by risky principals

### Medium

- Internal server names, share names, or domain names exposed in scripts
- Old or unused scripts with no associated active GPO
- Scripts revealing privileged group names or OU structures
- Orphaned scripts with no change-control history
- Write access on non-executable SYSVOL files (XML, INI, config, TXT)

---

## Recommended Hardening

### Remove Secrets

- Remove all plaintext passwords, tokens, and API keys from scripts.
- Rotate all exposed credentials immediately after discovery.
- Replace embedded credentials with gMSA accounts, Windows LAPS, secrets vaulting
  (CyberArk, HashiCorp Vault, Azure Key Vault), or secure deployment tooling.
- Delete all GPP XML files containing `cpassword`. Do not rely on KB2962486 alone --
  the patch prevents new entries but does not clean up existing files.

### Lock Down Write Access

- SYSVOL should be readable by Domain Computers and Domain Users (required for Group Policy).
- Write permissions must be restricted to Domain Admins, Enterprise Admins, and SYSTEM.
- Remove all write or modify rights for Everyone, Authenticated Users, Domain Users,
  Domain Computers, BUILTIN\Users, helpdesk groups, and legacy service accounts.
- Audit periodically -- permissions can drift after GPO migrations, server promotions,
  or administrative changes.

### Harden GPO Delegation

- Treat GPO edit rights as Tier-0 privileged access.
- Remove stale delegated permissions from decommissioned accounts, helpdesk groups,
  and application teams.
- Limit GPO editing to approved administrative groups with change-control processes.
- Apply heightened scrutiny to GPOs linked to Domain Controllers, servers, and the domain root.
- Use the Tier-0 / Tier-1 / Tier-2 administrative model to separate GPO management rights.

### Secure External Script References

- Prefer SYSVOL-hosted scripts over external UNC paths wherever possible.
- If external shares are required, apply the same permission hardening as SYSVOL itself.
- Remove references to decommissioned servers and reclaim or tombstone their DNS records
  to prevent DNS hijacking.
- Monitor external script locations with the same vigilance as SYSVOL.

### Improve Script Security Posture

- Sign production PowerShell scripts using a code-signing certificate.
- Avoid `ExecutionPolicy Bypass` in deployed scripts.
- Avoid `Invoke-Expression`, encoded commands, and unauthenticated downloads.
- Avoid executing content from `%TEMP%`, `C:\Temp`, or other user-writable directories.
- Use HTTPS with certificate validation for any downloaded content.
- Quote all paths to prevent path-injection vulnerabilities.
- Document script ownership, purpose, and expected execution context.

---

## Monitoring

Monitor the following paths for unauthorized changes:

```
C:\Windows\SYSVOL\domain\scripts\
C:\Windows\SYSVOL\domain\Policies\
\\<domain>\SYSVOL\<domain>\scripts\
\\<domain>\SYSVOL\<domain>\Policies\
```

File types to alert on when modified:
`.ps1 .bat .cmd .vbs .js .wsf .hta .xml .ini .config .exe .dll .msi`

Relevant Windows Security Event IDs:

| Event ID | Description |
|----------|-------------|
| 5136 | A directory service object was modified |
| 5137 | A directory service object was created |
| 5141 | A directory service object was deleted |
| 4739 | Domain Policy was changed |
| 4670 | Permissions on an object were changed |

---

## References

- MS14-025: Vulnerability in Group Policy Preferences Could Allow Elevation of Privilege
- MS-GPPREF: Group Policy Preferences Protocols (Microsoft Open Specifications)
- KB2962486: Update removes Credentials from Group Policy Preferences in Windows
- MITRE ATT&CK: T1552.006 -- Credentials in Files (Group Policy Preferences)
- MITRE ATT&CK: T1484.001 -- Group Policy Modification
