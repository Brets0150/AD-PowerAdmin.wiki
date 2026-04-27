# SYSVOL Security Audit Module

## Purpose

The `AD-PowerAdmin_SysvolAudit` module implements automated auditing of SYSVOL and NETLOGON
across five threat categories: embedded credentials in scripts, decryptable GPP cpassword
values, misconfigured write permissions, excessive GPO delegation, and GPO script references
pointing to externally controlled paths.

Each audit produces a timestamped CSV report in the `Reports/` directory. The full audit
wrapper emails the administrator if any Critical findings are present.

---

## What Was Built

Six audit functions, one comprehensive wrapper, and one daily scheduled check:

| Function | Purpose |
|----------|---------|
| `Get-SysvolScriptInventory` | Enumerate all script and config files in SYSVOL and NETLOGON |
| `Search-SysvolSecrets` | Scan scripts for embedded credentials and dangerous execution patterns |
| `Search-SysvolGppCpassword` | Search GPP XML files for cpassword values |
| `Search-SysvolPermissions` | Audit SYSVOL ACLs for write access granted to broad principals |
| `Search-GpoDelegation` | Identify GPOs with edit rights assigned to non-Tier-0 identities |
| `Search-GpoExternalScriptPaths` | Find GPO script references pointing outside SYSVOL and NETLOGON; evaluate ACLs on discovered paths for write/modify access by broad principals |
| `Start-SysvolAudit` | Run all six audits in sequence; print summary; email if Critical findings |
| `Start-SysvolGppCpasswordCheck` | Lightweight daily scheduled check for cpassword (respects toggle) |

Two private helpers (`Get-SysvolRoots`, `Get-SysvolScriptFiles`) are used internally and are
not exported.

---

## Why It Was Built

SYSVOL is universally readable by all authenticated domain users. Credentials stored in
scripts, GPP XML files with `cpassword` values, misconfigured write permissions, and excessive
GPO delegation are documented attack vectors that enable credential theft, startup-script
hijacking, and lateral movement. Because any authenticated user can read SYSVOL, a single
exposed credential or writable script path can be the entry point for privilege escalation to
Domain Admin.

---

## Threats Addressed

| Audit | Threat |
|-------|--------|
| Script Inventory | Establishes baseline; reveals orphaned or unexpected scripts |
| Secret Scan | Embedded credentials (passwords, tokens, API keys) readable by any domain user |
| GPP cpassword | Decryptable credentials; AES-256 key published by Microsoft (MS14-025) |
| Permission Scan | Write access allows script modification and code execution via GPO |
| GPO Delegation | Edit rights enable script replacement, GPO modification, or settings change |
| External Script Paths | External shares may be writable or reference decommissioned server names; ACL check flags paths where broad principals have write/modify/FullControl |

---

## Module Integration

**Module file names:**
- `Modules/AD-PowerAdmin_SysvolAudit.psm1`
- `Modules/AD-PowerAdmin_SysvolAudit.psd1`

**Module version:** 1.0 | **Channel:** Beta

**Main menu entry:**
`SYSVOL Security Audit` -> opens `Enter-SubMenu 'SysvolAuditMenu'`

**Submenu key:** `SysvolAuditMenu`

**Submenu items:**

| Key | Title | Command |
|-----|-------|---------|
| `SysvolInventory` | Script Inventory | `Get-SysvolScriptInventory` |
| `SysvolSecrets` | Secret Scan | `Search-SysvolSecrets` |
| `SysvolGppCpassword` | GPP cpassword Scan | `Search-SysvolGppCpassword` |
| `SysvolPermissions` | Permission Scan | `Search-SysvolPermissions` |
| `GpoDelegation` | GPO Delegation Audit | `Search-GpoDelegation` |
| `GpoExternalPaths` | External Script Paths | `Search-GpoExternalScriptPaths` |
| `SysvolFullAudit` | Full SYSVOL Audit | `Start-SysvolAudit` |

**Unattended job keys:**

| Key | Daily | Command | Trigger |
|-----|-------|---------|---------|
| `SysvolGppCpasswordCheck` | Yes | `Start-SysvolGppCpasswordCheck` | Runs daily if `$global:SysvolGppCpasswordAudit = $true` |
| `SysvolFullAudit` | No | `Start-SysvolAudit` | On-demand via `-JobName SysvolFullAudit` |

**Unattended invocation examples:**
```powershell
.\AD-PowerAdmin.ps1 -Unattended -JobName SysvolGppCpasswordCheck
.\AD-PowerAdmin.ps1 -Unattended -JobName SysvolFullAudit
```

---

## Settings

One setting is added to `AD-PowerAdmin_settings.ps1`:

| Variable | Type | Default | Purpose |
|----------|------|---------|---------|
| `$global:SysvolGppCpasswordAudit` | bool | `$false` | Enables daily GPP cpassword check |

Set to `$true` to enable the `SysvolGppCpasswordCheck` daily job. When `$false`,
`Start-SysvolGppCpasswordCheck` returns silently with no action.

All manual audit functions (the submenu items) are always available regardless of this setting.

---

## Output

### Formatted Console Report

Every scan function renders a formatted, color-coded report directly in the terminal immediately
after completing its scan. The console report uses `Show-AuditReport` from `AD-PowerAdmin_Utils`
and is structured as follows:

- A header line showing the report title, total finding count, and per-severity breakdown.
- Each finding displayed as a card, ordered by severity (Critical first).
- A severity badge (`[CRITICAL]`, `[HIGH]`, `[MEDIUM]`, `[INFO]`) colored in the terminal.
- Compact key/value pairs for identifying fields (path, identity, rights, etc.).
- Wrapped multi-line paragraphs for explanation fields where present
  (`Impact`, `Exploit Scenario`, `Access Required`, `Least Privilege Deviation`).

The console report is always shown; it cannot be suppressed from individual scan functions.
When `Start-SysvolAudit` runs all six scans in sequence, each function prints its own formatted
report progressively as it completes, followed by the aggregate summary table.

`Show-AuditReport` is a shared utility available to all AD-PowerAdmin modules.

### CSV Export

All reports are also written to `$global:ReportsPath` (the `Reports/` directory) as timestamped
CSV files via `Export-AdPowerAdminData`.

| Report Name | Function | Key Fields |
|-------------|----------|------------|
| `SysvolAudit-Inventory_<timestamp>.csv` | `Get-SysvolScriptInventory` | FullName, FileName, Extension, SizeBytes, LastWriteTime, Location |
| `SysvolAudit-Secrets_<timestamp>.csv` | `Search-SysvolSecrets` | FilePath, LineNumber, LineContent, MatchedPattern, RiskLevel, Location |
| `SysvolAudit-GppCpassword_<timestamp>.csv` | `Search-SysvolGppCpassword` | FilePath, GppFileType, LineNumber, LineContent, RiskLevel |
| `SysvolAudit-Permissions_<timestamp>.csv` | `Search-SysvolPermissions` | ObjectPath, ObjectType, Identity, FileSystemRights, AccessControlType, RiskLevel |
| `SysvolAudit-GpoDelegation_<timestamp>.csv` | `Search-GpoDelegation` | GPOName, GPOGuid, GPOStatus, Trustee, TrusteeType, TrusteeSid, Permission, LinkedToTier0, RiskLevel |
| `SysvolAudit-ExternalPaths_<timestamp>.csv` | `Search-GpoExternalScriptPaths` | GPOName, GPOGuid, ScriptType, IsExternal, ReferencedShare, RiskLevel, LineContent |
| `SysvolAudit-ExternalPathPermissions_<timestamp>.csv` | `Search-GpoExternalScriptPaths` | ExternalPath, ObjectType, Identity, FileSystemRights, AccessControlType, RiskLevel, SecurityImpact, ExploitScenario, AccessRequired, LeastPrivDev, Note |

The `Location` field in inventory and secret scan output is `SYSVOL` or `NETLOGON`.

The `RiskLevel` field uses four values: `Critical`, `High`, `Medium`, `Info`.
`Info` is used in the external path permissions report when the path was discovered but could not be reached from the scanning host.

---

## GroupPolicy Module Dependency

`Search-GpoDelegation` and `Search-GpoExternalScriptPaths` require the `GroupPolicy`
PowerShell module, which is part of RSAT (Remote Server Administration Tools).

If the module is not available, both functions print a warning and return without results.
No error is thrown and no other audit functions are affected.

**To install RSAT-GPMC on Windows Server:**
```powershell
Install-WindowsFeature GPMC
```

**To install on Windows 10/11 (as a Capability):**
```powershell
Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0
```

Alternatively, run AD-PowerAdmin directly from a Domain Controller where the GroupPolicy
module is available by default.

---

## Severity Classification

### Critical

Conditions that require immediate remediation:
- `cpassword` found in any SYSVOL GPP XML file
- Credential patterns matching password assignment, PSCredential construction, or `/user:` flags in scripts
- Script files (`.ps1 .bat .cmd .vbs .js .wsf .hta`) with write/modify/FullControl granted to Everyone, Authenticated Users, or Domain Users
- GPO linked to Domain Controllers OU or domain root editable by a non-Tier-0 identity

### High

Conditions that require prompt review:
- Dangerous execution patterns in scripts: `IEX`, `DownloadString`, `WebClient`, `Invoke-WebRequest`, `ExecutionPolicy Bypass`, `-EncodedCommand`
- Script credential indicators: `credential`, `creds`, `secret`, `token`, `apikey`, `client_secret`, `net use`, `runas`, `sqlcmd`
- Write/modify access on SYSVOL script files by Domain Computers or BUILTIN\Users
- Write/modify access on any SYSVOL folder by risky principals
- GPO edit rights assigned to non-Tier-0 identities for GPOs not linked to the DC OU or domain root
- External script path references in GPO definitions pointing to a server outside the domain FQDN
- Executable or installer files (`.exe .msi .dll .com .ps1 .bat .cmd .vbs .js .wsf .hta`) on external paths with write/modify/FullControl granted to broad principals (Everyone, Authenticated Users, Domain Users)

### High

Additional conditions:
- External path is a directory with write access granted to risky principals
- External path is an executable or installer file with write access granted to Domain Computers or BUILTIN\Users (not in the broadest-principal tier)

### Medium

Conditions that warrant remediation during normal maintenance:
- Write access on non-executable SYSVOL files (`.xml .ini .config .txt`)

---

## Operational Notes

### Secret Scan -- False Positives

`Search-SysvolSecrets` intentionally does not filter results. Patterns like `password` and
`credential` will match comment lines, documentation strings, and variable names that do not
represent real credentials. Every match is exported so a human analyst can review `LineContent`
and make the triage decision.

Triage questions for each finding:
1. Is the matched value a real credential, or a variable name / comment?
2. Is the associated account still active in AD?
3. What permissions does the account have?
4. Is the script still referenced by an active GPO?
5. Who has write access to this script?
6. Who has edit access to the GPO that runs this script?

### GPP cpassword -- No False Positives

`Search-SysvolGppCpassword` only searches the six known GPP file types for the literal string
`cpassword`. This pattern has effectively zero false-positive rate. Any match is a real finding.

### GPO Delegation -- Safe Trustee Exclusions

The following trustees are excluded from delegation findings as expected Tier-0 identities:
`Domain Admins`, `Enterprise Admins`, `SYSTEM`, `NT AUTHORITY\SYSTEM`,
`CREATOR OWNER`, `Group Policy Creator Owners`, `Administrator`

Findings involving custom administrative groups, helpdesk accounts, service accounts, or
broad groups outside this list should be reviewed for business justification.

### External Script Paths -- Review Context

External path findings from `Search-GpoExternalScriptPaths` require manual review to determine
whether the referenced server is still active, whether the share permissions are appropriate,
and whether the GPO is still in use. The `ReferencedShare` field shows the extracted UNC path
for quick lookup.

### External Path Permission Check -- Report Fields

Each finding in `SysvolAudit-ExternalPathPermissions` includes four explanation columns
designed to support administrator education and triage:

| Column | Purpose |
|--------|---------|
| `SecurityImpact` | What an attacker can accomplish with this permission and why it is dangerous in a GPO context |
| `ExploitScenario` | Step-by-step description of how the misconfiguration is weaponized, from credential acquisition to code execution |
| `AccessRequired` | The minimum access level needed to exploit this finding (e.g., "any domain credential" vs "code execution on a domain computer") |
| `LeastPrivDev` | Explanation of how this ACE violates least privilege and how it bypasses GPO delegation controls |

These fields are populated for every finding, including `Info`-level unreachable-path entries.
They are designed to be read directly from the CSV by an administrator who may not have deep
Active Directory security experience, without requiring additional research to understand the risk.

### External Path Permission Check -- Unreachable Paths

When an external path cannot be reached from the host running the audit (e.g., the share is
offline, the server is decommissioned, or access is blocked by a firewall), the permission
check records the path with `RiskLevel = Info` and `Note = 'Path not reachable from this host'`.
This is expected for decommissioned distribution points and should still be investigated to
confirm whether the DNS name can be re-registered (DNS tombstoning risk).

### External Path Permission Check -- Installer Files

MSI and EXE files hosted on software distribution points are particularly high-value targets.
If an attacker can replace `\\server\share\installer.msi` with a trojanized version, any
machine that runs the GPO-linked startup script that calls that installer will execute the
malicious payload with SYSTEM privileges. A `Critical` finding on an installer file warrants
immediate remediation -- remove write access from all non-administrative principals before the
next machine startup cycle.
