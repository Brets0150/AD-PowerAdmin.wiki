# Active Directory SYSVOL Script Abuse: Audit, Detection, and Hardening Methodology

## Purpose

This document is a concise research brief for building an AD Power Admin module that audits, detects, reports, and supports remediation of SYSVOL script abuse risks in Active Directory.

The module should identify unsafe SYSVOL/NETLOGON content, weak permissions, risky GPO delegation, external script references, and legacy Group Policy Preference credential exposure.

---

## 1. Core Risk Summary

SYSVOL is replicated across domain controllers and is broadly readable by authenticated domain users so Group Policy can function. This is normal behavior, but it creates risk when SYSVOL contains secrets, writable scripts, unsafe GPO delegation, or references to insecure external script paths.

Primary abuse conditions:

1. Secrets in SYSVOL scripts or Group Policy Preference XML files
2. Legacy `cpassword` values in GPP XML files
3. Weak write permissions on SYSVOL files or folders
4. Excessive GPO delegation rights
5. External UNC script references pointing to insecure or stale locations
6. Unsafe script behavior such as unsigned downloads, encoded commands, or execution from writable paths

High-risk result:

```text
Active script
+ privileged execution context
+ readable secrets or attacker-writable content
= high likelihood of credential theft, lateral movement, or domain-wide code execution
```

---

## 2. Common Attack Paths

### Credential Discovery

```text
Low-privileged domain user
  -> Reads SYSVOL or NETLOGON
  -> Finds password, token, API key, service account credential, or cpassword
  -> Uses credential for authentication
  -> Accesses shares, deployment systems, databases, admin tools, or servers
  -> Moves laterally or escalates privileges
```

### Script Modification

```text
Compromised delegated user
  -> Has Modify/Write rights to SYSVOL script or folder
  -> Alters logon, startup, shutdown, or deployment script
  -> Script executes through Group Policy
  -> Logon scripts run as the user; startup/shutdown scripts may run as SYSTEM
  -> Code execution spreads across affected systems
```

### GPO Delegation Abuse

```text
User or group has excessive GPO edit rights
  -> Modifies GPO script settings or adds new script reference
  -> Links or abuses GPO applied to privileged systems
  -> Executes code through normal Group Policy processing
```

### External Script Path Abuse

```text
GPO references \\fileserver\share\script.ps1
  -> External share has weak permissions or stale DNS/server reference
  -> Attacker modifies or replaces script
  -> Domain computers execute malicious content during policy processing
```

---

## 3. Findings to Detect

### Critical

- `cpassword` found in any SYSVOL GPP XML file
- Plaintext passwords, tokens, API keys, or service account credentials in scripts
- Startup or shutdown script writable by non-Tier-0 principals
- GPO linked to Domain Controllers, domain root, or Tier-0 systems editable by non-Tier-0 users
- External startup/shutdown script path writable by broad groups
- SYSTEM-executed script references user-writable content

### High

- Service account credentials in logon, deployment, or maintenance scripts
- Broad GPO edit delegation to helpdesk, application teams, service accounts, or stale identities
- Scripts using `ExecutionPolicy Bypass`, encoded commands, `IEX`, or unsigned downloads
- Scripts downloading tools over HTTP
- Scripts referencing stale or decommissioned servers
- SYSVOL files or folders writable by broad groups

### Medium

- Old, unused, or orphaned scripts
- Scripts exposing internal server names, share names, OU paths, or privileged group names
- Scripts with unclear ownership or change-control history
- Non-executable SYSVOL config files writable by non-admins

---

## 4. Audit Methodology

### Step 1: Inventory SYSVOL and NETLOGON Content

```powershell
$Domain = $env:USERDNSDOMAIN
$Sysvol = "\\$Domain\SYSVOL\$Domain"
$Netlogon = "\\$Domain\NETLOGON"

Get-ChildItem $Sysvol, $Netlogon -Recurse -File -ErrorAction SilentlyContinue |
Where-Object {
    $_.Extension -match '\.(ps1|bat|cmd|vbs|js|wsf|hta|xml|ini|config|txt)$'
} |
Select-Object FullName, Extension, Length, LastWriteTime |
Sort-Object LastWriteTime -Descending
```

Target paths:

```text
\\domain\SYSVOL\domain\scripts\
\\domain\NETLOGON\
\\domain\SYSVOL\domain\Policies\{GUID}\Machine\Scripts\
\\domain\SYSVOL\domain\Policies\{GUID}\User\Scripts\
\\domain\SYSVOL\domain\Policies\{GUID}\Machine\Preferences\
\\domain\SYSVOL\domain\Policies\{GUID}\User\Preferences\
```

---

### Step 2: Search for Secrets and Risky Keywords

```powershell
$Patterns = @(
    'password', 'passwd', 'pwd', 'credential', 'creds', 'secret',
    'token', 'apikey', 'api_key', 'client_secret', 'cpassword',
    'sqlcmd', 'net use', '/user:', 'runas', 'psexec',
    'Invoke-WebRequest', 'WebClient', 'DownloadString', 'IEX',
    'ExecutionPolicy Bypass', '-EncodedCommand', 'Start-Process',
    'schtasks', 'New-LocalUser', 'Add-LocalGroupMember'
)

$SearchRoots = @($Sysvol, $Netlogon)

foreach ($Root in $SearchRoots) {
    Get-ChildItem $Root -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object {
        $_.Extension -match '\.(ps1|bat|cmd|vbs|js|wsf|hta|xml|ini|config|txt)$'
    } |
    ForEach-Object {
        foreach ($Pattern in $Patterns) {
            Select-String -Path $_.FullName -Pattern $Pattern -SimpleMatch -ErrorAction SilentlyContinue |
            Select-Object Path, LineNumber, Line
        }
    }
}
```

Triage questions:

- Is the value a real credential, token, or key?
- Is the related account active?
- What privileges does the account have?
- Is the script actively referenced by a GPO?
- Who can modify the file and parent folder?
- Who can modify the associated GPO?

---

### Step 3: Detect Legacy GPP `cpassword`

```powershell
Get-ChildItem $Sysvol -Recurse -Include *.xml -File -ErrorAction SilentlyContinue |
Select-String -Pattern 'cpassword' -SimpleMatch |
Select-Object Path, LineNumber, Line
```

Also enumerate known GPP credential-bearing XML names:

```powershell
Get-ChildItem $Sysvol -Recurse -Include Groups.xml,Services.xml,ScheduledTasks.xml,DataSources.xml,Drives.xml,Printers.xml -File -ErrorAction SilentlyContinue |
Select-Object FullName, LastWriteTime, Length
```

Any `cpassword` finding should be treated as exposed plaintext credential material until the credential is rotated and the XML is removed.

---

### Step 4: Audit SYSVOL File and Folder Permissions

```powershell
$RiskyPrincipals = @(
    'Everyone',
    'Authenticated Users',
    'Domain Users',
    'Domain Computers',
    'Users',
    'BUILTIN\Users'
)

Get-ChildItem $Sysvol -Recurse -Force -ErrorAction SilentlyContinue |
ForEach-Object {
    $Path = $_.FullName
    $Acl = Get-Acl $Path -ErrorAction SilentlyContinue

    foreach ($Ace in $Acl.Access) {
        $Identity = $Ace.IdentityReference.Value
        $Rights = $Ace.FileSystemRights.ToString()

        if (
            ($RiskyPrincipals | Where-Object { $Identity -like "*$_*" }) -and
            ($Rights -match 'Write|Modify|FullControl|CreateFiles|CreateDirectories|ChangePermissions|TakeOwnership')
        ) {
            [PSCustomObject]@{
                Path       = $Path
                Identity   = $Identity
                Rights     = $Rights
                AccessType = $Ace.AccessControlType
                IsFolder   = (Test-Path $Path -PathType Container)
            }
        }
    }
}
```

Audit both files and folders. Weak folder permissions can allow attackers to add new malicious scripts even if existing files are protected.

---

### Step 5: Audit GPO Delegation

```powershell
Import-Module GroupPolicy

Get-GPO -All | ForEach-Object {
    $Gpo = $_

    Get-GPPermission -Guid $Gpo.Id -All | Where-Object {
        $_.Permission -match 'GpoEdit|GpoEditDeleteModifySecurity'
    } | Select-Object `
        @{Name='GPO';Expression={$Gpo.DisplayName}},
        @{Name='GPOId';Expression={$Gpo.Id}},
        Trustee,
        TrusteeType,
        Permission
}
```

Flag edit rights assigned to:

- Helpdesk or desktop support groups
- Server operators or application teams
- Service accounts
- Unknown or unresolved SIDs
- Broad groups
- Any non-Tier-0 identity on GPOs linked to Domain Controllers, domain root, privileged servers, or admin workstations

---

### Step 6: Map Script References in GPOs

```powershell
Import-Module GroupPolicy

$Out = 'C:\Temp\GPO-Reports'
New-Item -ItemType Directory -Path $Out -Force | Out-Null

Get-GPO -All | ForEach-Object {
    $SafeName = $_.DisplayName -replace '[\\/:*?"<>|]', '_'
    Get-GPOReport -Guid $_.Id -ReportType Xml -Path "$Out\$SafeName.xml"
}

Select-String -Path "$Out\*.xml" -Pattern `
    '.ps1','.bat','.cmd','.vbs','Scripts','Startup','Shutdown','Logon','Logoff','\\' |
Select-Object Path, LineNumber, Line
```

Find external UNC references:

```powershell
Select-String -Path "$Out\*.xml" -Pattern '\\\\' |
Where-Object {
    $_.Line -notmatch '\\\\.*\\SYSVOL\\' -and
    $_.Line -notmatch '\\\\.*\\NETLOGON'
} |
Select-Object Path, LineNumber, Line
```

For every script reference, attempt to map:

- GPO name
- GPO GUID
- Script path
- Script type: logon, logoff, startup, shutdown
- Execution context: user or SYSTEM
- Linked OU, domain, or site
- GPO enabled/disabled state
- Security filtering
- WMI filtering

---

## 5. Remediation Methodology

### Remove Secrets

- Remove plaintext passwords, tokens, API keys, and service account credentials from scripts.
- Rotate all exposed credentials immediately.
- Delete GPP XML files containing `cpassword` after confirming replacement configuration.
- Replace embedded credentials with gMSA, Windows LAPS, managed secrets vaults, or secure deployment tooling.

### Harden SYSVOL Permissions

- Preserve required read access for Group Policy processing.
- Restrict write/modify access to Domain Admins, Enterprise Admins, SYSTEM, and tightly controlled GPO administrators.
- Remove write rights from Everyone, Authenticated Users, Domain Users, Domain Computers, BUILTIN\Users, helpdesk groups, legacy service accounts, and stale SIDs.
- Validate both NTFS and share permissions where applicable.

### Harden GPO Delegation

- Treat GPO edit rights as privileged access.
- Remove stale delegated permissions.
- Limit GPO editing to approved administrative groups.
- Review GPOs linked to Domain Controllers, domain root, privileged servers, and admin workstations first.
- Use change control for all GPO modifications.

### Secure External Script References

- Prefer SYSVOL/NETLOGON-hosted scripts when possible.
- If external paths are required, harden NTFS and share permissions on the remote location.
- Remove references to decommissioned servers.
- Clean up stale DNS records to prevent name hijacking.
- Monitor external script paths like SYSVOL.

### Improve Script Security

- Sign production PowerShell scripts where practical.
- Avoid `ExecutionPolicy Bypass`, `Invoke-Expression`, encoded commands, and unauthenticated downloads.
- Avoid executing from `%TEMP%`, `C:\Temp`, user profiles, or other writable directories.
- Use HTTPS and integrity validation for downloaded content.
- Quote paths to prevent path-injection issues.
- Document script owner, purpose, expected behavior, and expected execution context.

---

## 6. Monitoring Recommendations

Monitor these paths for unauthorized changes:

```text
C:\Windows\SYSVOL\domain\scripts\
C:\Windows\SYSVOL\domain\Policies\
\\domain\SYSVOL\domain\scripts\
\\domain\SYSVOL\domain\Policies\
\\domain\NETLOGON\
```

Watch file types:

```text
.ps1 .bat .cmd .vbs .js .wsf .hta .xml .ini .config .exe .dll .msi
```

Useful Windows event IDs:

```text
5136 - Directory service object modified
5137 - Directory service object created
5141 - Directory service object deleted
4739 - Domain Policy changed
4670 - Permissions on an object changed
```

---

## 7. Recommended AD Power Admin Module Design

Implement the audit as modular checks:

### Module 1: SYSVOL Secret Scan

Search SYSVOL and NETLOGON for credentials, tokens, `cpassword`, risky commands, and dangerous strings.

### Module 2: SYSVOL Permission Scan

Identify files and folders writable by broad, stale, non-admin, or non-Tier-0 principals.

### Module 3: GPO Delegation Scan

Identify GPOs editable by non-Tier-0 users, stale accounts, service accounts, unknown SIDs, or broad groups.

### Module 4: Script Reference Mapping

Map discovered scripts to GPOs, execution context, linked OUs, enabled state, security filtering, and WMI filtering.

### Module 5: External Path Review

Identify scripts referenced outside SYSVOL/NETLOGON and audit the external path permissions and server/DNS validity.

---

## 8. Recommended Report Structure

A generated audit report should include:

1. Executive Summary
2. Scope
3. SYSVOL and NETLOGON Script Inventory
4. Credential and Secret Findings
5. GPP `cpassword` Findings
6. File and Folder Permission Findings
7. GPO Delegation Findings
8. External Script Path Findings
9. Active Script and GPO Mapping
10. Risk Classification
11. Remediation Recommendations
12. Follow-Up Validation Steps

---

## 9. Implementation Notes for Automation

The script should output structured objects for each finding with fields similar to:

```powershell
[PSCustomObject]@{
    FindingType     = 'SYSVOL Secret | cpassword | Weak Permission | GPO Delegation | External Path'
    Severity        = 'Critical | High | Medium | Low | Informational'
    Path            = '<file, folder, GPO, or external path>'
    Evidence        = '<matched line, permission, trustee, or reference>'
    Principal       = '<user/group/SID if applicable>'
    GPOName         = '<GPO display name if applicable>'
    GPOGuid         = '<GPO GUID if applicable>'
    ExecutionContext= '<User | SYSTEM | Unknown>'
    Recommendation  = '<specific remediation action>'
}
```

Prioritize results where:

- A script is currently active
- A script runs as SYSTEM
- A script applies to many systems or privileged systems
- A script contains secrets
- A script or parent folder is writable by non-admins
- A related GPO is editable by non-Tier-0 identities

---

## Final Summary

SYSVOL script abuse usually comes from secrets, weak write permissions, excessive GPO delegation, or unsafe external script references. The defensive goal is to inventory all scripts, determine whether each script is active, identify its execution context, verify who can modify it, remove secrets, and harden both SYSVOL and GPO delegation paths.
