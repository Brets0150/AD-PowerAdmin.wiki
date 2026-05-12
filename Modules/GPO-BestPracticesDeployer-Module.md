# Best Practices GPO Deployer Module

## What It Does

The Best Practices GPO Deployer module (`AD-PowerAdmin_GPOBestPracticesDeployer`) provides a
terminal submenu of recommended Group Policy security baseline configurations. Each item in the
submenu represents a security best practice that can be applied to the domain with a few
keystrokes.

For each setting, the administrator is prompted to choose how to apply it:

1. **Apply to the Default Domain Policy** -- the setting is added to the existing Default Domain
   Policy GPO. The GPO Manager module automatically backs up the Default Domain Policy before
   making any change.

2. **Create a new GPO** -- a dedicated GPO is created, the setting is applied, and the
   administrator navigates the OU tree to select a link target (domain root or a specific OU).

This module is **orchestration-only**. It contains no direct calls to GroupPolicy cmdlets
(`New-GPO`, `Set-GPRegistryValue`, `Backup-GPO`, `Restore-GPO`, `New-GPLink`, etc.). All Group
Policy interactions are delegated to the AD-PowerAdmin_GPOMgr module.

---

## Why This Was Built

Active Directory environments often drift from security baselines because applying individual
policy settings requires opening the Group Policy Management Console, locating the correct policy
path, and verifying the change was applied correctly. This process is manual, error-prone, and
rarely documented.

The Best Practices GPO Deployer codifies recommended settings as repeatable, auditable operations:

- Settings are applied consistently every time, with no reliance on administrator memory.
- Pre-change backup is automatic for any modification to an existing GPO.
- Overlap detection scans all existing GPOs before deployment. Both exact matches (same setting
  at the same value) and partial matches (same setting at a different value) are identified and
  displayed by GPO name and specific setting, allowing the administrator to prevent duplication
  and identify conflicting policies before making any change.
- Each setting links to its vulnerability dossier so administrators understand the threat being
  mitigated.

---

## Separation of Responsibilities

This module and the GPO Manager module have strictly separated roles:

| Responsibility | Module |
|---|---|
| Deciding which security settings to apply | Best Practices GPO Deployer |
| Prompting user for application mode (DDP or new GPO) | Best Practices GPO Deployer |
| Checking for existing GPO coverage | Best Practices GPO Deployer (via GPO Manager search) |
| Creating GPOs | GPO Manager |
| Applying registry-backed settings | GPO Manager |
| Backing up GPOs before modification | GPO Manager (automatic via Invoke-GPOModification) |
| Linking GPOs to OUs or domain root | GPO Manager |
| Navigating the OU tree to select a link target | Utils (Get-AdOuSearch) |
| Verifying the deployed GPO state | GPO Manager (Test-GPO) |

---

## Available Best-Practice Settings

| Menu Item | Setting | Applies To | Registry Path | Value |
|---|---|---|---|---|
| Disable LM Hash Storage | Network security: Do not store LAN Manager hash value on next password change | All Computers | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\NoLMHash` | DWORD 1 |
| Require SMB Signing | Microsoft network client/server: Digitally sign communications (always) | All Computers | `HKLM\System\CurrentControlSet\Services\LanManWorkstation\Parameters\RequireSecuritySignature` (client) and `HKLM\System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature` (server) | DWORD 1 (both) |
| Domain Password Policy | Password length, complexity, history, age, account lockout (8 settings) | All Domain User Accounts | Security template (`GptTmpl.inf` -- `[System Access]`) | Configurable defaults; must link GPO to domain root |

Additional settings are added to the submenu by appending entries to `$script:GPOBestPractices`
at the top of the module file. The submenu is built dynamically at load time from that array.

---

## Data-Driven Architecture

All best-practice settings are defined as entries in the `$script:GPOBestPractices` array at the
top of `AD-PowerAdmin_GPOBestPracticesDeployer.psm1`. `Initialize-Module` reads this array at
load time and builds the submenu dynamically -- one item per entry.

Each entry in the array is a hashtable with the following fields:

| Field | Type | Purpose |
|---|---|---|
| `Id` | string | Unique identifier used as the submenu key and for dispatch. |
| `Title` | string | Short title shown in the submenu (~20 chars). |
| `Label` | string | Description shown below the title in the submenu (150-250 chars). |
| `AppliesTo` | string[] | Scope labels shown during deployment: the account or computer types this policy targets. Examples: `'All Computers'`, `'Workstations'`, `'Domain Controllers'`, `'User Accounts'`, `'Service Accounts'`. Guides the administrator toward the correct OU or link target. |
| `Description` | string[] | Lines of text explaining the threat, printed during deployment. |
| `Note` | string | Optional supplementary note (empty string if unused). |
| `DefaultGpoName` | string | Default GPO name offered when creating a new GPO. |
| `GpoDescription` | string | Comment stored on the GPO object in Active Directory. |
| `RegistrySettings` | hashtable[] | Registry-backed settings to apply. Each entry: `@{Key; ValueName; Type; Value; [Configurable]; [Prompt]}`. Use an empty array `@()` if the entry has no registry settings. |
| `SecuritySettings` | hashtable[] | Security template settings to apply (account policy, lockout policy, security options stored in GptTmpl.inf). Each entry: `@{Section; Key; Value; [Configurable]; [Prompt]}`. Omit or use `@()` if unused. |

**Optional per-setting fields** (apply to both `RegistrySettings` and `SecuritySettings` entries):

| Field | Type | Purpose |
|---|---|---|
| `Configurable` | bool | If `$true`, the administrator is prompted before deployment to confirm or override the default `Value`. Omit or set `$false` to apply silently. |
| `Prompt` | string | Message displayed when `Configurable = $true`. Should describe the setting and include the valid range. |

The generalized public function `Invoke-GPOBestPracticeDeployment` handles the complete workflow
for any entry: display description and settings (marking configurable fields), check existing
coverage, prompt for application mode, resolve configurable values, deploy.

---

## Implemented Settings

### Disable LM Hash Storage (`DisableLMHash`)

Applies the `NoLMHash` registry setting through Group Policy, corresponding to:

> Network security: Do not store LAN Manager hash value on next password change

Once enforced, Windows stops storing LM hashes at next password change. LM hashes are
cryptographically weak -- the 14-character padded password is split into two 7-character halves
and DES-encrypted independently, making even complex passwords trivially crackable offline.

See the full vulnerability dossier: [LM Hash Storage Vulnerability](Vulnerabilities/LM-Hash-Storage.md)

**Applies to:** All Computers (Workstations, Servers, Domain Controllers)

**Deployment workflow:**

1. Scope (`AppliesTo`) and description are displayed, indicating this is a computer-side policy.
2. All domain GPOs are scanned for existing `NoLMHash` enforcement.
3. User is prompted: Default Domain Policy or new GPO.
4. DDP path: `Invoke-GPOModification` handles automatic backup then applies the setting.
5. New GPO path: user names the GPO, GPO is created, setting applied, OU tree navigated, GPO
   linked, state verified with `Test-GPO`.

---

### Require SMB Signing (`RequireSmbSigning`)

Applies two registry settings through Group Policy, corresponding to:

> Microsoft network client: Digitally sign communications (always)
> Microsoft network server: Digitally sign communications (always)

Both settings must be enforced. The client-side setting covers outbound SMB connections this
host initiates; the server-side setting covers inbound connections other hosts make to this host.
Without required signing, SMB sessions may be unsigned and vulnerable to relay-style attacks
and in-transit packet tampering.

See the full vulnerability dossier: [SMB Signing Not Required](Vulnerabilities/SMB-Signing-Not-Required.md)

**Applies to:** All Computers (Domain Controllers, Servers, Workstations)

**Deployment workflow:**

1. Scope (`AppliesTo`) and description are displayed, indicating this is a computer-side policy.
2. All domain GPOs are scanned for existing `RequireSecuritySignature` enforcement on both the
   client and server registry paths.
3. User is prompted: Default Domain Policy or new GPO.
4. DDP path: `Invoke-GPOModification` handles automatic backup then applies both settings.
5. New GPO path: user names the GPO (default: `CorpSec-Require-SMB-Signing`), GPO is created,
   both settings applied, OU tree navigated, GPO linked, state verified with `Test-GPO`.
6. A compatibility note is displayed reminding the administrator to test against legacy NAS
   devices, older Samba servers, and appliances before broad rollout.

---

### Domain Password Policy (`DefaultDomainPasswordPolicy`)

Configures the domain password and account lockout policy by writing eight settings to the
`[System Access]` section of the GPO's security template (`GptTmpl.inf`). All numeric fields
are configurable: recommended defaults are pre-filled and the administrator confirms or overrides
each one before deployment.

**Applies to:** All Domain User Accounts

**Critical deployment note:** Account policy settings (password and lockout) are enforced by
Windows **only when the GPO is linked to the domain root** -- not to OUs. If creating a new
GPO, link it to the domain root. Linking to an OU has no effect on domain user account policy.

| Setting | Key | Recommended Default | Configurable |
|---|---|---|---|
| Minimum password length | `MinimumPasswordLength` | 14 characters | Yes |
| Password complexity | `PasswordComplexity` | Enabled (1) | No (fixed) |
| Password history | `PasswordHistorySize` | 24 passwords | Yes |
| Maximum password age | `MaximumPasswordAge` | 90 days | Yes |
| Minimum password age | `MinimumPasswordAge` | 1 day | Yes |
| Lockout threshold | `LockoutBadCount` | 5 attempts | Yes |
| Lockout duration | `LockoutDuration` | 30 minutes | Yes |
| Observation window | `ResetLockoutCount` | 30 minutes | Yes |

**Deployment workflow:**

1. Scope (`AppliesTo`) and description are displayed with the domain-root-only warning.
2. All eight policy settings are shown with their defaults; configurable fields are marked.
3. User is prompted: Default Domain Policy or new GPO.
4. Configurable values are resolved: for each `Configurable = $true` setting, the prompt is
   displayed, the default is shown, and the administrator accepts or enters an override.
5. DDP path: `Backup-ADPAGPO` creates a pre-change backup; then `Set-GPOSecuritySetting`
   writes each setting to the Default Domain Policy's `GptTmpl.inf`. gpt.ini is versioned.
6. New GPO path: user names the GPO (default: `CorpSec-Default-Domain-Password-Policy`), GPO
   is created, all eight settings written to GptTmpl.inf, OU tree navigated (domain root
   recommended), GPO linked, registry-level verification runs via `Test-GPO`.

---

## How to Add a New Best-Practice Setting

Adding a new setting requires **only one change**: append a new hashtable entry to
`$script:GPOBestPractices` at the top of `AD-PowerAdmin_GPOBestPracticesDeployer.psm1`.

Example skeleton:

```powershell
@{
    Id             = 'UniqueKeyHere'
    Title          = 'Short Menu Title'
    Label          = 'Concise description shown in the submenu (150-250 chars).'
    AppliesTo      = @('All Computers')   # e.g. 'Workstations', 'Domain Controllers', 'User Accounts'
    Description    = @(
        'First line of the threat description shown during deployment.',
        'Second line.',
        'Third line.'
    )
    Note           = 'Optional follow-up action or caveat. Empty string if none.'
    DefaultGpoName = 'CorpSec-PolicyName'
    GpoDescription = 'What this GPO enforces. Deployed by AD-PowerAdmin Best Practices GPO Deployer.'
    RegistrySettings = @(
        @{
            Key          = 'HKLM\Path\To\RegistryKey'
            ValueName    = 'ValueName'
            Type         = 'DWord'
            Value        = 1
            # Configurable = $true    # Uncomment to prompt admin for this value
            # Prompt       = 'Explain the setting and valid range.'
        }
    )
    # Use SecuritySettings for account policy, lockout policy, security options
    # (settings stored in GptTmpl.inf rather than the registry).
    # Omit entirely or use @() if not needed.
    SecuritySettings = @(
        @{
            Section      = 'System Access'
            Key          = 'SettingKeyName'
            Value        = 14
            Configurable = $true
            Prompt       = 'Explain the setting and valid range.'
        }
    )
}
```

`Initialize-Module` detects the new entry automatically and adds it to the submenu. No changes
are needed to `FunctionsToExport`, `Initialize-Module`, or any other function.

After adding the entry, also:
1. Create or update the relevant dossier in `AD-PowerAdmin.wiki/Vulnerabilities/`.
2. Update `CHANGELOG.md` and `README.md`.

---

## Framework Integration

**Module files:**
```
Modules/
  AD-PowerAdmin_GPOBestPracticesDeployer.psm1
  AD-PowerAdmin_GPOBestPracticesDeployer.psd1
```

**Menu entry:** `GPOBestPracticesDeployer` in `$global:Menu`

**Submenu key:** `GPOBestPracticesDeployerMenu` in `$global:SubMenus`

**Unattended jobs:** None. This module exposes no scheduled operations.

**Dependencies:** Requires `AD-PowerAdmin_GPOMgr` to be loaded. All GPO operations are routed
through GPO Manager functions. OU navigation uses `Get-AdOuSearch` from `AD-PowerAdmin_Utils`.

**Channel:** Production.
