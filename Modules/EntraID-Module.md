# Entra ID Module (AD-PowerAdmin_EntraID)

## What This Module Does

`AD-PowerAdmin_EntraID` is the Microsoft Entra ID (formerly Azure AD) foundation layer for
AD-PowerAdmin. It provides two things:

1. **A secure, reusable Microsoft Graph connection framework** -- `Connect-ADPAGraph`,
   `Test-ADPAGraphConnection`, `Disconnect-ADPAGraph`, and `Show-ADPAGraphStatus`. Every current
   and future cloud feature (sign-in reports, license audits, MFA registration checks, guest
   reviews, hybrid inactive-user validation) authenticates through this one framework instead of
   rolling its own connection logic.
2. **The Entra User Sign-In Report** (`Get-EntraUserSignInReport`) -- a report of all enabled
   Entra ID users with their most recent interactive, non-interactive, and successful sign-in
   timestamps, plus general account details (UPN, mail, display name, user type, on-premises
   sync status, creation date).

Menu path: **Entra ID Manager** on the main menu, which opens a submenu with the report and the
connect / status / disconnect actions.

## Why It Was Built

On-premises Active Directory logon timestamps (`lastLogonTimestamp` / `LastLogonDate`) only
record authentication against on-premises AD. In a hybrid environment, employees who work
entirely through Entra ID SSO -- email, Microsoft 365, and third-party services such as CRM and
SaaS platforms -- can go months without ever authenticating to on-premises AD.

To an AD-only inactive-user audit, those employees look dormant. AD-PowerAdmin's inactive-user
audit (see the Audits module) can disable accounts based on that AD-only evidence, which means an
active remote employee could be disabled mid-workday because their *on-prem* timestamp is stale
while their *cloud* sign-ins are current.

This module supplies the cloud half of the picture. The sign-in report shows, for every enabled
Entra ID user, when they last actually used their account in the cloud -- so an administrator
reviewing an AD inactive-user report can immediately see which "inactive" accounts are in fact
active Entra ID users. Future work will merge the two data sources into a single hybrid
inactive-user decision (see the roadmap below).

**Justification (per the Feature Justification Policy):** operational best practice and
administrative security requirement. Disabling accounts on incomplete activity evidence is an
operational failure mode that creates help-desk churn and teaches operators to distrust (and
bypass) the automated lifecycle process. Conversely, accurate activity data across both
directories is the prerequisite for safely tightening the inactive-account disablement policy --
stale enabled accounts are a standing credential-theft and lateral-movement surface.

Full methodology: [Hybrid AD / Entra Inactive User Detection (PowerShell)](../Research/Hybrid_AD_Entra_PowerShell_Inactive_User_Methodology.md).

## Architecture

The module is layered so every future cloud feature reuses the lower layers:

| Layer | Functions | Notes |
|---|---|---|
| Connection | `Connect-ADPAGraph`, `Test-ADPAGraphConnection`, `Disconnect-ADPAGraph`, `Show-ADPAGraphStatus` | Exported. The only place authentication happens. |
| Query | `Invoke-ADPAGraphRequest`, `Get-ADPAGraphErrorStatusCode` | Private. Raw Graph REST with pagination and throttling retry. |
| Normalization | `ConvertTo-EntraUserRecord` | Private. Flattens Graph objects, converts UTC timestamps, derives activity fields. |
| Reporting | `Get-EntraUserSignInReport` | Exported. Console summary plus CSV export via `Export-AdPowerAdminData`. |

Naming note: the research methodology document proposed `Connect-ADPAMicrosoftGraph`; the
implemented name is the shorter `Connect-ADPAGraph`. All other proposed responsibilities map
directly.

### Why Only Microsoft.Graph.Authentication

The module deliberately requires only the `Microsoft.Graph.Authentication` submodule -- never the
full Microsoft Graph PowerShell SDK:

- The full SDK is close to a gigabyte on disk across dozens of submodules, and importing it can
  exceed Windows PowerShell 5.1's 4096-function-per-scope limit, breaking the session.
- `Connect-MgGraph` plus `Invoke-MgGraphRequest` (both in the Authentication submodule) cover
  every Graph operation this project needs. Microsoft's own installation guidance endorses
  installing only the required submodules.
- A small footprint matters on Domain Controllers, where this tool primarily runs.

The submodule is **not** declared in the manifest's `RequiredModules` -- that would make the
module fail to import (and never register its menu) on machines without the SDK. Instead the
private `Install-ADPAGraphSdk` helper checks for it at call time and, with the operator's
consent, installs it from the PowerShell Gallery via the Installer module's
`Install-ADPAGalleryModule`.

### Why Entra ID and Azure Resource Management Are Separate Modules

Entra ID work uses the Microsoft Graph SDK. Azure *resource* work (subscriptions, VMs, storage)
uses the `Az.*` module family. On Windows PowerShell 5.1 the two families carry conflicting
versions of shared authentication assemblies and can break each other when loaded in the same
session. They are therefore kept in separate AD-PowerAdmin modules that are never co-loaded. Any
future Azure-resource functionality belongs in its own new module, not in this one. The legacy
`AzureAD` and `MSOnline` modules are retired by Microsoft and are not used anywhere in this
project.

## Authentication and Security Model

The design priority is that **no administrative cloud credential is ever stored, requested, or
logged by AD-PowerAdmin.**

| Mode | How | When to use |
|---|---|---|
| Interactive (default) | `Connect-ADPAGraph` -- Windows account broker or browser sign-in as the operator's own Entra ID account | Normal menu use on a workstation or full-GUI server |
| Device code | `Connect-ADPAGraph -UseDeviceCode`, or set `$global:EntraUseDeviceCode = $true` | Server Core or locked-down DCs with no usable browser or account broker. A code is shown to enter at `https://microsoft.com/devicelogin` from any other device. Note: some hardened tenants disable device-code flow by Conditional Access policy. |
| App-only certificate | `Connect-ADPAGraph -TenantId ... -ClientId ... -CertificateThumbprint ...` | Reserved for future unattended scheduled jobs. Requires an app registration with admin-consented application permissions and a certificate in the machine store. No password or client secret is ever used. |

Session hygiene:

- **Process-scoped tokens.** Every connection uses `-ContextScope Process`: the token lives only
  in the AD-PowerAdmin process's memory and is never written to the on-disk token cache. When
  the process ends, nothing of the admin's session survives on the machine -- important on
  shared servers and Domain Controllers.
- **Least-privilege scopes.** Each feature passes its own minimal scope set. The sign-in report
  requests only `User.Read.All` and `AuditLog.Read.All` (both read-only). Write scopes are never
  requested "just in case".
- **Explicit disconnect.** The submenu offers "Disconnect Microsoft Graph"; operators should run
  it before leaving a shared console.
- **Works from a DC or an admin workstation.** Nothing in the connection framework assumes it is
  running on a Domain Controller; the same interactive sign-in works from a remote
  administrative workstation.

### First-Run Consent

`User.Read.All` and `AuditLog.Read.All` are admin-restricted delegated permissions. In tenants
that block user consent (the common hardened configuration), a privileged administrator must
consent once when first connecting; afterwards any directory reader (least-privileged role:
**Reports Reader**) can run the report. If the first sign-in fails with a consent error, that is
why -- it is tenant policy, not a module fault.

By default the sign-in uses Microsoft's built-in "Microsoft Graph Command Line Tools" public
application, which requires zero tenant setup. Organizations that require their own registered
application can set `$global:EntraClientId` (and `$global:EntraTenantId`) in the settings file.

## License Requirement and Graceful Degradation

Reading `signInActivity` through Microsoft Graph requires a **Microsoft Entra ID P1 or P2**
license on the tenant. On tenants without one, Graph rejects the query with a premium-license
error. The report detects this, warns the operator, and degrades to an account-details-only
report (`SignInDataAvailable = False` on every record) instead of failing.

Sign-in data caveats even on licensed tenants:

- All three timestamps are nullable: users who never signed in, or whose last sign-in predates
  the sign-in log retention, have no data. The report flags these as `NeverSignedIn` rather than
  inventing a date.
- `lastSignInDateTime` counts interactive *attempts*, including failures.
  `lastSuccessfulSignInDateTime` is the best "truly accessed" indicator but has no data from
  before December 2023.
- Entra sign-in data can lag up to 24 hours behind reality.

## Report Columns

| Column | Meaning |
|---|---|
| `UserId` | Entra ID object ID |
| `UserPrincipalName`, `DisplayName`, `Mail` | Identity fields |
| `AccountEnabled` | Entra account enabled state |
| `UserType` | Member or Guest |
| `OnPremisesSyncEnabled` | True when the user is synced from on-premises AD |
| `OnPremisesSamAccountName` | The on-prem sAMAccountName for synced users (hybrid join key) |
| `CreatedDateTime` | Account creation time (local time) |
| `LastInteractiveSignIn` | Last interactive sign-in attempt (success or failure) |
| `LastNonInteractiveSignIn` | Last non-interactive sign-in (token refresh, background service) |
| `LastSuccessfulSignIn` | Last successful sign-in of any kind -- the best "last used" signal |
| `MostRecentSignIn` | Maximum of the three timestamps |
| `DaysSinceMostRecentSignIn` | Whole days since `MostRecentSignIn` |
| `NeverSignedIn` | True when sign-in data was available but all timestamps are empty |
| `SignInDataAvailable` | False when the tenant lacks a P1/P2 license |
| `RunDate` | Report execution timestamp |

The console summary classifies users as active or stale against a threshold that defaults to
`$global:InactiveDays` -- the same threshold the on-premises inactive-user audit uses -- so cloud
and on-prem activity are judged by the same yardstick. The CSV lands in `Reports\` as
`EntraUserSignInReport_<timestamp>.CSV`.

## Framework Integration

- **Module files:** `Modules/AD-PowerAdmin_EntraID.psm1` / `.psd1`, Channel `Alpha`,
  `PowerShellVersion 5.1` (works in both Windows PowerShell 5.1 and PowerShell 7).
- **Menu:** one main-menu entry ("Entra ID Manager") opening the `EntraIDMenu` submenu via
  `Enter-SubMenu`.
- **Dependencies:** `AD-PowerAdmin_Utils` (`Assert-ADPAModuleDependency`, `Get-ConfirmYesNo`,
  `Export-AdPowerAdminData`) and `AD-PowerAdmin_Installer` (`Install-ADPAGalleryModule`),
  declared in the manifest's `RequiredADPAModules` and enforced at load time.
- **Settings** (all optional; see `AD-PowerAdmin_settings.ps1`): `$global:EntraTenantId`,
  `$global:EntraClientId`, `$global:EntraCertThumbprint`, `$global:EntraUseDeviceCode`.
- **Unattended jobs:** none yet, deliberately. Unattended cloud jobs require app-only
  certificate authentication (app registration, admin consent, certificate deployment), which is
  its own future feature. A daily job today would dead-end at an interactive sign-in prompt when
  run under the sMSA account.

## Roadmap

1. **Hybrid inactive-user validation** -- merge this report with the on-prem inactive-user audit
   so disable decisions require both directories to agree the account is inactive (the full
   workflow in the research methodology document).
2. **App-only certificate setup feature** -- guided app registration, consent, and certificate
   deployment, unlocking scheduled cloud jobs (daily sign-in report by email, and the hybrid
   audit above).
3. Additional reports on the same connection framework: license assignment audit, MFA
   registration audit, guest account review, stale device detection.
