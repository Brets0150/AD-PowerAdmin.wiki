## Dependency Installation

The **Install Dependencies** option installs only the third-party software the AD-PowerAdmin
codebase needs in order to run. It is deliberately narrow: it makes the machine capable of
running the code, and does nothing else.

Menu path:

Main menu --> **AD-PowerAdmin Management** --> **Install Dependencies**

---

### What it does

1. Reports the status of every dependency AD-PowerAdmin depends on -- present or missing,
   required or optional.
2. Exits immediately, making no changes, when all required dependencies are already present.
3. Lists exactly what is missing and why each item is needed, then prompts for confirmation
   before installing anything.
4. Installs only the missing **required** dependencies. Optional dependencies are reported but
   never installed automatically.
5. Re-verifies every required dependency and prints a final report. Anything that could not be
   installed is listed with the exact manual command an administrator can run instead.

### What it does NOT do

This option is separate from **Install AD-PowerAdmin** and shares none of its behavior. It:

 - makes no changes to Active Directory,
 - creates no standalone Managed Service Account (sMSA),
 - deploys no Group Policy Object,
 - registers no scheduled task,
 - sets no folder ACLs or audit policy,
 - does not copy the script to the install directory.

Running it on a machine that will never host AD-PowerAdmin -- an admin workstation used only to
run audits interactively, for example -- is safe and leaves no footprint in the domain.

---

### Why it was built

This addresses an **operational best practice**: an administrative tool should be able to
provision its own prerequisites, and should fail with actionable guidance rather than an
unexplained error.

Before this option existed, AD-PowerAdmin handled its dependencies three different ways, and two
of them failed badly:

| Dependency | Previous behavior when missing |
|---|---|
| `ActiveDirectory` | Raw PowerShell `#Requires` parse error. The script would not start, and the error named no remediation. |
| `GroupPolicy` | A `[FAIL]` message printed the command to run, but did not run it. |
| `DSInternals` | Installed automatically, but only as a side effect of the full **Install AD-PowerAdmin** flow. |

The `ActiveDirectory` case is the important one. `AD-PowerAdmin.ps1` declares
`#Requires -Modules ActiveDirectory`. When RSAT is absent, PowerShell refuses to run the script
and emits its own error before any AD-PowerAdmin code executes -- so the tool had no opportunity
to explain the problem or offer to fix it. An administrator on a freshly built Domain Controller
was left to diagnose a missing RSAT feature from a generic interpreter message.

The `DSInternals` case was a subtler problem. Because the only path that installed it was the
full installer, an administrator who wanted to run a one-off password audit without installing
AD-PowerAdmin as a scheduled service had to either run the full installer -- creating an sMSA, a
GPO, and a scheduled task they did not want -- or install the module by hand. Dependency
provisioning and product installation were coupled when they should not have been.

This option makes dependency provisioning explicit, inspectable, and repeatable, and separates
it from AD-PowerAdmin's own installation.

---

### Dependencies covered

| Dependency | Required | Why AD-PowerAdmin needs it |
|---|---|---|
| `ActiveDirectory` module (RSAT) | Yes | Core AD cmdlets. Declared by `#Requires -Modules ActiveDirectory` in the main script and used by every audit and management module. |
| `GroupPolicy` module (RSAT/GPMC) | Yes | GPO read, backup, and deployment cmdlets used by the GPO Manager, GPO Best Practices Deployer, Audit Policy, Honeytoken, and SYSVOL audit modules. |
| `DSInternals` module | Yes | Reads password hashes via `Get-ADReplAccount` and grades them with `Test-PasswordQuality`. Required by the weak and breached password audit in `AD-PowerAdmin_PasswordsCtl`. |
| PowerShell 7 | No | Not required by any currently shipped module. Reported only. |

**PowerShell 7 is reported, never installed by this option.** No module that ships in `Modules/`
declares `PowerShellVersion = '7.0'`, so nothing in the current codebase requires it. It remains
available through the separate **Install PowerShell 7** menu option, which uses WinGet. It is
listed here so the status report reflects the whole dependency picture rather than a partial one.

---

### How dependencies are installed

**RSAT components** are installed using the correct mechanism for the host SKU. The SKU is
determined from `Win32_OperatingSystem.ProductType` (`1` = workstation, `2` = domain controller,
`3` = member server):

 - **Windows Server** -- `Install-WindowsFeature -Name <feature> -IncludeManagementTools`
 - **Windows 10/11** -- `Add-WindowsCapability -Online -Name <capability>`

The client capability name is resolved with a wildcard lookup rather than a hardcoded string,
because the name carries a build-specific version suffix
(for example, `Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0`). Hardcoding that suffix would break
the install on Windows builds that ship a different one.

**PowerShell Gallery modules** (`DSInternals`) are installed with `Install-Module`. If that fails
-- the common case on a freshly built server -- the installer falls back to bootstrapping the
prerequisites that are typically missing:

1. Force TLS 1.2, which older Windows builds do not negotiate by default and which the
   PowerShell Gallery requires.
2. Install the NuGet package provider.
3. Re-register the `PSGallery` repository if it has been removed.

NuGet and PSGallery are install-time prerequisites rather than runtime dependencies, so they are
bootstrapped silently as part of the module install and are not listed as separate rows in the
status report.

**A restart may be required.** Both RSAT mechanisms can report a pending restart. When that
happens the installer prints a `[WARN]`, and the final report tells the administrator to reboot
and re-run the option to confirm the result. The module will not be importable until the restart
completes.

---

### Framework integration

The feature lives in `Modules/AD-PowerAdmin_Installer.psm1` and is registered as an item in the
existing `InstallerMenu` submenu, alongside **Install AD-PowerAdmin** and **Install PowerShell 7**.
It adds no new main-menu entry and no scheduled job -- dependency installation is an interactive,
operator-initiated action, not something that should run unattended.

| Function | Exported | Role |
|---|---|---|
| `Install-ADPowerAdminDependencies` | Yes | The menu option. Reports status, confirms, installs, re-verifies. |
| `Get-ADPADependencyList` | No | Single source of truth for the dependency table. |
| `Install-ADPAGalleryModule` | No | Shared PowerShell Gallery installer with the NuGet/TLS/PSGallery fallback. |
| `Install-ADPARsatComponent` | No | Installs an RSAT feature using the right mechanism for the SKU. |
| `Test-ADPAIsServerOs` | No | Distinguishes Server from client SKUs. |

#### The dependency table is data, not code

`Get-ADPADependencyList` returns one descriptor object per dependency, each carrying its own
`Test` and `Install` script blocks along with the text explaining why it is needed and the manual
fallback command:

    [PSCustomObject]@{
        Name     = 'DSInternals module'
        Required = $true
        Purpose  = 'Reads password hashes via Get-ADReplAccount ...'
        Test     = { $null -ne (Get-Module -ListAvailable -Name DSInternals) }
        Install  = { Install-ADPAGalleryModule -Name 'DSInternals' }
        Manual   = 'Install-Module -Name DSInternals -Force'
    }

`Install-ADPowerAdminDependencies` iterates that table and has no per-dependency knowledge of its
own. Adding a future dependency is one new entry in `Get-ADPADependencyList`; the status report,
the confirmation prompt, the install loop, the re-verification pass, and the manual-fallback
output all pick it up with no further changes. An `Install` value of `$null` marks an entry as
report-only, which is how PowerShell 7 is handled.

#### Relationship to `Install-DSInternals`

`Install-DSInternals` predates this feature and is still exported and still called by
`Install-ADPowerAdmin` and by the password audit in `AD-PowerAdmin_PasswordsCtl`. Its PowerShell
Gallery logic was extracted into `Install-ADPAGalleryModule` so both callers share one
implementation.

The two entry points differ deliberately in their failure behavior:

 - `Install-DSInternals` calls `Exit 1` on failure. Its callers treat a missing DSInternals as
   fatal, and that behavior is unchanged.
 - `Install-ADPowerAdminDependencies` calls `Install-ADPAGalleryModule` directly and handles the
   `$false` return itself. An interactive menu option must never terminate the session, and it
   must continue to the next dependency so the operator gets one complete report rather than
   discovering failures one reboot at a time.

---

### Related pages

 - [Installation](Install) -- full AD-PowerAdmin installation.
 - [Module Architecture](Module-Framework) -- how modules register menu items.
 - [AD User Password Audit](Modules/AD-UserPasswordAudit) -- the DSInternals consumer.
