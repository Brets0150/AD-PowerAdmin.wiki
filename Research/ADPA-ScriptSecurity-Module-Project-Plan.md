# AD PowerAdmin Script Security Module - Project Plan

## Project Context

AD PowerAdmin is an open-source GitHub project coded 100% in PowerShell. The project focuses on identifying password vulnerabilities and other Active Directory vulnerabilities within an Active Directory domain controller environment.

Repository:

```text
https://github.com/Brets0150/AD-PowerAdmin
```

The goal of this document is to begin designing a dedicated **Script Security Module** for AD PowerAdmin. This module is specifically focused on the security of the codebase itself, release integrity, script signing, static analysis, tamper detection, and verification that the local running code matches the official GitHub release.

This is a planning/design document only. It does not include implementation code.

---

# Recommended Module Name

A dedicated module should be created, separate from the normal AD auditing modules.

Recommended structure:

```text
Modules\Security\
    ADPA-ScriptSecurity.psm1
    ADPA-ScriptSecurity.psd1
    Rules\
    Reports\
    Baselines\
```

Purpose:

```text
Protect the integrity, authenticity, and safety of the AD PowerAdmin codebase itself.
```

This module should not be treated as another Active Directory vulnerability scanner. It should be a **self-protection and release-integrity system** for the AD PowerAdmin project.

---

# Core Responsibilities

## 1. Static Code Analysis

The module should use **PSScriptAnalyzer** as the base engine for static code analysis.

Microsoft describes PSScriptAnalyzer as a static checker for PowerShell modules and scripts. The `Invoke-ScriptAnalyzer` command evaluates `.ps1`, `.psm1`, and `.psd1` files for rule violations.

The static analysis feature should include:

```text
- Run Microsoft default PSScriptAnalyzer rules
- Run custom AD PowerAdmin security rules
- Produce human-readable and machine-readable reports
- Fail release validation if high-risk findings exist
- Allow lower-risk warnings during development
```

## Custom Analyzer Rules to Add Later

PSScriptAnalyzer supports custom rules through `CustomizedRulePath`, including rules written in PowerShell scripts.

For AD PowerAdmin, custom rules are where much of the value will come from.

Recommended custom checks:

```text
Dangerous command usage:
- Invoke-Expression
- Add-Type
- Start-Process with suspicious arguments
- powershell.exe / pwsh.exe child process execution
- EncodedCommand
- DownloadString
- Invoke-WebRequest followed by execution
- WebClient usage
- Reflection-based execution
- Dynamic module import from untrusted paths

Credential handling:
- Hardcoded passwords
- ConvertTo-SecureString -AsPlainText
- Export-Clixml of credentials
- PSCredential construction from plaintext
- Writing secrets to log files

Abuse-prone AD actions:
- Set-ADAccountPassword
- Add-ADGroupMember
- Set-ADUser
- Set-ADComputer
- Set-ADObject
- New-GPO / Set-GPRegistryValue / Invoke-GPUpdate
- Any function that modifies domain state without Confirm/WhatIf support

File system safety:
- Remove-Item -Recurse -Force
- Set-Content/Add-Content to sensitive paths
- Writes outside the AD PowerAdmin directory
- Path traversal patterns
- Temp path execution

Network behavior:
- Calls to non-GitHub domains
- HTTP instead of HTTPS
- Downloading scripts or modules at runtime
- Unpinned URLs

Obfuscation indicators:
- Base64 blobs
- Excessive string concatenation around command names
- Backtick abuse
- Character-code command construction
- Hidden Unicode/control characters
```

---

# 2. Code Signing

This module should be responsible for signing:

```text
- Main launcher script
- All .ps1 files
- All .psm1 files
- All .psd1 files where signing is supported/appropriate
- Release manifest files
- Possibly ZIP/package artifacts
```

PowerShell's `Set-AuthenticodeSignature` cmdlet adds Authenticode signatures to supported files. PowerShell script signatures are stored as a signature comment block at the end of the script.

Important design note:

`Set-AuthenticodeSignature` and `Get-AuthenticodeSignature` are Windows-platform cmdlets. If signing is automated through CI/CD, the signing job should probably run on a Windows runner or on a dedicated Windows signing machine.

## Signing Modes

The module should support at least three signing modes.

```text
Developer Mode
- Local testing
- Does not require a trusted public certificate
- Allows self-signed test certificate
- Never used for public release

Release Candidate Mode
- Runs static analysis
- Creates hash manifest
- Validates signatures
- Can sign with test or real cert depending on workflow

Production Release Mode
- Requires official code signing certificate
- Fails if unsigned files exist
- Fails if signatures are invalid
- Fails if manifest is missing
- Fails if release metadata is incomplete
```

---

# 3. Signature Verification

Signing and verification should be treated as separate functions.

Signing is performed before publishing a release.

Verification is performed by users, administrators, the release process, or the tool itself after download.

Signature verification should check:

```text
- File has Authenticode signature
- Signature status is Valid
- Signing certificate subject matches expected publisher
- Certificate thumbprint matches an approved thumbprint list
- Certificate chain is trusted
- Signature timestamp exists, if available
- File was not modified after signing
```

Do not rely only on the existence of a signature.

The module should care about:

```text
Signature exists + signature valid + publisher trusted + certificate expected
```

---

# 4. Release Hash Manifest Verification

AD PowerAdmin already has a release manifest containing hashes for the project modules. That should be kept and strengthened.

A hash manifest answers:

```text
Do these files match the manifest?
```

But it does not fully answer:

```text
Can I trust the manifest?
```

Therefore, the manifest itself should be protected.

Recommended release artifact structure:

```text
ReleaseManifest.json
ReleaseManifest.json.sig or Authenticode-signed manifest where practical
ReleaseManifest.sha256
ReleaseMetadata.json
```

The manifest should include:

```text
ProjectName
ReleaseVersion
GitCommit
GitTag
ReleaseDateUtc
HashAlgorithm
Files[]
    RelativePath
    SHA256
    SizeBytes
    FileType
    IsRequired
    ExpectedSignatureStatus
    ExpectedSignerThumbprint
```

## GitHub Release Verification Workflow

The runtime self-check should be able to:

```text
1. Detect the currently running AD PowerAdmin version.
2. Query the matching GitHub release.
3. Download the official release manifest.
4. Verify the manifest signature or trusted hash.
5. Hash local files.
6. Compare local hashes against the official manifest.
7. Report clean, modified, missing, unexpected, or unsigned files.
```

GitHub's release assets API exposes release asset download URLs through `browser_download_url`, which fits this workflow.

## Verification Modes

The runtime checker should support multiple modes.

```text
Offline Mode
- Only checks local hashes against the local signed manifest
- No GitHub dependency
- Useful for locked-down enterprise servers

Online Mode
- Downloads official manifest from GitHub
- Compares local code to official release
- Best for proving the local copy matches the public release

Strict Mode
- Fails if GitHub cannot be reached
- Fails if manifest cannot be verified
- Fails if any unexpected files exist

Audit Mode
- Warns only
- Does not block execution
```

For enterprise Active Directory environments, the recommended default is **Audit Mode**, with an option for administrators to enable **Strict Mode**.

---

# Additional Security Features to Add

## 5. Unexpected File Detection

This is one of the most important features to include.

Attackers may not modify signed files. Instead, they may add a new helper file and trick the loader into importing it.

The module should detect:

```text
- Files not listed in the release manifest
- New .ps1/.psm1/.psd1 files
- New DLLs
- New EXEs
- New BAT/CMD/VBS/JS files
- New hidden files
- New alternate data streams
```

Recommended result categories:

```text
Clean
Modified
Missing
Unsigned
Unexpected
BlockedExtension
Suspicious
```

For AD PowerAdmin, unexpected executable content should be considered high severity.

---

# 6. Import Allowlist

Because AD PowerAdmin is modular, the loader should eventually only import modules that are listed in a trusted module index.

Example concept:

```text
TrustedModuleIndex.json
    ModuleName
    RelativePath
    Version
    SHA256
    Required
    LoadOrder
    MinimumADPARuntimeVersion
```

The main loader can eventually enforce this logic:

```text
Only import modules from the trusted index.
Never import every .psm1 found in the folder.
Never import from writable temp paths.
Never import from user profile paths unless intentionally allowed.
```

This helps prevent attacks where someone drops a malicious module into the Modules folder and waits for auto-import behavior.

---

# 7. Security Baseline File

Create a project-specific security baseline.

Example:

```text
SecurityBaseline.json
```

The baseline should contain:

```text
AllowedFileExtensions
RequiredSignedExtensions
BlockedCommands
BlockedPatterns
AllowedNetworkDomains
AllowedModulePaths
RequiredAnalyzerRules
ApprovedSignerThumbprints
ApprovedReleaseChannels
```

This allows security rules to be updated without rewriting the entire module.

---

# 8. Release Gate Checklist

The module should have a build/release validation mode that answers:

```text
Is this release safe to publish?
```

Release gate checks should include:

```text
- Version number updated
- Changelog updated
- Manifest generated
- Manifest signed
- All scripts signed
- PSScriptAnalyzer passed
- Custom security rules passed
- No unsigned release files
- No unexpected executable files
- No TODO/DEBUG/TEST markers in release paths
- No internal paths, usernames, tokens, or private URLs
- No local lab/domain names accidentally included
```

For AD PowerAdmin, the release gate should specifically scan for accidental internal references such as:

```text
- Internal GitLab URLs
- Internal SMB paths
- Lab domain names
- Test usernames
- Local certificate thumbprints
- API tokens
- Webhook URLs
```

---

# 9. Secrets and Sensitive String Scanner

This should be separate from general PSScriptAnalyzer checks.

The scanner should look for:

```text
GitHub tokens
Private keys
Certificates
Passwords
Bearer tokens
Webhook URLs
Connection strings
LDAP bind passwords
SMTP credentials
API keys
Base64-looking blobs
Long hex strings
```

Because AD PowerAdmin deals with password and security auditing, the scanner needs to be careful not to flag every legitimate use of words like `password`.

The rule should care about assignment patterns and context, not just keywords.

Example severity categories:

```text
Informational:
- The word “password” appears in help text

Warning:
- Variable named $Password exists

High:
- $Password = "PlainTextValue"

Critical:
- Token/API key/private key pattern detected
```

---

# 10. Dangerous Function Inventory

Generate an inventory of sensitive commands used by the project.

This report would not automatically fail the build. It would help with intentional review.

Example report:

```text
DangerousCommandInventory.md
```

The inventory should track:

```text
Command
File
Line
Reason
Risk
ApprovedJustification
```

Example:

```text
Set-GPRegistryValue
Risk: High
Reason: Can modify GPO settings
Approved: Required for Best Practices GPO Deployer
```

This is useful because AD PowerAdmin legitimately needs powerful Active Directory and Group Policy commands.

The goal is not to ban those commands. The goal is to make their use visible, reviewed, and intentional.

---

# 11. Function Permission Classification

Classify AD PowerAdmin's own functions by risk.

Example classifications:

```text
ReadOnly
AuditOnly
LocalSystemChange
DomainRead
DomainModify
GpoModify
CredentialSensitive
NetworkAccess
ReleaseSecurity
```

Then the security module can produce a function map.

Example:

```text
Function: Invoke-ADPAWeakPasswordAudit
Class: DomainRead, CredentialSensitive
Risk: High

Function: Set-ADPABestPracticeGPO
Class: GpoModify, DomainModify
Risk: Critical
```

This becomes valuable later if the tool should warn users before running high-impact modules.

---

# 12. Tamper-Evident Local Install State

Create a local state file after successful verification.

Example:

```text
.adpa-security-state.json
```

The state file could store:

```text
LastVerifiedUtc
VerifiedVersion
VerifiedCommit
ManifestHash
VerificationMode
VerificationResult
MachineName
PowerShellVersion
```

This is not a security boundary by itself, but it helps with troubleshooting and audit history.

Optional future feature:

```text
Write a Windows Event Log entry when verification fails.
```

This would be useful in enterprise environments where AD PowerAdmin is run as a scheduled task.

---

# 13. Execution Policy Awareness

The module should not try to force execution policy changes.

Instead, it should report them.

PowerShell execution policy is a safety feature that controls when PowerShell loads configuration files and scripts. However, it is not a true security boundary because users can bypass it.

The module should report:

```text
- Current execution policy
- Effective execution policy
- Whether AllSigned is enabled
- Whether policy is controlled by Group Policy
- Whether the current script is signed
```

Recommended messaging:

```text
AllSigned improves accidental-execution protection, but AD PowerAdmin still performs its own signature and hash verification because execution policy alone is not a complete security control.
```

---

# 14. GitHub Artifact Attestation Support

This is optional, but worth designing for.

GitHub artifact attestations provide cryptographically signed provenance claims for build artifacts, helping consumers verify where and how the software was built.

For AD PowerAdmin, this could eventually mean:

```text
- Release ZIP was created by the official GitHub Actions workflow
- Release ZIP corresponds to the expected commit/tag
- Manifest corresponds to the same build
- Users can verify provenance independently
```

This would be a strong future addition if AD PowerAdmin becomes more widely used.

---

# Proposed Module Structure

```text
ADPA-ScriptSecurity
│
├── Static Analysis
│   ├── Invoke-ADPAScriptAnalyzer
│   ├── Invoke-ADPACustomSecurityRules
│   ├── Export-ADPAAnalyzerReport
│   └── Get-ADPADangerousCommandInventory
│
├── Signing
│   ├── Get-ADPACodeSigningCertificate
│   ├── Invoke-ADPASignRelease
│   ├── Test-ADPASignature
│   └── Test-ADPASignatureTrust
│
├── Manifest
│   ├── New-ADPAReleaseManifest
│   ├── Test-ADPAReleaseManifest
│   ├── Compare-ADPAFileHashManifest
│   └── Find-ADPAUnexpectedFiles
│
├── GitHub Verification
│   ├── Get-ADPAGitHubRelease
│   ├── Get-ADPAGitHubReleaseManifest
│   ├── Test-ADPAInstalledVersionAgainstGitHub
│   └── Test-ADPAReleaseAssetIntegrity
│
├── Policy / Baseline
│   ├── Import-ADPASecurityBaseline
│   ├── Test-ADPASecurityBaseline
│   └── Export-ADPASecurityBaselineReport
│
├── Runtime Self-Check
│   ├── Test-ADPACodeIntegrity
│   ├── Test-ADPARuntimeSecurity
│   └── Write-ADPASecurityState
│
└── Reports
    ├── New-ADPASecurityReport
    ├── Export-ADPASecurityReportMarkdown
    ├── Export-ADPASecurityReportJson
    └── Export-ADPASecurityReportCsv
```

---

# Suggested Command Model

At a high level, the main command could be:

```text
Test-ADPACodeSecurity
```

This command would run:

```text
- Static analysis
- Custom security rules
- Secret scan
- Dangerous command inventory
- Signature verification
- Manifest verification
- Unexpected file detection
```

Separate release-focused commands:

```text
New-ADPAReleaseManifest
Invoke-ADPASignRelease
Test-ADPAReleaseReadiness
Test-ADPAInstalledVersionAgainstGitHub
```

Simple runtime command:

```text
Test-ADPASelfIntegrity
```

That command should be safe, read-only, and suitable for scheduled task startup checks.

---

# Recommended Build Pipeline Order

For release packaging, the recommended order is:

```text
1. Clean staging folder
2. Copy release files into staging folder
3. Remove dev/test files
4. Run static analysis
5. Run custom ADPA security rules
6. Run secret scan
7. Generate dangerous command inventory
8. Generate release manifest
9. Sign scripts/modules
10. Recalculate final hashes after signing
11. Update final release manifest
12. Sign the manifest
13. Package release ZIP
14. Hash release ZIP
15. Optional: generate GitHub artifact attestation
16. Publish release
17. Run post-publish verification against GitHub
```

Important note:

Signing changes file contents because the signature block is added to the script. Therefore, the final manifest hashes should be generated **after** signing, not before.

---

# Suggested Severity Model

Use a simple severity model.

```text
Critical
- Signature invalid
- Official release manifest mismatch
- Known malicious pattern
- Secret/private key detected
- Unexpected executable/script file found
- Runtime file hash mismatch in Strict Mode

High
- Unsigned release script
- Dangerous command without approved justification
- Network download behavior
- Dynamic code execution pattern
- GPO/domain-modifying function without ShouldProcess/Confirm support

Medium
- PSScriptAnalyzer warning
- Missing help
- Inconsistent version metadata
- Unexpected non-executable file

Low
- Style issue
- Formatting issue
- Documentation mismatch

Informational
- Function inventory
- Command inventory
- Environment information
```

---

# Recommended Build Phases

## Phase 1 - Define the Security Model

Do not start with code signing first.

Start with the verification architecture, because that defines what “secure” means.

Phase 1 should define:

```text
1. Manifest schema
2. Security baseline schema
3. Report format
4. Severity levels
5. Trusted file locations
6. Pass/warn/fail conditions
```

## Phase 2 - Static Analysis and Review Framework

Build:

```text
1. Static analysis wrapper
2. Custom rule framework
3. Dangerous command inventory
4. Secret scanner
```

## Phase 3 - Signing and Release Integrity

Build:

```text
1. Signing workflow
2. Signature verification
3. Signed manifest workflow
4. Release readiness check
```

## Phase 4 - Runtime and GitHub Verification

Build:

```text
1. GitHub release comparison
2. Online/offline verification modes
3. Runtime self-check
4. Scheduled task friendly logging
```

---

# Recommended Design Principle

The module should answer four questions:

```text
1. Is this code from the real AD PowerAdmin project?
2. Is this code the same as the official release?
3. Has anything been added, removed, or modified locally?
4. Does the codebase contain risky patterns that could allow abuse?
```

That gives the module a strong and clean scope.

---

# Recommended Next Step

The next planning step should be to define the following before writing any PowerShell:

```text
1. Release manifest schema
2. Security baseline schema
3. Report schema
4. Severity model
5. Trusted file list / module index
6. Runtime verification behavior
```

Once those are agreed on, implementation can begin in a controlled way without mixing together signing, scanning, GitHub verification, and runtime checks too early.

