# DSInternals Password Audit Findings Explained

This wiki page explains the DSInternals password audit findings used by the AD Power Admin auditing framework. Each section summarizes what the finding means, why it matters, how DSInternals identifies it, and how an administrator can validate and remediate the issue.

> **Important:** DSInternals can inspect replicated password data. Standard Active Directory cmdlets such as `Get-ADUser` cannot expose password hashes, LM hashes, reversible password material, or plaintext-equivalent secrets. The PowerShell examples below validate account settings, policy state, and remediation steps around the DSInternals findings.

---

## Passwords of These Accounts Are Stored Using Reversible Encryption

### What It Means

The account is configured to store its password using reversible encryption, or reversible password material exists for the account. This is weaker than normal one-way password hashing because the password may be recoverable in plaintext or a plaintext-equivalent form.

This setting is usually only needed for rare legacy authentication scenarios, such as older CHAP or digest authentication workflows.

### Why DSInternals Flags It

DSInternals flags the account because reversible password storage increases credential exposure if domain password material is compromised.

### Validate

Check a specific account:

```powershell
Get-ADUser -Identity "<Username>" -Properties AllowReversiblePasswordEncryption,userAccountControl |
Select-Object SamAccountName,Enabled,AllowReversiblePasswordEncryption,userAccountControl
```

Find all accounts with the setting enabled:

```powershell
Get-ADUser -Filter 'AllowReversiblePasswordEncryption -eq $true' `
    -Properties AllowReversiblePasswordEncryption |
Select-Object SamAccountName,Enabled,AllowReversiblePasswordEncryption,DistinguishedName
```

Check the domain password policy:

```powershell
Get-ADDefaultDomainPasswordPolicy |
Select-Object ComplexityEnabled,ReversibleEncryptionEnabled,MinPasswordLength,MaxPasswordAge
```

Secure state:

```text
ReversibleEncryptionEnabled          : False
AllowReversiblePasswordEncryption    : False
```

### Remediate

Disable reversible encryption on the affected account:

```powershell
Set-ADUser -Identity "<Username>" -AllowReversiblePasswordEncryption $false
```

Disable it in the domain password policy:

```powershell
Set-ADDefaultDomainPasswordPolicy -ReversibleEncryptionEnabled $false
```

Then rotate the affected password. Disabling the setting alone may not remove existing reversible material until the password changes.

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts, coordinate rotation with the application owner.

### Recommended Finding Text

```text
One or more accounts store passwords using reversible encryption. This weakens credential protection and may allow password recovery if domain credential material is compromised.
```

### Recommended Remediation Text

```text
Disable reversible password encryption at the account and domain policy level unless there is a documented legacy requirement. Rotate affected passwords and re-run the DSInternals audit to confirm remediation.
```

---

## LM Hashes of Passwords Are Present

### What It Means

A legacy LAN Manager, or LM, password hash exists for the account. LM hashes are obsolete and much easier to crack than modern NT hashes because they uppercase passwords, split them into 7-character chunks, and weaken effective complexity.

### Why DSInternals Flags It

DSInternals flags the account because it found an LM hash in the replicated password data. This does not necessarily mean the current password is weak by policy; it means the password has a weak legacy hash representation stored in AD.

### Validate

DSInternals is required to confirm the LM hash itself. Standard AD cmdlets do not expose it.

Example DSInternals workflow:

```powershell
$Accounts = Get-ADReplAccount -All -Domain "<domain.local>" -Server "<DomainController>"
$Report = $Accounts | Test-PasswordQuality
$Report.LMHash
```

Check whether the NoLMHash policy is enabled locally:

```powershell
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
    -Name "NoLMHash" -ErrorAction SilentlyContinue |
Select-Object NoLMHash
```

Expected value:

```text
NoLMHash : 1
```

Relevant Group Policy path:

```text
Computer Configuration
  → Windows Settings
    → Security Settings
      → Local Policies
        → Security Options
          → Network security: Do not store LAN Manager hash value on next password change
```

### Remediate

Enable this policy:

```text
Network security: Do not store LAN Manager hash value on next password change = Enabled
```

Then rotate affected passwords. Existing LM hashes are removed only after password change.

For normal users:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts, rotate during a maintenance window and update all dependent services, scheduled tasks, app pools, scripts, and applications.

### Recommended Finding Text

```text
LM password hashes were found for one or more accounts. LM hashes are a legacy weak hash format that can be cracked significantly faster than NT hashes.
```

### Recommended Remediation Text

```text
Enable the NoLMHash policy and rotate affected passwords so existing LM hashes are removed. Prioritize administrative, service, and remote-access accounts, then re-run DSInternals to confirm remediation.
```

---

## These Accounts Have No Password Set

### What It Means

The account appears to have an empty or absent password in the replicated credential data. This is a critical issue for any enabled account.

### Why DSInternals Flags It

DSInternals can inspect password material and identify accounts whose password hash indicates a blank password.

### Validate

Check whether the account is enabled and whether it is configured to allow no password:

```powershell
Get-ADUser -Identity "<Username>" -Properties Enabled,PasswordNotRequired,PasswordLastSet,userAccountControl |
Select-Object SamAccountName,Enabled,PasswordNotRequired,PasswordLastSet,userAccountControl
```

Find accounts where password is not required:

```powershell
Get-ADUser -Filter 'PasswordNotRequired -eq $true' `
    -Properties PasswordNotRequired,Enabled,PasswordLastSet |
Select-Object SamAccountName,Enabled,PasswordNotRequired,PasswordLastSet,DistinguishedName
```

> `PasswordNotRequired = True` does not prove the current password is blank. DSInternals is needed to confirm the actual blank-password condition.

### Remediate

Disable unused accounts:

```powershell
Disable-ADAccount -Identity "<Username>"
```

Remove the password-not-required flag:

```powershell
Set-ADUser -Identity "<Username>" -PasswordNotRequired $false
```

Set a strong password:

```powershell
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

For normal users, require password change at next logon:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

### Recommended Finding Text

```text
One or more accounts appear to have no password set. Enabled accounts with blank passwords may allow unauthorized authentication.
```

### Recommended Remediation Text

```text
Disable unnecessary accounts, remove PasswordNotRequired, and set a strong password for any account that must remain active. Re-run DSInternals to confirm remediation.
```

---

## Passwords of These Accounts Have Been Found in the Dictionary

### What It Means

The account password matches a value in the audit dictionary. Dictionary entries may include common passwords, leaked passwords, company-specific words, seasonal patterns, keyboard patterns, or default passwords.

### Why DSInternals Flags It

DSInternals compares password hashes against the supplied dictionary. A match means the password is predictable, known, or likely to be cracked quickly.

### Validate

DSInternals is required to confirm the password match. Standard AD cmdlets cannot compare current passwords to a dictionary.

Use AD PowerShell to prioritize remediation by account risk:

```powershell
Get-ADUser -Identity "<Username>" -Properties Enabled,PasswordLastSet,PasswordNeverExpires,memberOf,adminCount |
Select-Object SamAccountName,Enabled,PasswordLastSet,PasswordNeverExpires,AdminCount,DistinguishedName
```

Review whether each affected account is privileged, service-related, stale, or externally accessible.

### Remediate

For normal users:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For high-risk accounts, reset immediately:

```powershell
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

Recommended long-term controls:

```text
Implement a banned password list.
Block organization-specific weak terms.
Increase minimum password length.
Use MFA for remote and privileged access.
Improve helpdesk password reset procedures.
Prefer managed service accounts where possible.
```

### Recommended Finding Text

```text
One or more account passwords matched the audit dictionary. These passwords are weak, predictable, or known-compromised values.
```

### Recommended Remediation Text

```text
Require affected users to change passwords. Prioritize privileged, service, and remote-access accounts. Implement banned password controls and re-run the audit with an updated dictionary.
```

---

## These Groups of Accounts Have the Same Passwords

### What It Means

Two or more accounts share the same password. DSInternals detects this by comparing password hashes; identical hashes indicate password reuse without needing to know the plaintext password.

### Why DSInternals Flags It

Password reuse increases the blast radius of a single credential compromise. It is especially risky when reused between standard users, admins, service accounts, test accounts, and production accounts.

### Validate

DSInternals is required to identify identical hashes. Use AD PowerShell to review affected accounts:

```powershell
Get-ADUser -Identity "<Username>" -Properties Enabled,PasswordLastSet,PasswordNeverExpires,ServicePrincipalName,adminCount,memberOf |
Select-Object SamAccountName,Enabled,PasswordLastSet,PasswordNeverExpires,ServicePrincipalName,AdminCount,DistinguishedName
```

Find SPN-bearing service-style accounts:

```powershell
Get-ADUser -LDAPFilter "(servicePrincipalName=*)" `
    -Properties ServicePrincipalName,PasswordLastSet,PasswordNeverExpires |
Select-Object SamAccountName,ServicePrincipalName,PasswordLastSet,PasswordNeverExpires
```

### Remediate

Assign each affected account a unique password.

For normal users:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts:

```text
1. Identify where the account is used.
2. Schedule a maintenance window.
3. Assign a unique password.
4. Update dependent systems.
5. Validate service functionality.
6. Re-run DSInternals.
```

Use group Managed Service Accounts where supported.

### Recommended Finding Text

```text
Multiple accounts were found using the same password. Password reuse increases the impact of credential compromise and may allow attackers to pivot between accounts.
```

### Recommended Remediation Text

```text
Assign unique passwords to affected accounts. Prioritize privileged and service accounts, review where shared credentials were used, and migrate eligible services to gMSAs where possible.
```

---

## These Computer Accounts Have Default Passwords

### What It Means

A computer account appears to have a default or predictable password. Computer account passwords are normally long, random, and automatically rotated by the domain-joined system.

### Why DSInternals Flags It

DSInternals can test whether a computer account password matches known default patterns. This often indicates a pre-staged, stale, or improperly joined computer object.

### Validate

Review the computer object:

```powershell
Get-ADComputer -Identity "<ComputerName>" `
    -Properties Enabled,PasswordLastSet,LastLogonDate,OperatingSystem,ServicePrincipalName |
Select-Object Name,Enabled,PasswordLastSet,LastLogonDate,OperatingSystem,DistinguishedName
```

Find stale enabled computers:

```powershell
$Cutoff = (Get-Date).AddDays(-90)
Get-ADComputer -Filter * -Properties PasswordLastSet,LastLogonDate,Enabled |
Where-Object {
    $_.Enabled -eq $true -and
    ($_.LastLogonDate -lt $Cutoff -or -not $_.LastLogonDate)
} |
Select-Object Name,Enabled,PasswordLastSet,LastLogonDate,DistinguishedName
```

### Remediate

For stale or unused computer objects:

```powershell
Disable-ADAccount -Identity "<ComputerName>$"
```

For valid systems, repair the secure channel from the affected machine:

```powershell
Test-ComputerSecureChannel -Verbose
Test-ComputerSecureChannel -Repair -Credential (Get-Credential)
```

Or reset the machine account password from the member computer:

```powershell
Reset-ComputerMachinePassword -Server "<DomainController>" -Credential (Get-Credential)
```

If repair fails, reset the computer account and rejoin the domain.

### Recommended Finding Text

```text
One or more computer accounts appear to have default or predictable passwords. Computer account passwords should normally be random and automatically rotated.
```

### Recommended Remediation Text

```text
Review each affected computer account. Disable unused objects. For valid systems, repair the secure channel, reset the machine account password, or rejoin the system to the domain.
```

---

## Kerberos AES Keys Are Missing From These Accounts

### What It Means

The account does not have Kerberos AES keys available. AES keys are generated from the account password when the password is set or changed in an AES-capable environment.

Missing AES keys often means the password has not been changed in many years, or the account is restricted to older encryption types such as RC4 or DES.

### Why DSInternals Flags It

DSInternals flags missing AES keys because the account may rely on weaker Kerberos encryption, increasing offline cracking and downgrade risk.

### Validate

For users:

```powershell
Get-ADUser -Identity "<Username>" -Properties PasswordLastSet,msDS-SupportedEncryptionTypes,ServicePrincipalName |
Select-Object SamAccountName,PasswordLastSet,msDS-SupportedEncryptionTypes,ServicePrincipalName
```

For computers:

```powershell
Get-ADComputer -Identity "<ComputerName>" -Properties PasswordLastSet,msDS-SupportedEncryptionTypes,OperatingSystem |
Select-Object Name,PasswordLastSet,msDS-SupportedEncryptionTypes,OperatingSystem
```

Find accounts with explicit encryption type settings:

```powershell
Get-ADObject -LDAPFilter "(msDS-SupportedEncryptionTypes=*)" `
    -Properties msDS-SupportedEncryptionTypes |
Select-Object Name,ObjectClass,msDS-SupportedEncryptionTypes,DistinguishedName
```

### Remediate

Rotate the account password so AES keys are generated.

For normal users:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts, coordinate rotation with the application owner.

If appropriate, clear explicit encryption restrictions and allow domain defaults:

```powershell
Set-ADUser -Identity "<Username>" -Clear msDS-SupportedEncryptionTypes
```

### Recommended Finding Text

```text
One or more accounts are missing Kerberos AES keys. These accounts may rely on older Kerberos encryption because of old passwords or legacy encryption settings.
```

### Recommended Remediation Text

```text
Rotate affected passwords and review msDS-SupportedEncryptionTypes. Remove unnecessary legacy encryption restrictions and confirm AES keys are generated after rotation.
```

---

## Kerberos Pre-Authentication Is Not Required for These Accounts

### What It Means

Kerberos pre-authentication is disabled for the account. This makes the account susceptible to AS-REP roasting, where an attacker requests crackable Kerberos authentication material without first knowing the password.

### Why DSInternals Flags It

DSInternals flags accounts where `DoesNotRequirePreAuth = True`, also represented by the `DONT_REQ_PREAUTH` bit in `userAccountControl`.

### Validate

```powershell
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' `
    -Properties DoesNotRequirePreAuth,Enabled,PasswordLastSet,ServicePrincipalName,adminCount |
Select-Object SamAccountName,Enabled,DoesNotRequirePreAuth,PasswordLastSet,ServicePrincipalName,AdminCount,DistinguishedName
```

LDAP version:

```powershell
Get-ADUser -LDAPFilter "(userAccountControl:1.2.840.113556.1.4.803:=4194304)" `
    -Properties DoesNotRequirePreAuth |
Select-Object SamAccountName,Enabled,DoesNotRequirePreAuth,DistinguishedName
```

### Remediate

Enable Kerberos pre-authentication:

```powershell
Set-ADAccountControl -Identity "<Username>" -DoesNotRequirePreAuth $false
```

For high-risk, privileged, or service accounts, rotate the password after remediation:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

### Recommended Finding Text

```text
One or more accounts do not require Kerberos pre-authentication. These accounts are susceptible to AS-REP roasting and offline password cracking.
```

### Recommended Remediation Text

```text
Enable Kerberos pre-authentication by disabling DoesNotRequirePreAuth. Rotate passwords for high-risk, privileged, or service accounts and re-run the audit.
```

---

## Only DES Encryption Is Allowed to Be Used With These Accounts

### What It Means

The account is restricted to DES encryption for Kerberos. DES is obsolete and should not be used in modern AD environments.

In ADUC, this is commonly shown as:

```text
Use Kerberos DES encryption types for this account
```

### Why DSInternals Flags It

DSInternals flags accounts with the `USE_DES_KEY_ONLY` setting because DES-only Kerberos creates weak cryptographic exposure.

### Validate

```powershell
Get-ADUser -Identity "<Username>" -Properties UseDESKeyOnly,msDS-SupportedEncryptionTypes,userAccountControl |
Select-Object SamAccountName,Enabled,UseDESKeyOnly,msDS-SupportedEncryptionTypes,userAccountControl
```

Find all users with DES-only enabled:

```powershell
Get-ADUser -Filter 'UseDESKeyOnly -eq $true' `
    -Properties UseDESKeyOnly,msDS-SupportedEncryptionTypes |
Select-Object SamAccountName,Enabled,UseDESKeyOnly,msDS-SupportedEncryptionTypes,DistinguishedName
```

LDAP version:

```powershell
Get-ADObject -LDAPFilter "(userAccountControl:1.2.840.113556.1.4.803:=2097152)" `
    -Properties userAccountControl,msDS-SupportedEncryptionTypes |
Select-Object Name,ObjectClass,userAccountControl,msDS-SupportedEncryptionTypes,DistinguishedName
```

### Remediate

Disable DES-only usage:

```powershell
Set-ADAccountControl -Identity "<Username>" -UseDESKeyOnly $false
```

Rotate the password to generate modern Kerberos keys:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts, confirm the application supports AES before changing encryption behavior.

### Recommended Finding Text

```text
One or more accounts are configured to use only DES encryption for Kerberos. DES is obsolete and weak.
```

### Recommended Remediation Text

```text
Disable DES-only usage, verify application compatibility with modern Kerberos encryption, and rotate the password so modern keys can be generated.
```

---

## These Accounts Are Susceptible to the Kerberoasting Attack

### What It Means

The account has one or more Service Principal Names, or SPNs, and can receive Kerberos service tickets. Any authenticated domain user can usually request these tickets and attempt offline cracking.

The risk is highest when the account has weak, old, reused, or non-expiring passwords, legacy encryption, or excessive privileges.

### Why DSInternals Flags It

DSInternals flags SPN-bearing accounts because they are candidates for Kerberoasting.

### Validate

Find user accounts with SPNs:

```powershell
Get-ADUser -LDAPFilter "(servicePrincipalName=*)" `
    -Properties ServicePrincipalName,PasswordLastSet,PasswordNeverExpires,adminCount,memberOf,msDS-SupportedEncryptionTypes |
Select-Object SamAccountName,Enabled,ServicePrincipalName,PasswordLastSet,PasswordNeverExpires,AdminCount,msDS-SupportedEncryptionTypes,DistinguishedName
```

Find privileged SPN-bearing users:

```powershell
Get-ADUser -LDAPFilter "(&(servicePrincipalName=*)(adminCount=1))" `
    -Properties ServicePrincipalName,adminCount,PasswordLastSet,PasswordNeverExpires |
Select-Object SamAccountName,ServicePrincipalName,AdminCount,PasswordLastSet,PasswordNeverExpires,DistinguishedName
```

### Remediate

Recommended actions:

```text
Use long, random service account passwords.
Rotate old service account passwords.
Remove unnecessary SPNs.
Remove excessive privileges.
Prefer group Managed Service Accounts where possible.
Enable AES support and avoid RC4-only legacy configurations.
Do not use Domain Admin accounts as service accounts.
```

Remove an unnecessary SPN:

```powershell
Set-ADUser -Identity "<Username>" -ServicePrincipalNames @{Remove="<SPN/value>"}
```

Reset a service account password during a maintenance window:

```powershell
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

### Recommended Finding Text

```text
One or more accounts have SPNs and are susceptible to Kerberoasting. Service tickets for these accounts may be requested by authenticated users and cracked offline if the password is weak or old.
```

### Recommended Remediation Text

```text
Review SPN-bearing accounts, remove unnecessary SPNs, rotate weak or old service account passwords, remove excessive privileges, and migrate eligible services to gMSAs where possible.
```

---

## These Administrative Accounts Are Allowed to Be Delegated to a Service

### What It Means

The account is administrative or formerly administrative, but it is not protected from Kerberos delegation.

This does **not** mean the account itself performs delegation. It means the account can be delegated by a service that is trusted for delegation.

A common DSInternals condition is:

```text
adminCount = 1
AccountNotDelegated = False
```

### What Delegation Is

Delegation allows a service to access another service on behalf of a user. It is commonly used to solve the Kerberos double-hop problem:

```text
User → Web Application → SQL Server
```

The web application receives the user’s authentication and then accesses SQL Server as that user.

Delegation is legitimate when a front-end service must access a back-end service using the original user identity. Examples include web apps to SQL, IIS apps to APIs, SharePoint to SQL, and gateways to internal services.

### Default Behavior

Delegation has two sides:

```text
Service/computer trusted to perform delegation: must usually be explicitly configured.
User protected from being delegated: not enabled by default.
```

Sensitive accounts should have this setting enabled:

```text
Account is sensitive and cannot be delegated
```

PowerShell property:

```powershell
AccountNotDelegated = True
```

### Why DSInternals Flags It

DSInternals flags administrative accounts that are not marked as sensitive because privileged credentials should not be reusable by delegation-enabled services. `adminCount = 1` may indicate current or former membership in protected groups such as Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Server Operators, or Print Operators.

Because `adminCount` can remain after group removal, review whether the account is currently privileged or simply stale.

### Validate

Check a specific account:

```powershell
Get-ADUser -Identity "<Username>" -Properties adminCount,userAccountControl,AccountNotDelegated,memberOf |
Select-Object SamAccountName,Enabled,AdminCount,AccountNotDelegated,DistinguishedName
```

Find affected accounts:

```powershell
Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=1048576)))" `
    -Properties adminCount,userAccountControl,AccountNotDelegated |
Select-Object SamAccountName,Enabled,AdminCount,AccountNotDelegated,DistinguishedName
```

### Remediate

For confirmed administrative accounts:

```powershell
Set-ADAccountControl -Identity "<Username>" -AccountNotDelegated $true
```

Verify:

```powershell
Get-ADUser -Identity "<Username>" -Properties AccountNotDelegated |
Select-Object SamAccountName,AccountNotDelegated
```

Review steps:

```text
Confirm whether the account is currently privileged.
Enable AccountNotDelegated for real admin accounts.
Investigate stale adminCount=1 accounts separately.
Avoid using admin accounts as service accounts.
Review systems configured for unconstrained or constrained delegation.
```

### Recommended Finding Text

```text
Administrative or formerly administrative accounts are not marked as sensitive and cannot be delegated. These accounts may expose privileged authentication material if they authenticate to delegation-enabled services.
```

### Recommended Remediation Text

```text
Confirm whether each account is currently privileged. For administrative accounts, enable Account is sensitive and cannot be delegated, or use Set-ADAccountControl -AccountNotDelegated $true. Review stale adminCount=1 accounts and delegation-enabled services separately.
```

---

## Passwords of These Accounts Will Never Expire

### What It Means

The account has `PasswordNeverExpires` enabled, so normal domain password expiration rules do not apply.

This is not always automatically vulnerable, but it increases risk when used for normal users, administrators, service accounts with weak passwords, or SPN-bearing accounts exposed to Kerberoasting.

### Why DSInternals Flags It

DSInternals flags non-expiring passwords because they often remain unchanged for years, increasing the impact of weak passwords, reuse, leaks, or offline cracking.

### Validate

Find all users with non-expiring passwords:

```powershell
Get-ADUser -Filter 'PasswordNeverExpires -eq $true' `
    -Properties PasswordNeverExpires,PasswordLastSet,Enabled,ServicePrincipalName,adminCount |
Select-Object SamAccountName,Enabled,PasswordNeverExpires,PasswordLastSet,ServicePrincipalName,AdminCount,DistinguishedName
```

Review high-risk accounts first:

```powershell
Get-ADUser -LDAPFilter "(&(userAccountControl:1.2.840.113556.1.4.803:=65536)(|(adminCount=1)(servicePrincipalName=*)))" `
    -Properties PasswordNeverExpires,PasswordLastSet,ServicePrincipalName,adminCount |
Select-Object SamAccountName,PasswordLastSet,ServicePrincipalName,AdminCount,DistinguishedName
```

### Remediate

For normal users and administrators where appropriate:

```powershell
Set-ADUser -Identity "<Username>" -PasswordNeverExpires $false
```

For service accounts, do not blindly disable the setting without planning. Identify dependencies, rotate during a maintenance window, update services, and consider migration to gMSA.

### Recommended Finding Text

```text
One or more accounts have passwords that never expire. Non-expiring passwords increase credential lifetime and can amplify weak, reused, or compromised credentials.
```

### Recommended Remediation Text

```text
Disable PasswordNeverExpires for normal user and administrative accounts where possible. For service accounts, rotate passwords through a controlled process and consider migration to gMSAs.
```

---

## These Accounts Are Not Required to Have a Password

### What It Means

The account has `PasswordNotRequired` enabled. This does not prove the account currently has a blank password, but it allows unsafe account states and should be reviewed.

### Why DSInternals Flags It

DSInternals flags the setting because it weakens password enforcement and can lead to blank-password or poorly provisioned accounts.

### Validate

```powershell
Get-ADUser -Filter 'PasswordNotRequired -eq $true' `
    -Properties PasswordNotRequired,Enabled,PasswordLastSet,adminCount |
Select-Object SamAccountName,Enabled,PasswordNotRequired,PasswordLastSet,AdminCount,DistinguishedName
```

LDAP version:

```powershell
Get-ADUser -LDAPFilter "(userAccountControl:1.2.840.113556.1.4.803:=32)" `
    -Properties PasswordNotRequired |
Select-Object SamAccountName,Enabled,PasswordNotRequired,DistinguishedName
```

### Remediate

Remove the setting:

```powershell
Set-ADUser -Identity "<Username>" -PasswordNotRequired $false
```

For active accounts, set or rotate the password:

```powershell
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

Disable unused accounts:

```powershell
Disable-ADAccount -Identity "<Username>"
```

### Recommended Finding Text

```text
One or more accounts are configured so that a password is not required. This weakens account security and may allow blank-password conditions.
```

### Recommended Remediation Text

```text
Remove PasswordNotRequired from affected accounts. Disable unused accounts and set or rotate passwords for accounts that must remain active.
```

---

## These Accounts That Require Smart Card Authentication Have a Password

### What It Means

The account requires smart card authentication but still has password-derived credential material. Smart card required accounts are intended to use certificate-based logon, so a usable or crackable password can undermine the intended control.

Common account state:

```text
SmartcardLogonRequired = True
Password material still exists
```

### Why DSInternals Flags It

DSInternals flags this because smart-card-required accounts should not have a practical password-based access path, especially when used for privileged access.

### Validate

Find smart-card-required accounts:

```powershell
Get-ADUser -Filter 'SmartcardLogonRequired -eq $true' `
    -Properties SmartcardLogonRequired,PasswordLastSet,Enabled,adminCount |
Select-Object SamAccountName,Enabled,SmartcardLogonRequired,PasswordLastSet,AdminCount,DistinguishedName
```

Check a specific account:

```powershell
Get-ADUser -Identity "<Username>" -Properties SmartcardLogonRequired,PasswordLastSet,userAccountControl |
Select-Object SamAccountName,Enabled,SmartcardLogonRequired,PasswordLastSet,userAccountControl
```

### Remediate

Confirm smart card authentication is required:

```powershell
Set-ADUser -Identity "<Username>" -SmartcardLogonRequired $true
```

Randomize the password to a long unknown value:

```powershell
$RandomPassword = [System.Web.Security.Membership]::GeneratePassword(64,16)
$SecurePassword = ConvertTo-SecureString $RandomPassword -AsPlainText -Force
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword $SecurePassword
```

For privileged smart card accounts, also verify:

```text
Account is sensitive and cannot be delegated.
The account is not used as a service account.
The account does not have unnecessary SPNs.
Recovery and break-glass processes are documented.
```

### Recommended Finding Text

```text
One or more accounts require smart card authentication but still have password credential material. This may weaken the intended smart card-only authentication model.
```

### Recommended Remediation Text

```text
Verify smart card authentication is required, then randomize the account password to a long unknown value. Review privileged smart card accounts for delegation protection, service account misuse, SPNs, and recovery procedures.
```
