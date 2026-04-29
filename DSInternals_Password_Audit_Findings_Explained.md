# DSInternals Password Audit Findings Explained

This page explains selected findings produced by the DSInternals password audit functionality used by the AD Power Admin auditing framework.

The goal of this document is to translate DSInternals findings into practical Active Directory security concepts, explain why each finding matters, and describe how administrators can validate and remediate the issue.

> **Note:** Many DSInternals password audit findings require access to replicated password data through DSInternals. Standard Active Directory cmdlets such as `Get-ADUser` do not expose password hashes or cleartext-equivalent password material. PowerShell examples in this document are intended to help validate related account configuration, policy state, and remediation steps.

---

## Passwords of These Accounts Are Stored Using Reversible Encryption

### Summary

This finding identifies accounts whose passwords are stored using reversible encryption.

Reversible encryption means the password is stored in a form that can potentially be recovered back into plaintext or plaintext-equivalent material. This is significantly weaker than normal one-way password hashing and should generally not be used for standard user, service, or administrative accounts.

### What This Means

Active Directory supports a setting called:

```text
Store password using reversible encryption
```

This setting may exist on a user account or be required by domain password policy. It is usually only needed for legacy authentication scenarios, such as older CHAP-based systems or applications that require access to the original password.

### Why DSInternals Flags This

DSInternals flags these accounts because reversible password storage creates unnecessary credential exposure risk.

The finding generally indicates:

```text
The account has reversible password encryption enabled or has reversible password material present.
```

This should be treated as a high-risk condition, especially for privileged accounts, service accounts, VPN users, and accounts with access to sensitive systems.

### Why This Matters

If an attacker gains sufficient access to domain credential material, accounts with reversible encryption may expose passwords in a much more dangerous way than normal password hashes.

Potential risks include:

```text
Plaintext credential recovery
Credential reuse attacks
Privilege escalation
Lateral movement
Compromise of externally exposed services
```

### Common Causes

```text
Legacy application requirements
CHAP or digest authentication requirements
Misconfigured domain password policy
Per-account setting enabled accidentally
Old accounts migrated from legacy environments
```

### How to Validate the Finding

Check the account setting:

```powershell
Get-ADUser -Identity "<Username>" -Properties AllowReversiblePasswordEncryption,userAccountControl |
Select-Object SamAccountName,Enabled,AllowReversiblePasswordEncryption,userAccountControl
```

Find all users where reversible encryption is enabled:

```powershell
Get-ADUser -Filter 'AllowReversiblePasswordEncryption -eq $true' -Properties AllowReversiblePasswordEncryption |
Select-Object SamAccountName,Enabled,AllowReversiblePasswordEncryption,DistinguishedName
```

Check the domain password policy:

```powershell
Get-ADDefaultDomainPasswordPolicy |
Select-Object ComplexityEnabled,ReversibleEncryptionEnabled,MinPasswordLength,MaxPasswordAge
```

Expected secure state:

```text
ReversibleEncryptionEnabled : False
AllowReversiblePasswordEncryption : False
```

### Remediation

Disable reversible encryption on affected accounts:

```powershell
Set-ADUser -Identity "<Username>" -AllowReversiblePasswordEncryption $false
```

Ensure the domain password policy does not require reversible encryption:

```powershell
Set-ADDefaultDomainPasswordPolicy -ReversibleEncryptionEnabled $false
```

Then rotate the affected account passwords. Disabling the setting alone may not remove existing reversible password material until the password is changed.

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts, coordinate password rotation with application owners.

### Recommended Finding Description

```text
One or more Active Directory accounts have passwords stored using reversible encryption. This weakens credential protection and may allow password recovery if domain credential material is compromised.
```

### Recommended Remediation Text

```text
Disable reversible password encryption at both the account and domain policy level unless there is a documented legacy requirement. Rotate affected account passwords after disabling the setting and re-run the DSInternals audit to confirm remediation.
```

---

## LM Hashes of Passwords Are Present

### Summary

This finding identifies accounts where a legacy LAN Manager, or LM, password hash is present in Active Directory.

LM hashes are an outdated and weak password storage format. They are significantly easier to crack than modern NT password hashes and should not be stored in Active Directory.

A DSInternals password audit may report this as:

```text
LM hashes of passwords of these accounts are present
```

This means DSInternals found one or more accounts where the LM hash value exists in the replicated password data being audited.

### What Is an LM Hash?

An LM hash is an old Windows password hash format originally used for legacy LAN Manager compatibility.

LM hashes are weak because they have several design problems:

```text
Passwords are converted to uppercase.
Passwords are split into two 7-character chunks.
Each chunk can be cracked separately.
Password complexity is significantly reduced.
```

For example, these passwords are treated the same by LM hashing:

```text
Password123
PASSWORD123
pAsSwOrD123
```

Because LM hashes are much weaker than NT hashes, they should not exist in modern Active Directory environments.

### Why DSInternals Flags This

DSInternals flags accounts with LM hashes because the presence of an LM hash means the account has a legacy password representation stored in AD.

The finding generally indicates:

```text
The account has an LM hash stored in Active Directory.
```

This does not necessarily mean the password is currently weak by normal complexity rules. Instead, it means the password has been stored in a weak legacy hash format that is easier to attack if an attacker obtains domain password data.

### Why This Matters

If an attacker obtains password hash material from Active Directory, LM hashes are much easier to crack than NT hashes.

This can increase the risk of:

```text
Password cracking
Credential reuse
Privilege escalation
Lateral movement
Compromise of service or administrative accounts
```

The presence of LM hashes is especially concerning for:

```text
Administrative accounts
Service accounts
Accounts with remote access
Accounts with access to sensitive systems
Accounts with reused passwords
```

### Common Causes

LM hashes may be present because:

```text
The domain previously allowed LM hash storage.
The NoLMHash policy was disabled or not configured.
The account password has not been changed since LM hash storage was disabled.
The environment contains older systems or legacy compatibility settings.
A very old domain or migrated domain retained historical password data.
```

The important detail is that disabling LM hash storage does not automatically remove existing LM hashes from all accounts. The LM hash is removed when the user changes their password after the policy is enabled.

### Policy That Controls LM Hash Storage

The relevant Group Policy setting is:

```text
Computer Configuration
  → Windows Settings
    → Security Settings
      → Local Policies
        → Security Options
          → Network security: Do not store LAN Manager hash value on next password change
```

Recommended setting:

```text
Enabled
```

This setting is backed by the registry value:

```text
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\NoLMHash
```

Recommended value:

```text
NoLMHash = 1
```

### How to Validate the Finding

DSInternals is the best way to validate this finding because normal Active Directory PowerShell cmdlets do not expose password hashes.

Example DSInternals-style review workflow:

```powershell
# Example only - adjust to your framework's existing DSInternals collection method.
$Accounts = Get-ADReplAccount -All -Domain "<domain.local>" -Server "<DomainController>"
$Report = $Accounts | Test-PasswordQuality
$Report.LMHash
```

Standard `Get-ADUser` checks will not show the LM hash itself.

### How to Check the Domain Policy

Check the local registry value:

```powershell
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "NoLMHash" -ErrorAction SilentlyContinue |
Select-Object NoLMHash
```

Expected result:

```text
NoLMHash : 1
```

Check via security policy export:

```powershell
secedit /export /cfg "$env:TEMP\SecurityPolicy.cfg"
Select-String -Path "$env:TEMP\SecurityPolicy.cfg" -Pattern "NoLMHash"
```

Expected result:

```text
NoLMHash = 1
```

### Remediation

Enable the following policy through Group Policy:

```text
Network security: Do not store LAN Manager hash value on next password change = Enabled
```

Then rotate or expire passwords for affected accounts.

For normal user accounts:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts:

```text
1. Identify the service owner.
2. Schedule a maintenance window.
3. Change the service account password.
4. Update dependent services, scheduled tasks, IIS app pools, scripts, or applications.
5. Restart and validate affected services.
6. Re-run the DSInternals password audit.
```

### Recommended Finding Description

```text
LM password hashes were found for one or more Active Directory accounts. LM hashes are a legacy and weak password hash format that can be cracked significantly faster than NT hashes.
```

### Recommended Remediation Text

```text
Enable the Group Policy setting "Network security: Do not store LAN Manager hash value on next password change" and rotate or expire passwords for affected accounts so existing LM hashes are removed. Re-run the DSInternals password audit to confirm remediation.
```

---

## These Accounts Have No Password Set

### Summary

This finding identifies accounts that have an empty password or no password set.

This is a critical condition because the account may be usable without knowing any secret value, depending on domain policy, account configuration, and authentication path.

### What This Means

An account with no password has a blank password value. In modern Active Directory environments, this should not be allowed for normal enabled users.

### Why DSInternals Flags This

DSInternals can inspect replicated password data and identify accounts where the password hash indicates an empty password.

The finding generally indicates:

```text
The account password is blank or absent in the replicated credential data.
```

### Why This Matters

Accounts with no password create obvious authentication risk.

Potential impacts include:

```text
Unauthorized login
Lateral movement
Service compromise
Privilege escalation if the account has elevated access
Bypass of expected password policy controls
```

This is especially severe if the account is enabled, privileged, remotely accessible, or used by a service.

### Common Causes

```text
Legacy account creation process
Password policy misconfiguration
Accounts created with password not required
Migration artifacts
Testing accounts left behind
Disabled accounts that were never cleaned up
```

### How to Validate the Finding

Check whether the account is enabled and whether `PasswordNotRequired` is set:

```powershell
Get-ADUser -Identity "<Username>" -Properties Enabled,PasswordNotRequired,PasswordLastSet,userAccountControl |
Select-Object SamAccountName,Enabled,PasswordNotRequired,PasswordLastSet,userAccountControl
```

Find accounts that are configured as not requiring a password:

```powershell
Get-ADUser -Filter 'PasswordNotRequired -eq $true' -Properties PasswordNotRequired,Enabled,PasswordLastSet |
Select-Object SamAccountName,Enabled,PasswordNotRequired,PasswordLastSet,DistinguishedName
```

> **Important:** `PasswordNotRequired = True` does not always prove the current password is blank. DSInternals is needed to validate the actual blank password condition.

### Remediation

For enabled accounts, set a strong password immediately or disable the account pending review.

Disable the account if it is not needed:

```powershell
Disable-ADAccount -Identity "<Username>"
```

Set a new password:

```powershell
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

Ensure the account requires a password:

```powershell
Set-ADUser -Identity "<Username>" -PasswordNotRequired $false
```

Require password change at next logon for normal user accounts:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

### Recommended Finding Description

```text
One or more Active Directory accounts appear to have no password set. Enabled accounts with blank passwords may allow unauthorized authentication and should be remediated immediately.
```

### Recommended Remediation Text

```text
Disable unnecessary accounts, remove the PasswordNotRequired setting, and set a strong password for any account that must remain active. Re-run the DSInternals audit to confirm that no blank-password accounts remain.
```

---

## Passwords of These Accounts Have Been Found in the Dictionary

### Summary

This finding identifies accounts whose passwords match entries in a password dictionary used by the audit.

This means the password is likely common, weak, reused, leaked, predictable, or otherwise easy to guess or crack.

### What This Means

DSInternals can compare account password hashes against a supplied dictionary or weak password list. If a password matches the dictionary, the account is reported.

The dictionary may include:

```text
Common passwords
Organization-specific terms
Seasonal passwords
Known breached passwords
Keyboard patterns
Company names or variants
Default passwords
```

### Why DSInternals Flags This

DSInternals flags these accounts because dictionary-matched passwords are likely to be guessed or cracked quickly during password spraying, offline cracking, or credential stuffing attacks.

The finding generally indicates:

```text
The account password matches one of the weak or known password values in the audit dictionary.
```

### Why This Matters

Weak dictionary passwords increase the likelihood of account compromise.

Risks include:

```text
Password spraying success
Credential stuffing
Offline hash cracking
VPN or OWA compromise
Privilege escalation if the account has elevated rights
Domain-wide compromise if reused by administrators or services
```

### Common Causes

```text
Weak password policy
No banned password list
Predictable password reset process
Seasonal password habits
Helpdesk-generated default passwords
Service accounts with old static passwords
Users reusing breached passwords
```

### How to Validate the Finding

DSInternals is required to confirm the password matched the dictionary because standard AD cmdlets cannot reveal or compare password hashes directly.

Administrator review should focus on account risk:

```powershell
Get-ADUser -Identity "<Username>" -Properties Enabled,PasswordLastSet,PasswordNeverExpires,memberOf,adminCount |
Select-Object SamAccountName,Enabled,PasswordLastSet,PasswordNeverExpires,AdminCount,DistinguishedName
```

For multiple identified users, evaluate whether they are privileged, service accounts, stale accounts, or interactive users.

### Remediation

Force password changes for normal users:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For higher-risk accounts, reset the password immediately:

```powershell
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

For service accounts, coordinate rotation with application owners.

Recommended long-term controls:

```text
Implement a banned password list.
Block organization-specific weak terms.
Increase minimum password length.
Use MFA for remote and privileged access.
Monitor password spray attempts.
Review helpdesk password reset procedures.
Prefer managed service accounts where possible.
```

### Recommended Finding Description

```text
One or more account passwords matched the audit dictionary. Dictionary-matched passwords are weak, predictable, or known-compromised values that are more likely to be guessed or cracked.
```

### Recommended Remediation Text

```text
Require affected users to change their passwords and prioritize privileged, service, and remote-access accounts. Implement banned password controls and re-run the DSInternals audit with an updated dictionary to confirm remediation.
```

---

## These Groups of Accounts Have the Same Passwords

### Summary

This finding identifies groups of accounts that share the same password.

DSInternals detects this by comparing password hashes across accounts. If multiple accounts have identical password hashes, they are likely using the same password.

### What This Means

Password reuse means compromise of one account may lead to compromise of other accounts with the same password.

This is especially dangerous when passwords are reused between:

```text
Standard user accounts and admin accounts
Service accounts and admin accounts
Multiple service accounts
Test accounts and production accounts
Local or domain administrative accounts
```

### Why DSInternals Flags This

DSInternals flags identical password groups because shared password hashes indicate password reuse.

The finding generally indicates:

```text
Two or more accounts have the same password hash.
```

DSInternals does not need to know the plaintext password to identify reuse; identical hashes are enough to group accounts together.

### Why This Matters

Password reuse increases blast radius.

Potential impacts include:

```text
Compromise of multiple accounts from one credential
Privilege escalation from low-privileged to high-privileged accounts
Service account compromise
Lateral movement
Difficulty determining true account ownership and usage
```

### Common Causes

```text
Shared default passwords
Helpdesk password reset patterns
Service accounts created with the same password
Administrative convenience
Test accounts cloned from templates
Legacy scripts or applications using shared credentials
```

### How to Validate the Finding

DSInternals is required to identify identical password hashes.

Use AD PowerShell to review each affected account's purpose and risk:

```powershell
Get-ADUser -Identity "<Username>" -Properties Enabled,PasswordLastSet,PasswordNeverExpires,ServicePrincipalName,adminCount,memberOf |
Select-Object SamAccountName,Enabled,PasswordLastSet,PasswordNeverExpires,ServicePrincipalName,AdminCount,DistinguishedName
```

For computer or service-like accounts, also check SPNs:

```powershell
Get-ADUser -LDAPFilter "(servicePrincipalName=*)" -Properties ServicePrincipalName,PasswordLastSet,PasswordNeverExpires |
Select-Object SamAccountName,ServicePrincipalName,PasswordLastSet,PasswordNeverExpires
```

### Remediation

Each affected account should receive a unique password.

For normal user accounts:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For administrative accounts, rotate immediately and review where the credentials were used.

For service accounts:

```text
1. Identify all services, tasks, app pools, scripts, and applications using the account.
2. Schedule a maintenance window.
3. Assign a unique password per service account.
4. Update dependent systems.
5. Validate service functionality.
6. Re-run DSInternals to confirm the duplicate hash group is gone.
```

Consider converting eligible services to group Managed Service Accounts:

```text
gMSA accounts reduce manual password management and prevent shared static passwords.
```

### Recommended Finding Description

```text
Multiple Active Directory accounts were found using the same password. Password reuse increases the impact of credential compromise and may allow attackers to move from one account to another using the same secret.
```

### Recommended Remediation Text

```text
Assign unique passwords to each affected account. Prioritize privileged and service accounts, review where shared credentials may have been used, and consider managed service accounts for services where possible.
```

---

## These Computer Accounts Have Default Passwords

### Summary

This finding identifies computer accounts that appear to have default or predictable passwords.

In Active Directory, computer accounts have passwords just like user accounts. These passwords are normally long, random, and automatically rotated by the computer. A computer account with a default password is abnormal and risky.

### What This Means

A default computer account password commonly means the computer account was created but the machine never properly joined the domain, or the account password was set to a known default value.

### Why DSInternals Flags This

DSInternals flags these accounts because it can test whether a computer account uses a known default password pattern.

The finding generally indicates:

```text
The computer account password appears to match a default or predictable value.
```

### Why This Matters

Computer accounts can authenticate to Active Directory and may have access to domain resources. If a computer account password is predictable, an attacker may be able to impersonate that computer account.

Potential risks include:

```text
Computer account impersonation
Resource access as the computer account
Abuse of delegated rights assigned to the computer account
Kerberos-based attack paths
Confusion during incident response and asset tracking
```

### Common Causes

```text
Pre-staged computer accounts that were never used
Failed or incomplete domain joins
Legacy imaging workflows
Manual computer account creation
Stale computer objects
Reused build processes
```

### How to Validate the Finding

Review the computer object:

```powershell
Get-ADComputer -Identity "<ComputerName>" -Properties Enabled,PasswordLastSet,LastLogonDate,OperatingSystem,ServicePrincipalName |
Select-Object Name,Enabled,PasswordLastSet,LastLogonDate,OperatingSystem,DistinguishedName
```

Find stale computer accounts:

```powershell
$Cutoff = (Get-Date).AddDays(-90)
Get-ADComputer -Filter * -Properties PasswordLastSet,LastLogonDate,Enabled |
Where-Object {
    $_.Enabled -eq $true -and
    ($_.LastLogonDate -lt $Cutoff -or -not $_.LastLogonDate)
} |
Select-Object Name,Enabled,PasswordLastSet,LastLogonDate,DistinguishedName
```

### Remediation

If the computer account is stale or unused, disable it first and delete it after a review period:

```powershell
Disable-ADAccount -Identity "<ComputerName>$"
```

If the computer still exists and is valid, rejoin the machine to the domain or reset the secure channel.

From the affected computer, test and repair the secure channel:

```powershell
Test-ComputerSecureChannel -Verbose
Test-ComputerSecureChannel -Repair -Credential (Get-Credential)
```

Or reset the computer account and rejoin the domain if needed:

```powershell
Reset-ADServiceAccountPassword
```

> **Note:** `Reset-ADServiceAccountPassword` is for managed service accounts, not normal computer accounts. For normal computer accounts, use secure channel repair, `Reset-ComputerMachinePassword`, or rejoin the machine to the domain.

Normal computer password reset from the member computer:

```powershell
Reset-ComputerMachinePassword -Server "<DomainController>" -Credential (Get-Credential)
```

### Recommended Finding Description

```text
One or more computer accounts appear to have default or predictable passwords. Computer account passwords should normally be random and automatically rotated by the domain-joined system.
```

### Recommended Remediation Text

```text
Review each affected computer account to determine whether it is active, stale, or pre-staged. Disable and remove unused objects. For valid systems, repair the secure channel, reset the computer account password, or rejoin the system to the domain.
```

---

## Kerberos AES Keys Are Missing From These Accounts

### Summary

This finding identifies accounts that do not have Kerberos AES keys available.

Modern Kerberos should use AES encryption where possible. Missing AES keys can indicate that the account password has not been changed since AES support became available, or that the account is restricted to older encryption types.

### What This Means

Kerberos keys are derived from the account password. AES keys are generated when the account password is set or changed in an environment that supports AES.

If AES keys are missing, the account may fall back to weaker encryption types such as RC4.

### Why DSInternals Flags This

DSInternals flags these accounts because missing AES keys indicate weaker Kerberos cryptographic posture.

The finding generally indicates:

```text
The account does not have AES Kerberos keys in its replicated credential material.
```

### Why This Matters

Accounts without AES keys may rely on older encryption methods. This can increase risk in Kerberos attack scenarios, especially when combined with service accounts, weak passwords, or Kerberoasting exposure.

Potential risks include:

```text
Use of weaker Kerberos encryption
Increased offline cracking risk
Legacy compatibility masking weak configurations
Reduced alignment with modern domain security baselines
```

### Common Causes

```text
Account password has not been changed in many years
Domain upgraded from older Windows versions
Service accounts with very old passwords
msDS-SupportedEncryptionTypes excludes AES
Legacy systems requiring RC4 or DES
```

### How to Validate the Finding

Check password age and supported encryption types:

```powershell
Get-ADUser -Identity "<Username>" -Properties PasswordLastSet,msDS-SupportedEncryptionTypes,ServicePrincipalName |
Select-Object SamAccountName,PasswordLastSet,msDS-SupportedEncryptionTypes,ServicePrincipalName
```

For computer accounts:

```powershell
Get-ADComputer -Identity "<ComputerName>" -Properties PasswordLastSet,msDS-SupportedEncryptionTypes,OperatingSystem |
Select-Object Name,PasswordLastSet,msDS-SupportedEncryptionTypes,OperatingSystem
```

Find accounts with explicitly configured encryption type values:

```powershell
Get-ADObject -LDAPFilter "(msDS-SupportedEncryptionTypes=*)" -Properties msDS-SupportedEncryptionTypes |
Select-Object Name,ObjectClass,msDS-SupportedEncryptionTypes,DistinguishedName
```

### Remediation

Rotate the account password so AES keys are generated.

For normal users:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts, coordinate rotation with application owners.

Ensure the account is not restricted to legacy encryption types. If appropriate, clear or update `msDS-SupportedEncryptionTypes` based on domain standards.

Example to clear the explicit value and allow default behavior:

```powershell
Set-ADUser -Identity "<Username>" -Clear msDS-SupportedEncryptionTypes
```

For service accounts requiring explicit AES support, configure values according to the organization's Kerberos encryption standard.

### Recommended Finding Description

```text
One or more accounts are missing Kerberos AES keys. These accounts may rely on older Kerberos encryption types, often because their passwords have not been changed since AES support was introduced or because legacy encryption settings are configured.
```

### Recommended Remediation Text

```text
Rotate affected account passwords and review msDS-SupportedEncryptionTypes. Remove unnecessary legacy encryption restrictions and confirm AES keys are generated after password rotation.
```

---

## Kerberos Pre-Authentication Is Not Required for These Accounts

### Summary

This finding identifies accounts where Kerberos pre-authentication is disabled.

Accounts without Kerberos pre-authentication are susceptible to AS-REP roasting, where an attacker can request Kerberos authentication data for the account and attempt to crack it offline.

### What This Means

Kerberos pre-authentication normally requires the client to prove knowledge of the password before the domain controller returns certain authentication data.

When pre-authentication is disabled, an attacker can request an AS-REP response for the account without first knowing the password.

### Why DSInternals Flags This

DSInternals flags these accounts because the setting creates an offline password cracking opportunity.

The finding generally indicates:

```text
DoesNotRequirePreAuth = True
```

or the `DONT_REQ_PREAUTH` bit is set in `userAccountControl`.

### Why This Matters

An attacker can request AS-REP data for the account and crack it offline. If the password is weak, reused, or privileged, this can lead to account compromise and escalation.

Potential risks include:

```text
AS-REP roasting
Offline password cracking
Privilege escalation
Credential reuse
Domain compromise if privileged accounts are affected
```

### Common Causes

```text
Legacy application compatibility
Manual misconfiguration
Old accounts migrated from previous environments
Service accounts configured incorrectly
Testing or troubleshooting changes never reverted
```

### How to Validate the Finding

Find accounts that do not require Kerberos pre-authentication:

```powershell
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties DoesNotRequirePreAuth,Enabled,PasswordLastSet,ServicePrincipalName,adminCount |
Select-Object SamAccountName,Enabled,DoesNotRequirePreAuth,PasswordLastSet,ServicePrincipalName,AdminCount,DistinguishedName
```

LDAP version:

```powershell
Get-ADUser -LDAPFilter "(userAccountControl:1.2.840.113556.1.4.803:=4194304)" -Properties DoesNotRequirePreAuth |
Select-Object SamAccountName,Enabled,DoesNotRequirePreAuth,DistinguishedName
```

### Remediation

Enable Kerberos pre-authentication:

```powershell
Set-ADAccountControl -Identity "<Username>" -DoesNotRequirePreAuth $false
```

For high-risk accounts, also rotate the password:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts, coordinate password rotation and application testing.

### Recommended Finding Description

```text
One or more accounts do not require Kerberos pre-authentication. These accounts are susceptible to AS-REP roasting, which allows attackers to obtain crackable authentication material without knowing the account password.
```

### Recommended Remediation Text

```text
Enable Kerberos pre-authentication for affected accounts by disabling the DoesNotRequirePreAuth setting. Rotate passwords for high-risk, privileged, or service accounts and re-run the audit to confirm remediation.
```

---

## Only DES Encryption Is Allowed to Be Used With These Accounts

### Summary

This finding identifies accounts restricted to DES encryption for Kerberos.

DES is obsolete and weak. Accounts should not be limited to DES-only Kerberos encryption in modern Active Directory environments.

### What This Means

The account has a setting that allows only DES encryption types for Kerberos authentication.

In Active Directory Users and Computers, this is commonly represented as:

```text
Use Kerberos DES encryption types for this account
```

### Why DSInternals Flags This

DSInternals flags these accounts because DES-only Kerberos encryption creates weak cryptographic exposure.

The finding generally indicates:

```text
USE_DES_KEY_ONLY is set on the account.
```

### Why This Matters

DES is considered insecure and should not be used except for extremely rare legacy requirements.

Risks include:

```text
Weak Kerberos encryption
Increased offline cracking feasibility
Legacy configuration exposure
Noncompliance with modern security baselines
```

### Common Causes

```text
Legacy UNIX, Java, or appliance integrations
Old application compatibility requirements
Settings migrated from older domains
Manual troubleshooting changes
Service accounts not reviewed after application upgrades
```

### How to Validate the Finding

Check the account:

```powershell
Get-ADUser -Identity "<Username>" -Properties UseDESKeyOnly,msDS-SupportedEncryptionTypes,userAccountControl |
Select-Object SamAccountName,Enabled,UseDESKeyOnly,msDS-SupportedEncryptionTypes,userAccountControl
```

Find all users with DES-only enabled:

```powershell
Get-ADUser -Filter 'UseDESKeyOnly -eq $true' -Properties UseDESKeyOnly,msDS-SupportedEncryptionTypes |
Select-Object SamAccountName,Enabled,UseDESKeyOnly,msDS-SupportedEncryptionTypes,DistinguishedName
```

LDAP version:

```powershell
Get-ADObject -LDAPFilter "(userAccountControl:1.2.840.113556.1.4.803:=2097152)" -Properties userAccountControl,msDS-SupportedEncryptionTypes |
Select-Object Name,ObjectClass,userAccountControl,msDS-SupportedEncryptionTypes,DistinguishedName
```

### Remediation

Disable DES-only usage:

```powershell
Set-ADAccountControl -Identity "<Username>" -UseDESKeyOnly $false
```

Rotate the account password to generate modern Kerberos keys:

```powershell
Set-ADUser -Identity "<Username>" -ChangePasswordAtLogon $true
```

For service accounts, rotate during a maintenance window and confirm the application supports AES.

### Recommended Finding Description

```text
One or more accounts are configured to use only DES encryption for Kerberos. DES is obsolete and should not be used in modern Active Directory environments.
```

### Recommended Remediation Text

```text
Disable the DES-only setting, verify the application or service supports modern Kerberos encryption, and rotate the account password so modern keys can be generated. Re-run the audit to confirm remediation.
```

---

## These Accounts Are Susceptible to the Kerberoasting Attack

### Summary

This finding identifies accounts that are susceptible to Kerberoasting.

Kerberoasting targets accounts with Service Principal Names, or SPNs. An attacker can request a Kerberos service ticket for the SPN and attempt to crack the service account password offline.

### What This Means

An account with an SPN is treated as a service account by Kerberos. Any authenticated domain user can usually request a service ticket for that SPN.

If the service account has a weak or old password, the ticket may be cracked offline to recover the password.

### Why DSInternals Flags This

DSInternals flags accounts as Kerberoast-susceptible when they have properties that make offline Kerberos service ticket cracking relevant.

The finding generally indicates:

```text
The account has one or more Service Principal Names and may use crackable Kerberos service tickets.
```

The risk is higher when the account also has:

```text
Weak password
Old password
Password never expires
Privileged group membership
RC4 or legacy encryption enabled
High-value service access
```

### Why This Matters

Kerberoasting is commonly used in Active Directory attacks because it does not require administrative rights to request service tickets.

Potential impacts include:

```text
Offline cracking of service account passwords
Compromise of privileged service accounts
Lateral movement
Access to databases, applications, or file shares
Domain escalation if the service account is overprivileged
```

### Common Causes

```text
Service accounts with SPNs and weak passwords
Service accounts with passwords that never expire
Overprivileged service accounts
RC4 fallback or lack of AES enforcement
Legacy applications using normal user accounts as service accounts
```

### How to Validate the Finding

Find user accounts with SPNs:

```powershell
Get-ADUser -LDAPFilter "(servicePrincipalName=*)" -Properties ServicePrincipalName,PasswordLastSet,PasswordNeverExpires,adminCount,memberOf,msDS-SupportedEncryptionTypes |
Select-Object SamAccountName,Enabled,ServicePrincipalName,PasswordLastSet,PasswordNeverExpires,AdminCount,msDS-SupportedEncryptionTypes,DistinguishedName
```

Review privileged service accounts:

```powershell
Get-ADUser -LDAPFilter "(&(servicePrincipalName=*)(adminCount=1))" -Properties ServicePrincipalName,adminCount,PasswordLastSet,PasswordNeverExpires |
Select-Object SamAccountName,ServicePrincipalName,AdminCount,PasswordLastSet,PasswordNeverExpires,DistinguishedName
```

### Remediation

Recommended actions:

```text
Use long, random service account passwords.
Rotate old service account passwords.
Remove unnecessary SPNs.
Remove unnecessary privileged group memberships.
Prefer group Managed Service Accounts where possible.
Ensure AES Kerberos support is available.
Avoid using Domain Admin or other privileged accounts as service accounts.
```

Remove an unnecessary SPN:

```powershell
Set-ADUser -Identity "<Username>" -ServicePrincipalNames @{Remove="<SPN/value>"}
```

Rotate a service account password during a maintenance window:

```powershell
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

Consider gMSA for supported services:

```text
gMSA accounts automatically manage strong passwords and reduce Kerberoasting risk from weak static passwords.
```

### Recommended Finding Description

```text
One or more accounts have Service Principal Names and are susceptible to Kerberoasting. Service tickets for these accounts may be requested by authenticated users and cracked offline if the service account password is weak or old.
```

### Recommended Remediation Text

```text
Review each SPN-bearing account, remove unnecessary SPNs, rotate weak or old service account passwords, remove excessive privileges, and migrate eligible services to group Managed Service Accounts where possible.
```

---

## These Administrative Accounts Are Allowed to Be Delegated to a Service

### Summary

This finding identifies administrative or formerly administrative accounts that are not explicitly protected from Kerberos delegation.

In practical terms, this usually means the account has:

```text
adminCount = 1
```

but does not have:

```text
Account is sensitive and cannot be delegated
```

enabled.

This does not necessarily mean the account itself is configured to perform delegation. Instead, it means the account is allowed to be delegated by another service if that service is trusted for delegation.

### What Is Delegation?

Delegation is a Kerberos feature in Active Directory that allows one service to access another service on behalf of a user.

A common example is:

```text
User → Web Application → SQL Server
```

The user authenticates to the web application. The web application then needs to access SQL Server using the user's identity instead of only its own service account identity.

Delegation allows that second step to happen. This is commonly referred to as solving the Kerberos double-hop problem.

### When Is Delegation Used?

Delegation may be used when a front-end service needs to access a back-end service while preserving the original user identity.

Common examples include:

```text
Web application → SQL Server
Web application → File share
IIS application → Backend API
SharePoint → SQL Server
SQL Server → Linked SQL Server
Remote access gateway → Internal service
```

Delegation is not always malicious or misconfigured. It is a legitimate enterprise feature. The security concern is when privileged users can be delegated, especially through systems or services that may be over-permissioned or vulnerable.

### Is Delegation Enabled by Default?

Delegation has two sides:

```text
1. Whether a service or computer is trusted to perform delegation.
2. Whether a user account is allowed to be delegated.
```

Service accounts and computer accounts generally must be explicitly configured to perform delegation.

However, normal user accounts are not automatically protected from being delegated. To block delegation for a sensitive account, the following setting must be enabled:

```text
Account is sensitive and cannot be delegated
```

In PowerShell, this is represented by:

```powershell
AccountNotDelegated = True
```

This setting applies the `NOT_DELEGATED` flag to the account's `userAccountControl` attribute.

### Why DSInternals Flags This

DSInternals flags administrative accounts that are allowed to be delegated because privileged credentials should not be reusable by delegation-enabled services.

The finding generally indicates this condition:

```text
adminCount = 1
AccountNotDelegated = False
```

or, stated another way:

```text
The account appears to be administrative or formerly administrative,
but it is not marked as sensitive and cannot be delegated.
```

The `adminCount = 1` attribute is commonly associated with accounts that are members of protected administrative groups, or accounts that were previously members of those groups.

Examples of protected or privileged groups may include:

```text
Domain Admins
Enterprise Admins
Schema Admins
Administrators
Account Operators
Backup Operators
Server Operators
Print Operators
```

Because `adminCount` can remain set after an account is removed from privileged groups, this finding may include both currently privileged and formerly privileged accounts.

### Why This Matters

If a privileged account is allowed to be delegated and that account authenticates to a service trusted for delegation, the service may be able to use that user's identity to access other resources.

A risky scenario looks like this:

```text
1. WEB01 is trusted for delegation.
2. A Domain Admin account is not marked as sensitive and cannot be delegated.
3. The Domain Admin authenticates to WEB01.
4. If WEB01 is compromised, an attacker may be able to abuse delegated authentication.
```

Administrative accounts should generally be protected from delegation unless there is a specific and well-understood operational requirement.

### How to Validate the Finding

Check whether the account has `adminCount = 1` and whether delegation protection is enabled.

```powershell
Get-ADUser -Identity "<Username>" -Properties adminCount,userAccountControl,AccountNotDelegated,memberOf |
Select-Object SamAccountName,Enabled,AdminCount,AccountNotDelegated,DistinguishedName
```

A vulnerable or non-compliant account may appear as:

```text
AdminCount          : 1
AccountNotDelegated : False
```

### How to Find All Affected Accounts

```powershell
Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=1048576)))" `
    -Properties adminCount,userAccountControl,AccountNotDelegated |
Select-Object SamAccountName,Enabled,AdminCount,AccountNotDelegated,DistinguishedName
```

This searches for user accounts where:

```text
adminCount = 1
NOT_DELEGATED flag is missing
```

### Remediation

For confirmed administrative accounts, enable:

```text
Account is sensitive and cannot be delegated
```

PowerShell remediation:

```powershell
Set-ADAccountControl -Identity "<Username>" -AccountNotDelegated $true
```

After remediation, verify:

```powershell
Get-ADUser -Identity "<Username>" -Properties AccountNotDelegated |
Select-Object SamAccountName,AccountNotDelegated
```

Expected result:

```text
AccountNotDelegated : True
```

### Important Notes

This finding should be reviewed carefully before bulk remediation.

Recommended review steps:

```text
1. Confirm whether the account is currently privileged.
2. Determine whether adminCount=1 is current or stale.
3. Enable AccountNotDelegated for real administrative accounts.
4. Review stale adminCount=1 accounts separately.
5. Avoid using administrative accounts as service accounts.
6. Review systems and services configured for unconstrained or constrained delegation.
```

Do not assume every `adminCount = 1` account is currently privileged. Some accounts may retain this value after being removed from protected groups.

### Recommended Finding Description

```text
Administrative or formerly administrative accounts were found that are not marked as sensitive and cannot be delegated. These accounts may be vulnerable to credential delegation abuse if they authenticate to services trusted for Kerberos delegation.
```

### Recommended Remediation Text

```text
Review each listed account to confirm whether it is currently privileged. For administrative accounts, enable "Account is sensitive and cannot be delegated" or use Set-ADAccountControl with -AccountNotDelegated $true. Investigate stale adminCount=1 accounts separately and review delegation-enabled services within the domain.
```

---

## Passwords of These Accounts Will Never Expire

### Summary

This finding identifies accounts configured so their passwords never expire.

This is not always automatically vulnerable, but it increases risk when used for normal users, privileged users, and service accounts with weak or old passwords.

### What This Means

The account has the `PasswordNeverExpires` setting enabled.

This means normal domain password expiration rules do not apply to the account.

### Why DSInternals Flags This

DSInternals flags these accounts because non-expiring passwords are more likely to remain unchanged for long periods, increasing the impact of password reuse, weak passwords, leaked credentials, or offline cracking.

The finding generally indicates:

```text
PasswordNeverExpires = True
```

### Why This Matters

Non-expiring passwords increase credential lifetime.

Potential risks include:

```text
Old credentials remain valid indefinitely
Service account passwords may become stale and weak
Compromised credentials remain usable longer
Password reuse may persist for years
Kerberoasting impact is increased for SPN-bearing service accounts
```

### Common Causes

```text
Service accounts configured for operational convenience
Executive or shared accounts exempted from policy
Legacy applications that cannot tolerate password rotation
Privileged accounts excluded from expiration
Break-glass accounts without compensating controls
```

### How to Validate the Finding

Find all users with passwords that never expire:

```powershell
Get-ADUser -Filter 'PasswordNeverExpires -eq $true' -Properties PasswordNeverExpires,PasswordLastSet,Enabled,ServicePrincipalName,adminCount |
Select-Object SamAccountName,Enabled,PasswordNeverExpires,PasswordLastSet,ServicePrincipalName,AdminCount,DistinguishedName
```

Review high-risk accounts first:

```powershell
Get-ADUser -LDAPFilter "(&(userAccountControl:1.2.840.113556.1.4.803:=65536)(|(adminCount=1)(servicePrincipalName=*)))" `
    -Properties PasswordNeverExpires,PasswordLastSet,ServicePrincipalName,adminCount |
Select-Object SamAccountName,PasswordLastSet,ServicePrincipalName,AdminCount,DistinguishedName
```

### Remediation

For normal users, disable password-never-expires:

```powershell
Set-ADUser -Identity "<Username>" -PasswordNeverExpires $false
```

For service accounts, do not blindly change the setting without an operational plan. Instead:

```text
1. Identify the application owner.
2. Determine where the credential is used.
3. Rotate the password during a maintenance window.
4. Update dependent services and scheduled tasks.
5. Consider migration to a gMSA.
6. Document exceptions where non-expiring passwords remain required.
```

### Recommended Finding Description

```text
One or more accounts are configured with passwords that never expire. Non-expiring passwords increase credential lifetime and can increase the impact of weak, reused, or compromised passwords.
```

### Recommended Remediation Text

```text
Disable PasswordNeverExpires for normal user and administrative accounts where possible. For service accounts, rotate passwords through a controlled process and consider migration to group Managed Service Accounts.
```

---

## These Accounts Are Not Required to Have a Password

### Summary

This finding identifies accounts that are configured so a password is not required.

This does not always mean the account currently has a blank password, but it means the account is allowed to exist without one.

### What This Means

The account has the `PasswordNotRequired` setting enabled.

This setting is represented by a bit in the `userAccountControl` attribute.

### Why DSInternals Flags This

DSInternals flags these accounts because they are configured in a way that weakens password enforcement.

The finding generally indicates:

```text
PasswordNotRequired = True
```

This should be reviewed even if the account currently has a password.

### Why This Matters

Password-not-required accounts can support insecure or unexpected authentication states.

Risks include:

```text
Blank password exposure
Weak account provisioning controls
Legacy misconfiguration
Unexpected bypass of password requirements
Increased risk if the account is enabled or privileged
```

### Common Causes

```text
Legacy account provisioning
Testing accounts
Migration artifacts
Application compatibility assumptions
Administrative mistakes
Disabled accounts that were never remediated
```

### How to Validate the Finding

Find accounts where a password is not required:

```powershell
Get-ADUser -Filter 'PasswordNotRequired -eq $true' -Properties PasswordNotRequired,Enabled,PasswordLastSet,adminCount |
Select-Object SamAccountName,Enabled,PasswordNotRequired,PasswordLastSet,AdminCount,DistinguishedName
```

LDAP version:

```powershell
Get-ADUser -LDAPFilter "(userAccountControl:1.2.840.113556.1.4.803:=32)" -Properties PasswordNotRequired |
Select-Object SamAccountName,Enabled,PasswordNotRequired,DistinguishedName
```

### Remediation

Disable the password-not-required setting:

```powershell
Set-ADUser -Identity "<Username>" -PasswordNotRequired $false
```

If the account is enabled, set or rotate the password:

```powershell
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

Disable accounts that are no longer needed:

```powershell
Disable-ADAccount -Identity "<Username>"
```

### Recommended Finding Description

```text
One or more accounts are configured so that a password is not required. This weakens account security and may allow blank-password conditions or unsafe account provisioning.
```

### Recommended Remediation Text

```text
Remove the PasswordNotRequired setting from affected accounts. Disable unused accounts and set or rotate passwords for accounts that must remain active.
```

---

## These Accounts That Require Smart Card Authentication Have a Password

### Summary

This finding identifies accounts that require smart card authentication but still have password credential material present.

Smart card required accounts are intended to authenticate using certificate-based smart card logon. If the account still has a usable password, that password may represent an unexpected fallback or attack path.

### What This Means

The account has:

```text
SmartcardLogonRequired = True
```

but DSInternals still detects password material for the account.

### Why DSInternals Flags This

DSInternals flags this because smart-card-required accounts should not rely on normal password authentication as a practical access path.

The finding generally indicates:

```text
The account requires smart card authentication, but password-derived secrets still exist.
```

### Why This Matters

Smart card requirements are often used for privileged or high-security accounts. If password material remains usable or has not been properly randomized, attackers may target the password instead of the smart card.

Potential risks include:

```text
Bypass of intended smart card-only access model
Offline cracking of old password material
Password reuse exposure
Unexpected fallback authentication paths
Increased risk for privileged accounts
```

### Common Causes

```text
Smart card requirement enabled after the account already had a password
Password not randomized after enabling smart card requirement
Legacy operational processes
Misunderstanding that smart card required automatically removes password risk
Privileged accounts migrated into smart card enforcement
```

### How to Validate the Finding

Find smart-card-required accounts:

```powershell
Get-ADUser -Filter 'SmartcardLogonRequired -eq $true' -Properties SmartcardLogonRequired,PasswordLastSet,Enabled,adminCount |
Select-Object SamAccountName,Enabled,SmartcardLogonRequired,PasswordLastSet,AdminCount,DistinguishedName
```

Check a specific account:

```powershell
Get-ADUser -Identity "<Username>" -Properties SmartcardLogonRequired,PasswordLastSet,userAccountControl |
Select-Object SamAccountName,Enabled,SmartcardLogonRequired,PasswordLastSet,userAccountControl
```

### Remediation

Confirm the account truly requires smart card authentication:

```powershell
Set-ADUser -Identity "<Username>" -SmartcardLogonRequired $true
```

Then randomize the account password to a long unknown value so the password is not a practical authentication path.

Example approach:

```powershell
$RandomPassword = [System.Web.Security.Membership]::GeneratePassword(64,16)
$SecurePassword = ConvertTo-SecureString $RandomPassword -AsPlainText -Force
Set-ADAccountPassword -Identity "<Username>" -Reset -NewPassword $SecurePassword
```

If `System.Web.Security.Membership` is unavailable, use an organization-approved random password generator.

For privileged smart card accounts, also verify:

```text
Account is sensitive and cannot be delegated
Password does not expire policy is justified or avoided
The account is not used by services
The account is not configured with SPNs
Recovery and break-glass procedures are documented
```

### Recommended Finding Description

```text
One or more accounts require smart card authentication but still have password credential material present. This may weaken the intended smart card-only authentication model if the password remains usable or crackable.
```

### Recommended Remediation Text

```text
Verify that smart card authentication is required, then randomize the account password to a long unknown value. Review privileged smart card accounts for delegation protection, service account misuse, SPNs, and documented access recovery procedures.
```
