# LAN Manager Hash Storage

**ATT&CK Technique:** T1003.002 -- OS Credential Dumping: Security Account Manager

---

## Summary

LAN Manager (LM) authentication is a legacy Windows credential mechanism introduced with IBM
OS/2 in the 1980s. Windows has supported it for backward compatibility with pre-NT clients since
the earliest versions of Windows NT. When LM hashing is not explicitly disabled, Windows stores
an LM hash alongside the NTLM hash for every user account. These LM hashes are stored in the
Security Account Manager (SAM) database and in Active Directory.

LM hashes are weak by design and trivially crackable with modern hardware. Retaining them in the
credential store provides attackers a reliable path to recovering plaintext passwords and
compromising additional accounts through pass-the-hash.

---

## How LM Hashes Work

1. The password is padded or truncated to exactly 14 characters (using null bytes for padding).
2. The 14-character string is split into two independent 7-character halves.
3. Each half is used as a DES key to encrypt the fixed ASCII string `KGS!@#$%`.
4. The two 8-byte ciphertext blocks are concatenated to form the 16-byte LM hash.

This construction has three critical weaknesses:

**Weakness 1 -- Split key space.** Because the 14-character password is attacked as two
independent 7-character halves, the effective brute-force search space is 2 x (charset^7) rather
than charset^14. For uppercase alphanumeric passwords, this reduces the search space from roughly
10^26 to roughly 2 x 10^13 -- more than 10 trillion times faster.

**Weakness 2 -- Case insensitivity.** The password is converted to uppercase before hashing. The
entire lowercase character space is eliminated, further reducing the search space.

**Weakness 3 -- Padding tells attackers the password length.** If the second 7-character half
produces the DES encryption of `KGS!@#$%` using a null-padded key, it is a known constant.
Attackers can identify passwords of 7 characters or fewer immediately, then focus only on the
first half.

---

## Why This Matters in Active Directory

### Credential Dumping

Tools such as Mimikatz, Impacket secretsdump, and CrackMapExec retrieve LM hashes from:

- The local SAM database on domain-joined machines.
- The NTDS.dit database on domain controllers (when extracted via VSS or DCSync).
- LSASS memory (if Windows Credential Guard is not enforced).

A successful SAM or NTDS.dit dump returns both the LM hash and the NTLM hash for every account.
If LM hashes are stored, attackers have a second, faster path to recovering the plaintext password
even when the NTLM hash cannot be cracked directly.

### Pass-the-Hash

LM authentication (used by pre-Vista clients) accepts the LM hash directly as the credential.
An attacker who has obtained an LM hash can authenticate as that user to any service that still
accepts LM authentication, without ever knowing the plaintext password.

### Rainbow Tables

Precomputed rainbow tables covering the full 7-character uppercase alphanumeric space are publicly
available. The LM hash of any password whose halves fit within that space can be reversed in
seconds from a table lookup, regardless of password complexity.

---

## Affected Configuration

The registry value and Group Policy setting that control LM hash storage:

| Item | Value |
|---|---|
| Policy name | Network security: Do not store LAN Manager hash value on next password change |
| Registry path | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` |
| Value name | `NoLMHash` |
| Value type | DWORD |
| Enforced value | `1` (do not store LM hashes) |
| Default (legacy) | `0` (store LM hashes) |

Modern Windows versions (Vista and later) no longer use LM authentication by default, but many
environments still store LM hashes due to this policy not being explicitly enforced.

---

## Mitigations

### 1. Disable LM Hash Storage via Group Policy (Primary)

Set `NoLMHash = 1` through Group Policy to prevent Windows from storing LM hashes at next
password change. This is the primary mitigation and is implemented by the AD-PowerAdmin
Best Practices GPO Deployer:

```
Module: AD-PowerAdmin_GPOBestPracticesDeployer
Function: Set-BestPracticeDisableLMHashStorage
```

**Important:** This setting prevents new LM hashes from being stored. Existing LM hashes in the
SAM database or NTDS.dit are not removed until each affected user changes their password. After
deploying the GPO, issue a domain-wide forced password reset to eliminate all stored LM hashes.

### 2. Disable LM Authentication (Defense in Depth)

Configure the `LmCompatibilityLevel` policy to at least level 3 (refuse LM authentication):

- Policy: Network security: LAN Manager authentication level
- Setting: Send NTLMv2 response only. Refuse LM and NTLM.
- Registry: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel = 5`

This prevents LM-based pass-the-hash even if LM hashes remain cached.

### 3. Force a Domain-Wide Password Reset

After deploying `NoLMHash`, force all user accounts to change their password at next logon to
flush residual LM hashes:

```powershell
Get-ADUser -Filter * -Properties PasswordNeverExpires |
    Where-Object { $_.Enabled -eq $true } |
    Set-ADUser -ChangePasswordAtLogon $true
```

### 4. Enable Windows Credential Guard

Credential Guard isolates LSASS in a Hyper-V protected container, preventing user-mode processes
from reading credential material directly from memory. This does not prevent SAM or NTDS.dit
extraction but eliminates LSASS memory dumps as a vector.

---

## Detection

| Event | Source | What to Look For |
|---|---|---|
| NTDS.dit extraction | DC Security log | Event 4662 (directory service access) with `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (replication) for non-DC accounts |
| SAM dump via VSS | Windows event log | VSS shadow copy creation (Event 8224) followed by file access to `\Windows\System32\config\SAM` |
| LSASS access | Sysmon Event 10 | `lsass.exe` as TargetImage; unexpected callers such as `cmd.exe`, `powershell.exe`, or unknown processes |

---

## References

- CIS Microsoft Windows Server Benchmark -- Section 2.3.11 (Network Security)
- Microsoft Security Baseline -- Disable LM Hash Storage
- MITRE ATT&CK T1003.002: OS Credential Dumping: Security Account Manager
- Microsoft KB2793313: LAN Manager hashes no longer stored in Active Directory
