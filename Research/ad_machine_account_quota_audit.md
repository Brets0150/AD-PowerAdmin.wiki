# Active Directory Machine Account Quota Vulnerability

## Summary

**Machine Account Quota (MAQ)** is an Active Directory domain setting that controls how many computer accounts a normal authenticated user can create in the domain.

The setting is stored in the domain attribute:

```text
ms-DS-MachineAccountQuota
```

By default, many AD domains allow regular domain users to create up to:

```text
10 computer accounts
```

This is risky because a computer account is a real Active Directory security principal. It has a password, Kerberos identity, group membership, and can be used in attack chains.

---

## Why This Matters

A low-privileged domain user may be able to create a computer account without administrator approval.

An attacker can abuse this to:

- Create an attacker-controlled machine account.
- Use that account in Kerberos-based attacks.
- Abuse Resource-Based Constrained Delegation if other permissions exist.
- Take advantage of excessive permissions granted to `Domain Computers`.
- Hide persistence using a fake computer object.
- Chain the machine account with NTLM relay or weak AD ACLs.

MAQ is usually not a full compromise by itself. It is dangerous because it enables other attacks.

---

## Common Attack Chain

```text
Low-privileged domain user
        ↓
Creates a new computer account
        ↓
Controls the computer account password
        ↓
Uses the account in delegation, relay, or ACL abuse
        ↓
Attempts privilege escalation or lateral movement
```

---

## What To Audit

### 1. Check the Current Machine Account Quota

Run from a domain-joined system with the Active Directory PowerShell module:

```powershell
Get-ADDomain | Select-Object DistinguishedName, ms-DS-MachineAccountQuota
```

Expected hardened value:

```text
0
```

Risky/default value:

```text
10
```

Any value above `0` should be reviewed.

---

### 2. Find Computer Accounts Created by Normal Users

Computer accounts created through MAQ may contain the `ms-DS-CreatorSID` attribute.

```powershell
Get-ADComputer -LDAPFilter '(ms-DS-CreatorSID=*)' -Properties ms-DS-CreatorSID,whenCreated,LastLogonDate |
    Sort-Object whenCreated -Descending |
    Select-Object Name,SamAccountName,Enabled,whenCreated,LastLogonDate,ms-DS-CreatorSID
```

Review any returned systems carefully.

---

### 3. Review Suspicious Computer Accounts

Look for:

- Names that do not match naming standards.
- Recently created computer accounts.
- Disabled or unused computer accounts.
- Computer accounts with no recent logon.
- Computer accounts in unusual OUs.
- Computer accounts created by non-admin users.
- Unexpected SPNs.
- Unexpected group memberships.
- Delegation settings.
- Permissions on sensitive systems.

---

### 4. Check for Resource-Based Constrained Delegation

Look for computer accounts with the following attribute populated:

```text
msDS-AllowedToActOnBehalfOfOtherIdentity
```

PowerShell:

```powershell
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -Properties msDS-AllowedToActOnBehalfOfOtherIdentity |
    Select-Object Name,SamAccountName,msDS-AllowedToActOnBehalfOfOtherIdentity
```

Any result should be investigated.

---

### 5. Review Permissions Granted to Domain Computers

Check whether the group below has unnecessary access to file shares, systems, GPOs, or AD objects:

```text
Domain Computers
```

Be especially cautious if `Domain Computers` has:

- Local administrator access.
- Write permissions.
- Access to sensitive shares.
- Rights over AD objects.
- Rights over GPOs.
- Rights to services or automation systems.

---

## Recommended Remediation

Set Machine Account Quota to zero:

```powershell
Set-ADDomain -Identity (Get-ADDomain).DistinguishedName -Replace @{'ms-DS-MachineAccountQuota'='0'}
```

Verify the change:

```powershell
Get-ADDomain | Select-Object DistinguishedName, ms-DS-MachineAccountQuota
```

Expected result:

```text
ms-DS-MachineAccountQuota : 0
```

---

## Important Notes

Setting MAQ to `0` does not prevent administrators from joining machines to the domain.

It only prevents ordinary authenticated users from creating computer accounts through the default quota.

If users, help desk staff, deployment tools, or imaging systems need to join computers to the domain, delegate that permission explicitly to the correct group or service account.

---

## Audit Checklist

```text
[ ] Check current ms-DS-MachineAccountQuota value
[ ] Confirm whether the value is greater than 0
[ ] Identify computer accounts with ms-DS-CreatorSID
[ ] Review who created those computer accounts
[ ] Check whether the names match asset standards
[ ] Check whether the systems are active and legitimate
[ ] Review computer account OU placement
[ ] Review SPNs on suspicious computer accounts
[ ] Review delegation settings
[ ] Check for msDS-AllowedToActOnBehalfOfOtherIdentity
[ ] Review permissions granted to Domain Computers
[ ] Set ms-DS-MachineAccountQuota to 0
[ ] Delegate computer join rights only to approved groups
[ ] Monitor future computer account creation events
```

---

## Suggested Monitoring

Monitor for new computer account creation events.

Useful Windows Security Event IDs:

```text
4741 - A computer account was created
4742 - A computer account was changed
4743 - A computer account was deleted
```

Investigate computer accounts created by unexpected users.

---

## Risk Rating

Recommended internal rating:

```text
Medium to High
```

Severity depends on the environment.

Higher risk if:

- Normal users can create computer accounts.
- Domain Computers has excessive permissions.
- LDAP signing/channel binding is weak.
- NTLM relay protections are missing.
- Computer object ACLs are poorly controlled.
- Delegation settings are not monitored.
