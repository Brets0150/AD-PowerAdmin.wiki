# Active Directory Exchange Permission Escalation Vulnerability

## Summary

This vulnerability is commonly associated with **Exchange Windows Permissions**, **PrivExchange**, and legacy Exchange-created Active Directory permissions.

In vulnerable environments, Microsoft Exchange may grant Exchange-related security groups excessive permissions at the Active Directory domain root. The most important dangerous permission is:

```text
Exchange Windows Permissions -> WriteDACL -> Domain Root Object
```

If this permission exists, an attacker who can control or become a member of the `Exchange Windows Permissions` group may be able to modify the domain ACL, grant themselves replication permissions, perform a DCSync attack, and compromise the domain.

## Common Names

- Exchange Windows Permissions privilege escalation
- PrivExchange
- Exchange AD permission escalation
- Exchange-to-DCSync path
- Exchange domain root WriteDACL abuse

## Root Cause

Exchange integrates deeply with Active Directory and historically required broad permissions to manage mail-enabled users, groups, contacts, and Exchange attributes.

In some environments, Exchange setup granted powerful permissions to Exchange groups, especially at the domain root. The most dangerous condition is when `Exchange Windows Permissions` has `WriteDACL` over the domain object.

The domain root object usually looks like:

```text
DC=example,DC=com
```

With `WriteDACL`, an attacker can modify the access control list on the domain and grant themselves replication rights.

## Why This Is Dangerous

An attacker can abuse domain-level ACL control to grant an account the following DCSync-related rights:

```text
DS-Replication-Get-Changes
DS-Replication-Get-Changes-All
DS-Replication-Get-Changes-In-Filtered-Set
```

These rights allow an account to replicate password data from domain controllers, similar to how legitimate domain controllers replicate credentials.

Successful exploitation can result in:

- Domain-wide credential compromise
- Theft of privileged account hashes
- `krbtgt` compromise
- Golden Ticket capability
- Full Active Directory takeover
- Long-term persistence through hidden ACL changes

## High-Level Exploitation Paths

### Path 1: Direct ACL Abuse

```text
Low-privileged user
  -> gains control of Exchange Windows Permissions or related group
  -> abuses WriteDACL on the domain root
  -> grants DCSync rights to attacker-controlled account
  -> performs DCSync
  -> compromises the domain
```

### Path 2: PrivExchange / NTLM Relay

```text
Mailbox-enabled domain user
  -> coerces Exchange server authentication
  -> relays Exchange NTLM authentication to LDAP/LDAPS
  -> modifies domain ACL
  -> grants DCSync rights
  -> performs DCSync
  -> compromises the domain
```

This second path depends heavily on missing relay protections such as LDAP signing and LDAP channel binding.

## Exploitation Requirements

An attacker usually needs one or more of the following:

- Ability to modify or join `Exchange Windows Permissions`
- Control over a principal that can modify Exchange groups
- Control over an Exchange server computer account
- Exchange server with excessive AD permissions
- LDAP relay protections not enforced
- Mailbox-enabled domain user for PrivExchange-style abuse
- Exchange outbound traffic allowed to attacker-controlled systems

## Audit Procedure

### 1. Check Domain Root ACLs for Exchange Groups

```powershell
Import-Module ActiveDirectory

$Domain = Get-ADDomain
$DomainDN = $Domain.DistinguishedName
$DomainName = $Domain.NetBIOSName

$ExchangeGroups = @(
    "$DomainName\Exchange Windows Permissions",
    "$DomainName\Exchange Trusted Subsystem",
    "$DomainName\Organization Management",
    "$DomainName\Exchange Recipient Administrators"
)

$DangerousRights = @(
    "GenericAll",
    "WriteDacl",
    "WriteOwner",
    "GenericWrite",
    "ExtendedRight"
)

$Acl = Get-Acl "AD:\$DomainDN"

$Acl.Access |
    Where-Object {
        $ExchangeGroups -contains $_.IdentityReference.Value -and
        ($_.ActiveDirectoryRights.ToString() -match "GenericAll|WriteDacl|WriteOwner|GenericWrite|ExtendedRight")
    } |
    Select-Object IdentityReference, ActiveDirectoryRights, AccessControlType, ObjectType, IsInherited |
    Format-Table -AutoSize
```

### 2. Specifically Check for WriteDACL on the Domain Root

```powershell
Import-Module ActiveDirectory

$DomainDN = (Get-ADDomain).DistinguishedName
$Acl = Get-Acl "AD:\$DomainDN"

$Acl.Access |
    Where-Object {
        $_.IdentityReference -like "*Exchange Windows Permissions*" -and
        $_.ActiveDirectoryRights -match "WriteDacl"
    } |
    Format-List *
```

A vulnerable result may look like:

```text
IdentityReference: DOMAIN\Exchange Windows Permissions
ActiveDirectoryRights: WriteDacl
AccessControlType: Allow
Object: DC=domain,DC=local
```

### 3. Audit Existing DCSync Rights

```powershell
Import-Module ActiveDirectory

$DomainDN = (Get-ADDomain).DistinguishedName

$ReplicationRights = @{
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" = "DS-Replication-Get-Changes"
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" = "DS-Replication-Get-Changes-All"
    "89e95b76-444d-4c62-991a-0facbeda640c" = "DS-Replication-Get-Changes-In-Filtered-Set"
}

$Acl = Get-Acl "AD:\$DomainDN"

$Acl.Access |
    Where-Object {
        $ReplicationRights.ContainsKey($_.ObjectType.Guid)
    } |
    Select-Object `
        IdentityReference,
        ActiveDirectoryRights,
        AccessControlType,
        @{Name="ReplicationRight";Expression={$ReplicationRights[$_.ObjectType.Guid]}},
        IsInherited |
    Sort-Object IdentityReference |
    Format-Table -AutoSize
```

Expected principals usually include:

- Domain Controllers
- Enterprise Domain Controllers
- Administrators
- Domain Admins
- Enterprise Admins
- Approved directory synchronization service accounts

Suspicious principals include:

- Normal users
- Unapproved service accounts
- Exchange groups
- Unknown groups
- Recently created accounts

### 4. Audit Membership of Exchange Windows Permissions

```powershell
Import-Module ActiveDirectory

Get-ADGroupMember "Exchange Windows Permissions" -Recursive |
    Select-Object Name, SamAccountName, ObjectClass, DistinguishedName |
    Sort-Object ObjectClass, Name |
    Format-Table -AutoSize
```

Investigate any unexpected users, service accounts, or nested groups.

### 5. Audit Who Can Modify Exchange Windows Permissions

```powershell
Import-Module ActiveDirectory

$Group = Get-ADGroup "Exchange Windows Permissions"
$Acl = Get-Acl "AD:\$($Group.DistinguishedName)"

$Acl.Access |
    Where-Object {
        $_.ActiveDirectoryRights -match "GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty|Self"
    } |
    Select-Object IdentityReference, ActiveDirectoryRights, AccessControlType, ObjectType, IsInherited |
    Format-Table -AutoSize
```

Pay close attention to principals with:

- `GenericAll`
- `WriteDACL`
- `WriteOwner`
- `GenericWrite`
- `WriteProperty` on group membership

## AD Attack Path Audit

Look for attack paths involving:

- `WriteDacl`
- `GenericAll`
- `GenericWrite`
- `WriteOwner`
- `AddMember`
- `DCSync`

Important objects to review:

- `Exchange Windows Permissions`
- `Exchange Trusted Subsystem`
- `Organization Management`
- Domain object
- DCSync edges

Dangerous example path:

```text
User -> AddMember -> Exchange Windows Permissions -> WriteDacl -> Domain -> DCSync
```

## Detection and Monitoring

### Monitor Group Membership Changes

Monitor these groups:

- Exchange Windows Permissions
- Exchange Trusted Subsystem
- Organization Management
- Exchange Organization Administrators
- Exchange Recipient Administrators
- Domain Admins
- Enterprise Admins
- Administrators

Relevant event IDs:

| Event ID | Meaning |
|---:|---|
| 4728 | Member added to global security group |
| 4729 | Member removed from global security group |
| 4732 | Member added to local security group |
| 4733 | Member removed from local security group |
| 4756 | Member added to universal security group |
| 4757 | Member removed from universal security group |

### Monitor Domain ACL Changes

Relevant event IDs:

| Event ID | Meaning |
|---:|---|
| 5136 | Directory object modified |
| 5137 | Directory object created |
| 5139 | Directory object moved |
| 5141 | Directory object deleted |
| 4662 | Operation performed on an object |

Watch for ACL changes on:

```text
DC=domain,DC=local
CN=AdminSDHolder,CN=System,DC=domain,DC=local
CN=Exchange Windows Permissions,OU=Microsoft Exchange Security Groups,...
```

### Monitor for DCSync Behavior

Alert when replication activity occurs from systems that are not domain controllers.

Suspicious signs:

- DRSUAPI replication from workstations
- DRSUAPI replication from Exchange servers
- Replication from service account hosts
- Replication-related `4662` events from unexpected principals

## Mitigation

### 1. Patch Exchange and Rerun AD Preparation

Install supported Exchange cumulative updates and rerun Active Directory preparation.

Example:

```powershell
Setup.exe /PrepareAD /IAcceptExchangeServerLicenseTerms_DiagnosticDataOFF
```

For additional domains:

```powershell
Setup.exe /PrepareDomain /IAcceptExchangeServerLicenseTerms_DiagnosticDataOFF
```

Or:

```powershell
Setup.exe /PrepareAllDomains /IAcceptExchangeServerLicenseTerms_DiagnosticDataOFF
```

Use the exact license switch required by your Exchange version.

### 2. Remove Unnecessary WriteDACL Permissions

After patching and rerunning `/PrepareAD`, verify whether `Exchange Windows Permissions` still has `WriteDACL` on the domain root.

Recommended process:

1. Export the current domain root ACL.
2. Confirm Exchange version and CU level.
3. Confirm whether shared or split permissions are used.
4. Run Exchange `/PrepareAD` from a supported CU.
5. Re-audit the domain root ACL.
6. Remove only the specific dangerous ACE if it remains.
7. Validate Exchange recipient management workflows.
8. Monitor for reappearance.

Do not blindly remove all Exchange-related permissions.

### 3. Use Split Permissions Where Appropriate

Split permissions separate Exchange administration from Active Directory security-principal administration.

Use split permissions when the organization wants:

- Exchange admins to manage mail settings only
- AD admins to manage users, groups, and security principals
- Reduced blast radius from Exchange compromise
- Clear separation of identity administration duties

### 4. Enforce LDAP Signing and LDAP Channel Binding

Recommended GPO settings:

```text
Computer Configuration
  Windows Settings
    Security Settings
      Local Policies
        Security Options
```

Configure:

```text
Domain controller: LDAP server signing requirements = Require signing
Domain controller: LDAP server channel binding token requirements = Always
Network security: LDAP client signing requirements = Require signing
```

Test before broad rollout because legacy applications may break.

### 5. Restrict Exchange Server Outbound Traffic

Exchange servers should not generally initiate arbitrary connections to workstation networks.

Recommended controls:

- Block Exchange outbound traffic to user workstation VLANs.
- Allow only required traffic to domain controllers, DNS, mail flow systems, monitoring, and management hosts.
- Deny arbitrary outbound SMB, HTTP, LDAP, RPC, and high-port traffic to workstations unless explicitly required.

### 6. Restrict or Disable EWS Subscriptions If Not Needed

PrivExchange-style abuse involved Exchange Web Services behavior.

Example policy:

```powershell
New-ThrottlingPolicy -Name NoEWSSubscriptions -ThrottlingPolicyScope Organization -EWSMaxSubscriptions 0
```

Test before enforcing because this can affect Outlook, mobile clients, Skype for Business, monitoring, or business applications.

### 7. Harden NTLM

Recommended controls:

- Reduce NTLM usage where possible.
- Disable NTLM where feasible.
- Require SMB signing.
- Require LDAP signing.
- Require LDAP channel binding.
- Enable Extended Protection for Authentication where supported.
- Monitor NTLM authentication from Exchange servers.

## Remediation Validation Checklist

```text
[ ] Exchange is on a supported cumulative update.
[ ] Exchange /PrepareAD has been rerun from the patched CU.
[ ] /PrepareDomain or /PrepareAllDomains has been run where required.
[ ] Exchange Windows Permissions does not have direct WriteDACL on the domain root.
[ ] Exchange Trusted Subsystem does not have unnecessary GenericAll or WriteDACL on the domain root.
[ ] Organization Management does not have unnecessary domain-root control.
[ ] No unexpected users or groups are members of Exchange Windows Permissions.
[ ] No unexpected principals have DCSync rights.
[ ] LDAP signing is enforced or in staged rollout.
[ ] LDAP channel binding is enforced or in staged rollout.
[ ] Exchange outbound traffic to workstation networks is blocked or tightly restricted.
[ ] EWS subscriptions are disabled or restricted if not required.
[ ] Alerts exist for DCSync rights being added.
[ ] Alerts exist for changes to Exchange privileged groups.
[ ] AD attack path enumeration tools no longer show Exchange-to-domain escalation paths.
```

## Risk Rating

### Critical

Rate as **Critical** if:

```text
Exchange Windows Permissions has WriteDACL on the domain root
AND
Any non-tier-0 principal can become a member of that group
```

Or:

```text
PrivExchange-style relay prerequisites exist
AND
LDAP signing/channel binding are not enforced
AND
Exchange still has excessive AD rights
```

### High

Rate as **High** if:

```text
Exchange has dangerous domain-root permissions
BUT
No immediate low-privileged path to Exchange Windows Permissions is currently visible
```

### Medium

Rate as **Medium** if:

```text
Legacy Exchange groups still exist
BUT
Dangerous domain-root rights have been removed
AND
DCSync rights are clean
AND
relay protections are enforced
```

## Suggested AD PowerAdmin Audit Logic

Suggested finding name:

```text
Exchange Domain Root WriteDACL Escalation Path
```

Suggested audit checks:

1. Locate Exchange-related security groups.
2. Read the domain root ACL.
3. Detect `WriteDACL`, `GenericAll`, `WriteOwner`, `GenericWrite`, or dangerous `ExtendedRight` permissions granted to Exchange groups.
4. Check whether `Exchange Windows Permissions` has unexpected members.
5. Check who can modify `Exchange Windows Permissions` membership.
6. Check for DCSync rights assigned to unexpected principals.
7. Report LDAP signing and channel binding status if available.
8. Provide remediation guidance.

Suggested severity logic:

```text
If Exchange Windows Permissions has WriteDACL on domain root:
    Severity = Critical

If Exchange Windows Permissions has WriteDACL and has unexpected membership:
    Severity = Critical

If a low-privileged principal can modify Exchange Windows Permissions:
    Severity = Critical

If an unexpected principal has DCSync rights:
    Severity = Critical

If an Exchange-related group has GenericAll or WriteOwner on the domain root:
    Severity = Critical

If LDAP signing or channel binding are not enforced:
    Add relay-risk warning
```

## Short Mitigation Summary

```text
Patch Exchange.
Run Exchange Setup /PrepareAD and /PrepareDomain from the patched CU.
Remove unnecessary Exchange WriteDACL permissions from the domain root.
Use split permissions where appropriate.
Enforce LDAP signing and LDAP channel binding.
Restrict Exchange outbound traffic to workstation networks.
Audit DCSync rights.
Monitor Exchange privileged group membership.
Monitor domain root ACL changes.
```

## Key Takeaway

Exchange should not provide a path from a normal user, mailbox user, Exchange server, or Exchange administrator role to domain-wide replication rights.

The most important condition to audit is:

```text
Exchange Windows Permissions -> WriteDACL -> Domain Root Object
```

If that path exists, validate it immediately and remediate through supported Exchange updates, AD preparation, ACL cleanup, LDAP relay protections, and continuous monitoring.
