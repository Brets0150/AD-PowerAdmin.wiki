# AS-REP Roasting

## What It Is

AS-REP Roasting is an offline credential attack against Active Directory user accounts
that have Kerberos preauthentication disabled. The vulnerable setting is controlled by the
`DoesNotRequirePreAuth` flag (`ADS_UF_DONT_REQUIRE_PREAUTH`, bit `0x400000`) in the
`userAccountControl` attribute.

## How Kerberos Preauthentication Works

In a normal Kerberos authentication exchange:

1. The client sends an Authentication Service Request (AS-REQ) to a Domain Controller.
2. The AS-REQ includes an encrypted timestamp, proving the client possesses the
   account's password-derived key. This is Kerberos preauthentication.
3. The Domain Controller verifies the timestamp by decrypting it with the account's key.
4. Only after verification does the DC return an AS-REP containing a Ticket-Granting
   Ticket (TGT) encrypted with the account's key.

When preauthentication is disabled, step 2 is skipped. Any unauthenticated request for
an AS-REP is honored by the Domain Controller. The returned AS-REP contains a blob
encrypted with the target account's key. An attacker who captures this blob can attempt
offline brute-force or dictionary attacks against it without further interaction with
the domain.

## The Attack Chain

```
1. Attacker enumerates user accounts with DoesNotRequirePreAuth set. This requires
   read access to Active Directory (any domain account, or unauthenticated LDAP
   depending on environment configuration).
2. Attacker sends an unauthenticated AS-REQ for each vulnerable account.
3. The Domain Controller returns AS-REP blobs without verifying the requester.
4. Attacker runs the captured blobs through an offline cracking tool
   (Hashcat mode 18200, John the Ripper krb5asrep format).
5. If the account password is weak or common, it may be cracked in minutes to hours.
6. Attacker authenticates as the compromised account and escalates based on
   group membership, delegation, SPNs, local admin rights, or password reuse.
```

The attack requires no elevated privileges and no initial foothold on the domain.
It can work from an external attacker position if Kerberos (port 88) is reachable.

## Difference from Kerberoasting

| Attribute | AS-REP Roasting | Kerberoasting |
|---|---|---|
| Target attribute | DoesNotRequirePreAuth = true | ServicePrincipalName set |
| Requires domain account | No (can be unauthenticated) | Yes (any domain user) |
| Encrypted blob source | AS-REP | TGS-REP |
| Hashcat mode | 18200 | 13100 |
| Typical targets | Misconfigured user accounts | Service accounts with SPN |

## Why DoesNotRequirePreAuth Exists

Kerberos preauthentication was introduced in RFC 4120. Administrators may disable it for:

- Compatibility with older Kerberos implementations that predate preauthentication
  support. This is rare in modern environments.
- Some third-party authentication products that integrate with Kerberos via PAM or
  GSSAPI may require preauthentication to be disabled for specific service accounts.

In practice, legitimate use cases are narrow. Most accounts found with this flag set
were misconfigured by provisioning automation, legacy migration scripts, or
administrative error.

Note: Group Managed Service Accounts (gMSAs) use preauthentication with a
managed 240-character password by default. They cannot be AS-REP Roasted and
are the preferred replacement for any service account requiring this flag.

## Impact by Account Type

| Account Type | Severity |
|---|---|
| Enabled, privileged account (Domain Admins, etc.) | Critical |
| Enabled service account with SPN or AdminCount=1 | High |
| Enabled standard user account | Medium |
| Disabled account | Low |

A privileged account with preauthentication disabled represents a potential path to
complete domain compromise through offline cracking alone.

## Affected Fields in Active Directory

```
Attribute:   userAccountControl
Bit:         ADS_UF_DONT_REQUIRE_PREAUTH (0x400000)
PowerShell:  DoesNotRequirePreAuth (boolean property on ADUser objects)
```

Monitoring for changes to this attribute (Event ID 4738 -- User Account Changed,
and Event ID 5136 -- Directory Object Modified) can detect an attacker who enables
the flag, captures a hash, and then disables it to avoid detection.

## Event ID Monitoring

Enable Kerberos Service Ticket Operations auditing on Domain Controllers to monitor
for AS-REP Roasting activity.

**Primary event:**

```
Event ID:    4768
Description: A Kerberos authentication ticket was requested
Log:         Security log on Domain Controllers
```

**Suspicious indicators in Event ID 4768:**

- Pre-Authentication Type field is `0`, blank, or missing (preauthentication not used)
- High volume of 4768 events for one account from a single source IP
- AS-REP requests for multiple accounts in a short time window
- Requests from non-domain-joined or unusual hosts
- RC4 encryption where AES is expected (`TicketEncryptionType` = `0x17`)

Note: Accounts with preauthentication disabled will legitimately generate 4768
events with Pre-Auth Type 0 during normal use. Establishing a baseline for
expected accounts is necessary to distinguish noise from attack.

**Change-monitoring events:**

| Event ID | Purpose |
|---|---|
| 4738 | User account changed (covers userAccountControl modifications) |
| 5136 | Directory object modified (requires Directory Service Changes auditing) |

## Preventive Controls

1. **Re-enable preauthentication** on all accounts where it is not specifically
   required. This is the primary control.

2. **Reset passwords** for any account that had preauthentication disabled for an
   unknown duration. Previously captured AS-REP hashes remain valid for offline
   cracking even after the flag is re-enabled. A password reset invalidates them.

3. **Migrate service accounts to gMSAs.** Group Managed Service Accounts use a
   managed 240-character password and always require preauthentication. They cannot
   be AS-REP Roasted and eliminate the attack surface permanently.

4. **Apply Fine-Grained Password Policies (PSOs)** with a minimum password length
   of 20 or more characters for any account where preauthentication genuinely cannot
   be re-enabled. A long password substantially increases offline cracking time.

5. **Monitor Event ID 4768** on Domain Controllers. Even with all accounts protected,
   monitoring for Pre-Auth Type 0 events provides early warning of reconnaissance.

6. **Monitor Event IDs 4738 and 5136** for changes to `userAccountControl` that
   enable `DoesNotRequirePreAuth`, particularly on privileged and service accounts.

## References

- RFC 4120 -- The Kerberos Network Authentication Service (V5)
- MS-KILE -- Kerberos Protocol Extensions
- Hashcat mode 18200 (Kerberos 5, etype 23, AS-REP)
- MITRE ATT&CK T1558.004 -- Steal or Forge Kerberos Tickets: AS-REP Roasting
