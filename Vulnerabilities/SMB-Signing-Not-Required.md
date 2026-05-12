# SMB Signing Not Required

**ATT&CK Technique:** T1557.001 -- Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay

---

## Summary

SMB signing is a Windows security control that digitally signs every SMB packet so the receiving
system can verify the message was not modified in transit. When signing is not required, an
attacker with a suitable network position may tamper with SMB traffic or relay NTLM authentication
to authenticate as the victim to other hosts.

The weakness is commonly reported as:

```
SMB Signing Not Required
Microsoft network client/server: Digitally sign communications (always) is not enabled
```

Two independent policy settings control this:

- **Client-side (outbound):** requires signing on all SMB connections this host initiates.
- **Server-side (inbound):** requires signing on all SMB connections other hosts make to this host.

Both must be enabled. Enabling only one side leaves a gap that vulnerability scanners will
continue to flag, and that attackers can still exploit.

---

## How SMB Relay Works

Without required signing an attacker positioned between two hosts can:

1. Capture an NTLM authentication exchange (commonly via LLMNR/NBT-NS poisoning or a rogue SMB
   listener).
2. Forward the captured authentication to a third host as if the victim initiated it.
3. Authenticate to the target as the victim without ever cracking the password.

SMB signing breaks this chain: the receiving host detects that the signed session no longer
matches the original signature and rejects the connection.

---

## Why Both Settings Are Required

| Setting | Direction | What It Protects |
|---|---|---|
| Microsoft network client: Digitally sign communications (always) | Outbound SMB connections | Protects connections this host initiates to file servers, DCs, admin shares |
| Microsoft network server: Digitally sign communications (always) | Inbound SMB connections | Protects connections other hosts make to shares hosted on this machine |

A common misconfiguration is enabling only the server-side policy. Vulnerability scanners
typically test the server-side -- they probe whether the scanned host requires signing for inbound
connections. Enabling only the client side does not satisfy the scanner and does not prevent an
attacker from relaying sessions to this host.

---

## Affected Scope

This is a **Computer Configuration** policy. It applies to computer accounts, not user accounts.
All domain-joined computers that participate in SMB communication are in scope:

- Domain Controllers (critical -- SYSVOL and NETLOGON are accessed over SMB)
- Member servers and file servers
- Print servers and administrative servers
- Workstations and VDI systems

---

## Registry Values

| Setting | Registry Path | Value Name | Type | Enforcing Value |
|---|---|---|---|---|
| SMB Client (outbound) | `HKLM\System\CurrentControlSet\Services\LanManWorkstation\Parameters` | `RequireSecuritySignature` | REG_DWORD | 1 |
| SMB Server (inbound) | `HKLM\System\CurrentControlSet\Services\LanManServer\Parameters` | `RequireSecuritySignature` | REG_DWORD | 1 |

A value of `1` requires signing. A value of `0` allows unsigned sessions.

---

## Compatibility Considerations

Requiring SMB signing may break access to systems that do not support it:

- Legacy NAS devices and storage appliances
- Older Samba servers (Samba 3.x and earlier)
- Unsupported third-party SMB implementations
- Guest SMB shares
- Legacy scanner, copier, or backup systems using SMB for file transfer

Do not silently exempt these systems. Place exceptions in a dedicated OU, document the risk,
assign a business owner, and set a remediation deadline.

---

## Rollout Guidance

Test before broad deployment. Recommended order:

1. Pilot OU with a small group of test workstations.
2. Domain Controllers OU -- confirm SYSVOL, NETLOGON, and GP processing remain healthy.
3. File and administrative servers.
4. General member servers.
5. Workstations and VDI.

After each phase, run `gpresult /r /scope computer` on representative machines and confirm
`RequireSecuritySignature` is set for both client and server.

---

## Detection

```powershell
# Verify client-side enforcement
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature

# Verify server-side enforcement
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature

# Verify registry directly
Get-ItemProperty 'HKLM:\System\CurrentControlSet\Services\LanManWorkstation\Parameters' |
    Select-Object RequireSecuritySignature
Get-ItemProperty 'HKLM:\System\CurrentControlSet\Services\LanManServer\Parameters' |
    Select-Object RequireSecuritySignature
```

Both `RequireSecuritySignature` values should return `True` (SMB cmdlets) or `1` (registry).

---

## References

- Microsoft Learn -- Overview of SMB signing: https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing
- Microsoft Learn -- Control SMB signing behavior: https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing
- MITRE ATT&CK T1557.001: https://attack.mitre.org/techniques/T1557/001/
