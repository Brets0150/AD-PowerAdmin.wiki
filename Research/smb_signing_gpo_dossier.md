# SMB Signing Group Policy Dossier

## Executive Summary

SMB signing is a Windows security control that digitally signs SMB traffic so the receiving system can verify that SMB messages were not modified in transit. When SMB signing is not required, an attacker with a suitable network position may be able to tamper with SMB traffic or abuse unsigned SMB sessions in relay-style attacks. The recommended remediation is to require SMB signing for both SMB clients and SMB servers through Group Policy.

This dossier focuses on remediating the common finding usually reported as:

```text
SMB Signing Not Required
Microsoft network client/server: Digitally sign communications (always) is not enabled
```

## Vulnerability / Misconfiguration Weakness

### Weakness Name

SMB signing is not required for SMB client and/or SMB server communications.

### Affected Technology

- Server Message Block (SMB)
- Windows file and print sharing
- Windows remote administration paths that rely on SMB
- Domain controller SMB services, including SYSVOL and NETLOGON access
- Member servers, file servers, administrative shares, and workstations hosting SMB shares

### Weak Configuration

A system is considered weakly configured when SMB signing is allowed or negotiated only when both sides agree, but is not required.

Common weak states include:

```text
Microsoft network client: Digitally sign communications (always) = Disabled or Not Configured
Microsoft network server: Digitally sign communications (always) = Disabled or Not Configured
```

The key issue is the word **always**. The policy settings that say **if server agrees** or **if client agrees** do not enforce signing. They only allow signing to be negotiated when supported by the other side.

## Why This Is a Security Problem

SMB is used extensively in Windows environments for file shares, administrative shares, Group Policy processing, software deployment, printer access, and many management operations. If SMB signing is not required, some SMB sessions may be established without cryptographic message integrity.

This can create the following risks:

- **Man-in-the-middle tampering:** An attacker positioned between two systems may attempt to modify SMB traffic in transit.
- **SMB relay exposure:** Unsigned SMB traffic can increase exposure to NTLM relay-style attack paths.
- **Credential abuse support:** SMB is frequently involved in lateral movement and administrative access paths.
- **Integrity loss:** The receiving system may not be able to reliably confirm that SMB messages were not altered in transit.
- **Vulnerability scanner findings:** Tools commonly flag systems where SMB signing is supported but not required.

Microsoft documentation describes SMB signing as a protection against man-in-the-middle modification of SMB packets and explains that SMB signing requirements can be configured independently for outbound client traffic and inbound server traffic.

## Business / Operational Impact

If left unremediated, this weakness may allow attackers with internal network access or a privileged network position to abuse SMB communication paths. In Active Directory environments, this is especially important because SMB is commonly used by domain-joined systems for domain operations, administrative shares, and access to domain controller resources.

Potential business impacts include:

- Increased risk of lateral movement
- Increased risk from NTLM relay attack paths
- Increased exposure of administrative SMB sessions
- Failed compliance or vulnerability scans
- Increased risk to domain controller and file server communications

## Recommended Remediation

Require SMB signing through Group Policy for both client-side and server-side SMB communications.

### Required GPO Settings

Configure the following settings to **Enabled**:

```text
Computer Configuration
 └─ Windows Settings
    └─ Security Settings
       └─ Local Policies
          └─ Security Options
             ├─ Microsoft network client: Digitally sign communications (always) = Enabled
             └─ Microsoft network server: Digitally sign communications (always) = Enabled
```

### What Each Setting Does

| Setting | Purpose | Direction |
|---|---|---|
| Microsoft network client: Digitally sign communications (always) | Requires the computer to use SMB signing when it connects to SMB servers | Outbound SMB connections |
| Microsoft network server: Digitally sign communications (always) | Requires SMB clients connecting to this computer to use SMB signing | Inbound SMB connections |

### Recommended GPO Name

```text
SEC - Require SMB Signing - Computers
```

### Applies To

This is a **Computer Configuration** policy and should be applied to computer accounts, not user accounts.

Recommended targets:

- Domain Controllers
- Member Servers
- File Servers
- Print Servers
- Administrative / management servers
- Workstations
- VDI systems

## Registry Values Controlled by Policy

The GPO settings map to the following registry values.

### SMB Client Requirement

```text
Path:  HKLM\System\CurrentControlSet\Services\LanManWorkstation\Parameters
Name:  RequireSecuritySignature
Type:  REG_DWORD
Value: 1
```

### SMB Server Requirement

```text
Path:  HKLM\System\CurrentControlSet\Services\LanManServer\Parameters
Name:  RequireSecuritySignature
Type:  REG_DWORD
Value: 1
```

A value of `1` requires SMB signing. A value of `0` does not require SMB signing.

## Implementation Steps Using Group Policy

### 1. Create a New GPO

Create a dedicated GPO such as:

```text
SEC - Require SMB Signing - Computers
```

Using a dedicated GPO keeps this control easy to audit, test, disable, delegate, and troubleshoot.

### 2. Edit the GPO

Open Group Policy Management Editor and browse to:

```text
Computer Configuration
 └─ Windows Settings
    └─ Security Settings
       └─ Local Policies
          └─ Security Options
```

Enable both of the following:

```text
Microsoft network client: Digitally sign communications (always)
Microsoft network server: Digitally sign communications (always)
```

### 3. Link the GPO

Recommended rollout order:

```text
1. Pilot OU / test systems
2. Domain Controllers OU
3. File servers and administrative servers
4. General member servers
5. Workstations and VDI systems
```

### 4. Configure Security Filtering

For broad deployment, use one of the following:

```text
Authenticated Users: Read + Apply Group Policy
```

or:

```text
Domain Computers: Read + Apply Group Policy
```

For pilot deployment, use a dedicated test group:

```text
SMB Signing Pilot Computers: Read + Apply Group Policy
```

### 5. Force Policy Update on Test Systems

```powershell
gpupdate /force
```

A reboot is not always required, but a reboot may be useful during testing to confirm clean policy application and service behavior.

## PowerShell Validation

### Check SMB Client Configuration

```powershell
Get-SmbClientConfiguration | Select-Object EnableSecuritySignature, RequireSecuritySignature
```

Expected result:

```text
RequireSecuritySignature : True
```

### Check SMB Server Configuration

```powershell
Get-SmbServerConfiguration | Select-Object EnableSecuritySignature, RequireSecuritySignature
```

Expected result:

```text
RequireSecuritySignature : True
```

### Check Registry Values Directly

```powershell
Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Services\LanManWorkstation\Parameters' |
    Select-Object RequireSecuritySignature

Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Services\LanManServer\Parameters' |
    Select-Object RequireSecuritySignature
```

Expected result:

```text
RequireSecuritySignature : 1
```

### Confirm Effective Group Policy

```powershell
gpresult /h C:\Temp\gpresult-smb-signing.html
Start-Process C:\Temp\gpresult-smb-signing.html
```

Review the applied Computer Configuration settings under:

```text
Windows Settings > Security Settings > Local Policies > Security Options
```

## PowerShell Remediation for Local Testing Only

The preferred enterprise remediation method is Group Policy. However, for local testing or temporary remediation on a single system, SMB signing can be required with PowerShell.

```powershell
Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
```

Then validate:

```powershell
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature
```

## Compatibility Considerations

Requiring SMB signing may break access to systems that do not support SMB signing. This is most likely to affect:

- Legacy NAS devices
- Older Samba servers
- Unsupported third-party SMB implementations
- Guest SMB shares
- Old appliances using SMB for file transfer
- Legacy scanner, copier, or backup systems

Do not silently exempt these systems without documenting the risk. If an exception is required, place affected systems in a dedicated exception OU and track them for replacement or configuration remediation.

## Performance Considerations

SMB signing adds integrity verification overhead. On modern Windows systems this is usually acceptable, but it should still be tested in high-throughput file server environments, backup networks, VDI profile storage, and other heavy SMB workloads.

Where performance is a concern, validate with representative workloads before full production rollout.

## Rollout Strategy

Recommended rollout plan:

```text
Phase 1 - Discovery
- Identify SMB servers, NAS systems, appliances, file servers, print servers, and legacy systems.
- Review vulnerability scanner findings for SMB signing not required.
- Identify systems that may not support SMB signing.

Phase 2 - Pilot
- Apply the GPO to a small group of test workstations and servers.
- Validate access to file shares, SYSVOL, NETLOGON, admin shares, print servers, and line-of-business systems.

Phase 3 - Domain Controllers
- Apply to Domain Controllers OU.
- Confirm SYSVOL and NETLOGON access.
- Confirm Group Policy processing remains healthy.

Phase 4 - Servers
- Apply to file servers, print servers, and administrative servers.
- Monitor application and user impact.

Phase 5 - Workstations
- Apply to workstation and VDI OUs.
- Monitor helpdesk tickets and SMB access failures.

Phase 6 - Exceptions and Cleanup
- Move incompatible systems to a temporary exception OU only when required.
- Document business owner, risk, compensating controls, and remediation deadline.
```

## Testing Checklist

After applying the GPO, confirm the following:

```text
[ ] GPO appears in gpresult for the target computer.
[ ] Client RequireSecuritySignature is True.
[ ] Server RequireSecuritySignature is True.
[ ] SYSVOL and NETLOGON are accessible from domain-joined workstations.
[ ] File shares remain accessible.
[ ] Admin shares such as C$ work for authorized administrators.
[ ] Print shares and scan-to-folder workflows are tested.
[ ] Vulnerability scanner no longer reports SMB signing not required.
[ ] Any exceptions are documented and time-bound.
```

## Common Troubleshooting Notes

### Scanner Still Reports SMB Signing Not Required

Verify that the server-side setting is enabled on the scanned host:

```powershell
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature
```

A common mistake is enabling only the client-side policy. Vulnerability scanners often test whether the scanned host requires signing for inbound SMB connections, which requires the server-side policy.

### Client Cannot Connect to a Share

Check whether the destination server supports SMB signing. If the server does not support signing and the client requires signing, the connection may fail.

### GPO Does Not Apply

Check:

```text
- Computer account is in the linked OU scope.
- Security filtering includes the target computer.
- WMI filtering is not excluding the target.
- The GPO is enabled.
- Computer Configuration portion of the GPO is enabled.
- No higher-precedence GPO is overwriting the setting.
```

Useful commands:

```powershell
gpupdate /force
gpresult /r /scope computer
gpresult /h C:\Temp\gpresult.html
```

## Recommended Final State

```text
Microsoft network client: Digitally sign communications (always) = Enabled
Microsoft network server: Digitally sign communications (always) = Enabled
```

Registry state:

```text
HKLM\System\CurrentControlSet\Services\LanManWorkstation\Parameters\RequireSecuritySignature = 1
HKLM\System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature = 1
```

PowerShell state:

```text
Get-SmbClientConfiguration.RequireSecuritySignature = True
Get-SmbServerConfiguration.RequireSecuritySignature = True
```

## Suggested Best-Practice GPO Metadata

```powershell
@{
    Id          = 'RequireSmbSigning'
    Name        = 'Require SMB Signing'
    AppliesTo   = 'Computer accounts; recommended for domain controllers, member servers, file servers, print servers, administrative servers, workstations, and VDI systems'
    Description = 'Requires SMB packet signing for client and server SMB communication to reduce relay, tampering, and man-in-the-middle risk.'
    Category    = 'SMB Security Hardening'
    Severity    = 'High'
    GpoPath     = 'Computer Configuration\Windows Settings\Security Settings\Local Policies\Security Options'
    Settings    = @(
        @{
            DisplayName = 'Microsoft network client: Digitally sign communications (always)'
            RegistryKey = 'HKLM\System\CurrentControlSet\Services\LanManWorkstation\Parameters'
            ValueName   = 'RequireSecuritySignature'
            Type        = 'REG_DWORD'
            Value       = 1
        },
        @{
            DisplayName = 'Microsoft network server: Digitally sign communications (always)'
            RegistryKey = 'HKLM\System\CurrentControlSet\Services\LanManServer\Parameters'
            ValueName   = 'RequireSecuritySignature'
            Type        = 'REG_DWORD'
            Value       = 1
        }
    )
    Validation = @(
        'Get-SmbClientConfiguration | Select-Object RequireSecuritySignature',
        'Get-SmbServerConfiguration | Select-Object RequireSecuritySignature'
    )
    CompatibilityWarning = 'May break legacy NAS devices, old Samba servers, unsupported third-party SMB implementations, guest SMB shares, and older appliances that do not support SMB signing.'
}
```

## References

- Microsoft Learn - Overview of Server Message Block signing: https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/overview-server-message-block-signing
- Microsoft Learn - Control SMB signing behavior: https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing
- Microsoft Learn - SMB security hardening: https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- Microsoft Learn - SMB signing overview: https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview
- Microsoft Learn - Microsoft network client: Digitally sign communications (always): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-client-digitally-sign-communications-always
- Microsoft Learn - Microsoft network server: Digitally sign communications (always): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always
