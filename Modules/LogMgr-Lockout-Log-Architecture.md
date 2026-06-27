# LogMgr -- Lockout Log Architecture Help

## What It Does

`Show-LockoutLogArchitecture` displays an ASCII diagram and plain-language explanation of how Windows distributes account lockout log data across multiple systems. It is accessible from the **Event Log Manager** submenu as **Lockout Log Architecture**.

The help page covers four topics:

1. **Overview** -- why lockout data is split across systems and what event 4740 tells you versus what it does not.
2. **Diagram** -- a visual flow showing the calling computer, the authentication target (logon host), and the domain controller, with arrows illustrating where each event is written.
3. **What each system logs** -- per-role breakdown of event 4740 (DC), event 4625 (logon target), and what the calling computer records (typically nothing).
4. **Troubleshooting approach** -- five sequential steps for correlating a lockout event on the DC to the failed logon source on the originating system.

## Why It Was Built

Account lockout troubleshooting is one of the most common and misunderstood tasks in Active Directory administration. Administrators frequently search only the domain controller for lockout data and conclude there is no further information when the DC log shows only the locked account name and a caller computer name. The root cause -- the application, service, or user session that is repeatedly submitting the wrong credential -- lives on a different machine entirely.

This confusion is compounded by the fact that:

- Event 4740 on the DC names the **Caller Computer** -- the logon target (the server or host that received the authentication attempt and forwarded it to the DC), not the workstation the user is sitting at.
- Event 4625 (failed logon) is written on the **authentication target**, not the DC and not the initiating client.
- VPN gateways, RDP brokers, and applications do not write Windows Security events at all; their logs must be retrieved from their own logging systems.

Without understanding this architecture, administrators unlock accounts only to see them re-lock within minutes because the source of the bad credentials was never found.

## Integration with AD-PowerAdmin

`Show-LockoutLogArchitecture` is registered as the `LockoutLogArchitecture` item in `$global:SubMenus['LogMgrMenu'].Items`. It is a display-only function -- it makes no AD queries and requires no elevated permissions beyond what the Event Log Manager already needs.

The function is exported in `AD-PowerAdmin_LogMgr.psd1` and callable directly:

```powershell
Show-LockoutLogArchitecture
```

It ends with `Read-Host "Press Enter to return to the menu"` so the user returns to the submenu on any keypress, consistent with other informational functions in the framework.

## Related Functions

| Function | Description |
|---|---|
| `Show-ADUserLockouts` | Search the DC Security log for event 4740 lockout events |
| `Show-AdUserFailedLoginEvents` | Search a specific system for event 4625 failed logon events |
| `Get-CurrentLockedoutUsers` | List currently locked accounts and offer to unlock one |
