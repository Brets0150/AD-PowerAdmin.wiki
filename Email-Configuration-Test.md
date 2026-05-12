## Email Configuration Diagnostic Test

### Overview

`Test-EmailConfiguration` is a multi-stage SMTP diagnostic function built into the
AD-PowerAdmin Management module. It verifies that the email settings in
`AD-PowerAdmin_settings.ps1` are correctly configured and that the environment can
actually deliver email end to end.

Email delivery is a critical dependency. AD-PowerAdmin relies on email to deliver security
alerts, password audit reports, and honeytoken notifications. If SMTP delivery silently
fails -- due to a misconfiguration, a firewall change, or a credential rotation -- those
alerts are lost with no indication that anything is wrong. This function gives administrators
a single command that walks through every layer of the delivery path and surfaces exactly
where a failure is occurring.

---

### How to Run

1. Launch AD-PowerAdmin:

       .\AD-PowerAdmin.ps1

2. Select **AD-PowerAdmin Management** from the main menu.
3. Select **Test Email Configuration** from the submenu.

The function runs non-interactively. It reads all settings from the global configuration
variables set by `AD-PowerAdmin_settings.ps1` and does not prompt for input.

---

### Diagnostic Stages

The function performs four stages in sequence. Each stage prints a status marker:
`[PASS]`, `[FAIL]`, or `[INFO]`. If a stage fails, contextual troubleshooting guidance
is printed immediately below the failure. The function continues through remaining stages
even after a failure so the administrator gets a complete picture in one run.

#### Stage 1 -- Settings Validation

Checks that the three required settings are non-empty:

| Setting | Variable | Purpose |
|---|---|---|
| SMTP server | `$global:SMTPServer` | Hostname or IP of the mail relay |
| From address | `$global:FromEmail` | Sender address used in all outgoing mail |
| Admin email | `$global:ADAdminEmail` | Recipient for reports and the test message |

If any required field is missing, the function exits early and directs the administrator
to the Settings Wizard, which is available in the same menu.

The function also displays the full current configuration at the top of its output,
including `SMTPPort`, `SmtpEnableSSL`, `SMTPUsername`, and whether `SMTPPassword` is
configured (the password value is never shown).

#### Stage 2 -- DNS Resolution

Determines whether `SMTPServer` is an IP address or a hostname:

- **IP address:** DNS is skipped and marked `[INFO]`. No resolution needed.
- **Hostname:** calls `[System.Net.Dns]::GetHostEntry()` and prints all resolved
  addresses. On failure, prints the DNS error and lists likely causes: hostname
  misspelling, unreachable DNS server, or a name that does not exist in DNS.

This stage isolates split-DNS issues and typos in the server name before a TCP
connection is attempted.

#### Stage 3 -- TCP Port Connectivity

Opens a `System.Net.Sockets.TcpClient` connection to `SMTPServer` on `SMTPPort` with a
5-second timeout. This tests whether the network path is open independent of SMTP
protocol behavior.

Common failures and their interpretations:

| Symptom | Likely cause |
|---|---|
| Connection timed out | Firewall blocking the port; server offline |
| Connection refused | Server not listening on that port; wrong port configured |
| Stage 2 passed, Stage 3 fails | DNS resolved but the address is not routable from this host |

If `SMTPPort` is not configured in settings, the function defaults to port 587. This
matches the behavior of `Send-Email` in the Utils module.

#### Stage 4 -- SMTP Send Test

Drives `Net.Mail.SmtpClient` directly rather than calling the `Send-Email` utility.
This is intentional: `Send-Email` catches exceptions internally and writes to the console
without re-throwing, so exception details would be lost. By driving the SMTP client
directly, the function captures the specific exception type and maps it to actionable
guidance.

The test email body includes:
- The hostname of the machine running the test (`$env:COMPUTERNAME`)
- The timestamp of the send attempt
- The exact settings that were used (server, port, SSL, from, to)

This serves as a confirmation receipt: when the email arrives, the administrator can see
exactly which configuration produced it.

**Exception type mapping:**

| Exception | Status code / indicator | Guidance |
|---|---|---|
| `SmtpException` -- `MustIssueStartTlsFirst` | Server requires STARTTLS | Set `SmtpEnableSSL = $true` |
| `SmtpException` -- `ClientNotPermitted` | IP not in relay allowlist | Check SMTP relay access policy |
| `SmtpException` -- `MailboxUnavailable` | From address rejected | Verify `FromEmail` |
| `SmtpException` (other codes) | Auth failure or relay denied | Verify credentials and relay permissions |
| `AuthenticationException` | TLS handshake failed | Toggle `SmtpEnableSSL`; try alternate port (25, 465, 587) |
| `SocketException` | Network drop after TCP connected | Server closed connection during SMTP handshake |
| General `Exception` | Unknown | Full exception message is printed |

---

### Settings Read by This Function

All settings are read from `AD-PowerAdmin_settings.ps1` via global variables. No settings
are modified by this function.

| Variable | Required | Default if missing |
|---|---|---|
| `$global:SMTPServer` | Yes | -- |
| `$global:SMTPPort` | No | 587 |
| `$global:SmtpEnableSSL` | No | `$false` |
| `$global:SMTPUsername` | No | (no credentials sent) |
| `$global:SMTPPassword` | No | (no credentials sent) |
| `$global:FromEmail` | Yes | -- |
| `$global:ADAdminEmail` | Yes | -- |

---

### Module Integration

| Property | Value |
|---|---|
| Module | `AD-PowerAdmin_Installer` |
| Submenu | AD-PowerAdmin Management (`InstallerMenu`) |
| Menu label | Test Email Configuration |
| Unattended job | No |
| Output files | None |

---

### Troubleshooting Reference

**All stages fail immediately (Stage 1 exits early)**
- One or more required settings are blank. Run the Settings Wizard from this menu to
  configure `SMTPServer`, `FromEmail`, and `ADAdminEmail`.

**Stage 2 fails, Stage 3 not reached**
- DNS cannot resolve the hostname in `SMTPServer`. Verify the hostname spelling, or
  consider switching to an IP address to bypass DNS.

**Stage 2 passes, Stage 3 times out**
- The most common cause is a firewall rule blocking outbound traffic on the configured
  port. Verify that the domain controller can reach the SMTP relay on the configured port.
  Common ports: 25 (unauthenticated relay), 587 (STARTTLS submission), 465 (SMTPS).

**Stage 3 passes, Stage 4 fails with SmtpException**
- The SMTP relay is reachable but rejected the message. Check `SmtpStatusCode` in the
  output. Common causes: IP not in relay allowlist, `FromEmail` not permitted as a sender,
  authentication credentials incorrect or missing.

**Stage 3 passes, Stage 4 fails with AuthenticationException**
- The TLS negotiation failed. This usually means `SmtpEnableSSL` is set incorrectly for
  the port. Port 587 typically uses STARTTLS (`SmtpEnableSSL = $true`); port 25 is often
  unencrypted (`SmtpEnableSSL = $false`). Some older relays require `$false` even on 587.

**All stages pass but no email arrives**
- Check spam and junk folders. Verify the `ADAdminEmail` address is correct. Check the
  SMTP relay's outbound queue for deferred or bounced messages.
