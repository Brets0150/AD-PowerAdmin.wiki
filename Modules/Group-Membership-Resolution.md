# Group Membership Resolution

## Summary

`Get-AdObjectGroupMembership` is a shared helper in `AD-PowerAdmin_Utils` that returns the direct
group memberships of an Active Directory principal. It exists because
`Get-ADPrincipalGroupMembership` -- the obvious cmdlet for the job -- fails hard and returns nothing
under conditions that are common in real, long-lived domains.

Every audit and decommission path in AD-PowerAdmin that needs group memberships now calls this
helper instead of the native cmdlet.

---

## What Was Wrong

`Get-ADPrincipalGroupMembership` does not simply read an attribute. It asks the domain controller to
resolve every membership SID for the principal. If **any single SID** in that set cannot be resolved,
the entire call throws:

```
Get-ADPrincipalGroupMembership : The server was unable to process the request due to an internal error.
```

The caller receives nothing at all -- not a partial list, not the memberships that resolved fine.
One bad SID costs the whole result.

### What triggers it

| Trigger | Why the SID will not resolve |
|---|---|
| Foreign Security Principal | The membership references a SID from another forest/domain. |
| Orphaned SID | The referenced domain or principal was deleted; the SID is a dangling reference. |
| Broken or unavailable trust | The group lives across a trust that is down or has been severed. |
| Unresolvable `primaryGroupID` | The account's primary group no longer resolves to a real group. |

None of these are exotic. A domain that has been through a migration, a decommissioned trust, or a
forest consolidation will have them.

---

## Why It Mattered -- The Security Impact

The failure was not merely noisy. Because the calls ran with PowerShell's default
`-ErrorAction Continue`, the error was **non-terminal**: the surrounding loop printed a raw .NET
error and carried on to the next account. That produced two distinct failures.

### 1. Audit false negatives

`Search-DisabledADAccountWithGroupMembership` exists to answer one question: *which disabled accounts
still hold group memberships they should not?* An account whose memberships could not be resolved was
silently skipped. If that account was a disabled member of a privileged group, **the audit would
never report it** -- the precise finding the audit was written to surface.

An audit that silently omits results is worse than no audit, because it produces unearned confidence.

### 2. Silent failure of the decommission control

Worse, the same call sat inside the disable/move workflows. The sequence was:

1. Resolve group memberships. **<- throws, variable left null**
2. Loop over the memberships and remove each. **<- iterates over nothing, removes nothing**
3. Disable the account.
4. Append the decommission note to the description.
5. Move the account to the disabled OU.

Steps 3 through 5 succeeded regardless. The account was reported as successfully decommissioned,
sitting in the Disabled Users OU with a description saying so -- while **retaining every group
membership it started with**. The exact access the decommission exists to revoke was left intact,
and the operator had positive confirmation that it had been removed.

In `Unregister-AdUser` the description records a `Former groups:` list for the audit trail. With the
membership list empty, that record was written as empty -- destroying the evidence of what access the
account had held.

---

## How It Works

The helper is deliberately conservative: it does not change behavior for accounts that already
worked.

```
Get-AdObjectGroupMembership -Identity <DistinguishedName>
|
|-- 1. Fast path: Get-ADPrincipalGroupMembership -ErrorAction Stop
|      Returns full ADGroup objects, already includes the primary group.
|      Succeeds for the overwhelming majority of accounts -> return immediately.
|
`-- 2. Fallback (only on failure): read the object's attributes directly
       |-- Get-ADObject -Properties memberOf, primaryGroupID, objectSid
       |-- Resolve each memberOf DN via Get-ADGroup, skipping individual failures
       `-- Reconstruct the primary group:
             DomainSid = objectSid.AccountDomainSid
             PrimaryGroupSid = "<DomainSid>-<primaryGroupID>"
```

### Why `memberOf` is the right fallback

`memberOf` is a plain DN-valued attribute stored on the object. Reading it requires **no SID
resolution**, so none of the trigger conditions above can break it. It is also the same set the
native cmdlet reports: direct memberships, not a recursive/transitive expansion.

### Why the primary group is reconstructed

`memberOf` does **not** include an account's primary group -- that link is stored as the
`primaryGroupID` RID instead. Reconstructing it keeps the fallback at parity with the native cmdlet,
which does include it.

It also closes a genuine blind spot. An account's primary group can be changed to a privileged group,
and the membership will **not appear in `memberOf`** -- a known technique for hiding privileged
access from tooling that reads `memberOf` alone. By rebuilding the primary group from
`primaryGroupID` and the account's own domain SID, the fallback surfaces it.

### Partial results beat no results

Individual unresolvable groups are skipped with a `Write-Verbose` note rather than aborting. Losing
one dangling membership reference is acceptable; losing the other twelve real ones is not. That
tradeoff is the entire point of the helper.

---

## Justification

This addresses a **known weakness / misconfiguration pattern** and an **administrative security
requirement**:

- **Audit integrity** -- a security audit must not silently omit findings. Unresolvable SIDs are an
  environmental condition, not a reason to skip an account.
- **Control reliability** -- a decommission workflow must not report success while leaving the
  account's access fully intact. The script is the policy; a policy that silently no-ops is not one.
- **Privileged-access visibility** -- primary-group membership is a real hiding place for privileged
  access and must be enumerated, not assumed absent.

There is no `Vulnerabilities/` dossier specific to this; it is a tooling-reliability and
audit-integrity concern rather than a named AD attack.

---

## Framework Integration

| | |
|---|---|
| **Lives in** | `Modules/AD-PowerAdmin_Utils.psm1` (exported in `AD-PowerAdmin_Utils.psd1`, v1.6) |
| **Menu / scheduler** | None. Internal helper; no menu entry or job of its own. |
| **Dependencies** | `ActiveDirectory` module only. No AD-PowerAdmin module dependencies. |

It lives in `Utils` per the Code Reusability Standards -- the pattern appeared at four call sites
across three modules, and it is not scoped to any single module's domain.

### Callers

| Module | Function | Path |
|---|---|---|
| `AD-PowerAdmin_Audits` | `Search-DisabledADAccountWithGroupMembership` | Audit reporting |
| `AD-PowerAdmin_Audits` | `Search-InactiveUsers` (via `Search-MultipleInactiveUsers`) | Disable/move workflow |
| `AD-PowerAdmin_Audits` | `Search-InactiveComputers` (via `Search-MultipleInactiveComputers`) | Disable/move workflow |
| `AD-PowerAdmin_Mgr` | `Unregister-AdUser` | Interactive user decommission |

All four are runtime callers, not `Initialize-Module` callers, so no Utils bootstrap block is
required despite `AD-PowerAdmin_Utils` sorting last in load order.

### Adding new callers

Any new code needing direct group memberships should call this helper rather than
`Get-ADPrincipalGroupMembership`. The return shape is identical -- `ADGroup` objects exposing `Name`
and `DistinguishedName` -- so it is a drop-in replacement.

```powershell
$Groups = Get-AdObjectGroupMembership -Identity $AdUser.DistinguishedName
$Groups | Where-Object { $_.Name -ne 'Domain Users' } | ForEach-Object { ... }
```

Run with `-Verbose` to see when the fallback engages and which groups, if any, were skipped.
