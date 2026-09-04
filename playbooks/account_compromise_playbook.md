# DFIR Playbook: Suspected Account Compromise (Credential / Identity)

A practical, first-responder playbook for triaging and containing a
suspected compromised user account (cloud identity focus, adaptable to
on-prem AD). Written for a small-team SOC context.

## 1. Triage — confirm it's real before acting

- Pull the risky sign-in(s): source IP, geo, ASN, user agent, timestamp.
- Compare against the user's baseline: do they normally sign in from this
  location/device? Check the last 30 days of sign-in history.
- Check for **impossible travel**: two sign-ins from geographically
  incompatible locations within the travel-time window.
- Determine authentication result: did the risky sign-in **succeed**? A
  failed risky sign-in is lower urgency than a successful one.

## 2. Scope — how far did it go

- Enumerate all activity by the account *after* the suspicious sign-in:
  mailbox rules created, MFA methods added/changed, apps consented,
  password changes, privileged role assignments.
- Look for **persistence**: new inbox forwarding rules, new OAuth app
  grants, new MFA device registration — the attacker's foothold.
- Check whether the account accessed sensitive resources (file shares,
  admin portals, other systems) during the suspicious window.
- Pivot: did this account's session touch other hosts/accounts? (lateral
  movement)

## 3. Contain

- Revoke all active sessions / refresh tokens for the account.
- Force a password reset.
- Temporarily disable the account if compromise is confirmed and impact
  is spreading.
- Remove attacker persistence: delete malicious inbox rules, revoke rogue
  OAuth grants, remove unrecognized MFA methods.
- Block the malicious source IP / indicators at the perimeter.

## 4. Eradicate & recover

- Confirm all persistence removed; re-enable account with new credentials
  and re-enrolled MFA.
- Reset credentials for any downstream accounts/systems the attacker may
  have reached.

## 5. Document (the RCA)

Capture: initial access vector (if known), timeline of attacker actions,
what was accessed, containment actions and times, and remediation. Keep it
factual and plain — no overclaiming beyond what the evidence supports.

## Notes

- Prioritize **successful** risky sign-ins with **subsequent sensitive
  actions** — that combination is the strong compromise signal; a lone
  risky sign-in is often benign (VPN, travel).
- Preserve logs before making changes where the investigation may need
  them later.
