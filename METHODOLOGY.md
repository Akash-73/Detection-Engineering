# Detection Engineering Methodology

How the detections in this repository are designed, tested, tuned, and
maintained. A detection rule isn't "done" when it fires — it's done when an
analyst trusts it enough to act on it and it survives contact with a real
environment. This is the lifecycle I follow.

## 1. Hypothesis

Every detection starts from a threat hypothesis, prioritized by risk — not
by chasing the latest headline CVE. The questions:

- What technique am I trying to catch? (map to MITRE ATT&CK)
- What would it actually look like in telemetry?
- Is this technique relevant to the environment I'm defending? (a
  risk-based approach beats blanket coverage)

## 2. Data source validation

Before writing logic, confirm the telemetry exists and is reliable:

- Which log source / event ID carries the signal? (e.g. Sysmon EID 10 for
  LSASS access, EID 1 for process creation)
- Is that source actually being collected and retained?
- A detection built on data you don't collect is a false sense of security.

## 3. Rule development

- Write for the specific behavior, not a brittle string match that trivial
  obfuscation defeats.
- Prefer high-fidelity indicators (e.g. `vssadmin delete shadows`) over
  broad ones that flood the queue.
- Map to MITRE ATT&CK so coverage is measurable.

## 4. Testing — prove it fires

Every rule in this repo is paired with an attack simulation in
`attack-simulations/`. A detection is not trusted until its paired
simulation triggers it in a lab. "Write the attack, then confirm the rule
catches it" is the discipline that separates real detection engineering
from copy-pasted rules.

## 5. Tuning — make it survivable

The first version always has false positives. Tuning is where most of the
real work is:

- Baseline normal behavior in the target environment.
- Allowlist known-good by *specific* attributes (full path + parent
  process + account), never by loose name (which attackers can
  masquerade).
- Every rule in this repo documents its known false positives and how to
  tune them — because an untunable rule gets disabled, which is worse than
  no rule.

## 6. Deployment & maintenance

- Convert Sigma to the target SIEM (sigma-cli / pySigma) or translate
  manually.
- Document the deployment context and owner.
- Review periodically: environments change, attacker TTPs change, and a
  detection that was high-fidelity last year may be noisy now.

## Guiding principles

- **Fidelity over quantity** — a trusted rule beats ten muted ones.
- **Tunable by design** — ship the false-positive notes with the rule.
- **Test-backed** — if there's no simulation proving it fires, it's a
  draft, not a detection.
- **Risk-driven** — detect what matters to the business first.
