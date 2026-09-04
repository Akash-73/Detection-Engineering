# Detection Engineering & DFIR

A working collection of detection rules, attack simulations, threat-hunting
queries, and incident-response playbooks from hands-on SOC and DFIR
practice. Every rule is MITRE-mapped, documents its false positives and
tuning, and is **paired with an attack simulation that proves it fires** —
because a detection you can't validate and can't tune is a detection that
gets turned off.

## Repository structure

```
sigma/
  windows/    process detections (PowerShell abuse, LSASS access,
              shadow-copy deletion for ransomware)
  cloud/      identity & cloud (Entra risky sign-in, AWS key recon)
  linux/      auth abuse (SSH brute force / password spray)
  network/    covert channels (DNS tunneling / C2)
attack-simulations/   safe lab scripts that trigger each detection
hunting-queries/      KQL / SIEM hunts for patterns rules alone miss
playbooks/            step-by-step DFIR response guides
tests/                rule validation (CI-ready)
METHODOLOGY.md        how these detections are designed, tested, tuned
```

## Detection ↔ simulation pairing

The core discipline here: **write the attack, then prove the rule catches
it.** Each detection has a paired simulation.

| Detection | Simulation | MITRE |
|---|---|---|
| Shadow copy deletion | `sim_shadow_copy_deletion.ps1` | T1490 |
| PowerShell encoded command | `sim_powershell_encoded.ps1` | T1059.001, T1027 |
| SSH brute force / spray | `sim_ssh_bruteforce.sh` | T1110 |
| LSASS credential access | (Sysmon EID 10; simulate w/ procdump in lab) | T1003.001 |
| Entra risky sign-in | (cloud identity log) | T1078.004 |
| DNS tunneling / C2 | (network DNS log) | T1071.004, T1048.003 |
| AWS key recon | (CloudTrail) | T1580, T1078.004 |

## MITRE ATT&CK coverage

| Tactic | Techniques covered |
|---|---|
| Initial Access | T1078.004 (Valid Accounts: Cloud) |
| Execution | T1059.001 (PowerShell) |
| Credential Access | T1003.001 (LSASS), T1110 (Brute Force) |
| Defense Evasion | T1027 (Obfuscation) |
| Discovery | T1580 (Cloud Infra Discovery) |
| Command & Control | T1071.004 (DNS) |
| Exfiltration | T1048.003 (Exfil over DNS) |
| Impact | T1490 (Inhibit System Recovery) |

## Validate the rules

```bash
python tests/validate_rules.py    # parses + checks required fields on every rule
```

## Detection philosophy

See [METHODOLOGY.md](METHODOLOGY.md) for the full lifecycle. In short:
fidelity over quantity, tunable by design, test-backed, risk-driven.

## Background

Maintained by a SOC & DFIR practitioner — 3 years with Microsoft Sentinel
and Defender, plus hands-on CrowdStrike Falcon detection engineering and
incident response on real intrusions (credential compromise, ransomware
behavior, web-skimming, social-engineering campaigns). These artifacts
reflect that day-to-day work, generalized and free of any client specifics.

## Using these

Sigma rules convert to your SIEM via [sigma-cli](https://github.com/SigmaHQ/sigma-cli) / pySigma.
KQL hunts run in Microsoft Sentinel / Defender Advanced Hunting. Attack
simulations are **lab-only** — read the safety notes in each before running.

## License

MIT — use freely, tune to your environment.
