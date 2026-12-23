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
  windows/    process, registry, network and service detections
              (ClickFix, infostealer dead drops, portable RMM, persistence,
              LSASS access, PowerShell abuse, shadow-copy deletion)
  cloud/      identity & cloud (Entra risky sign-in, AWS key recon)
  linux/      auth abuse (SSH brute force / password spray)
  network/    covert channels (DNS tunneling / C2)
attack-simulations/   safe lab scripts that trigger each detection
hunting-queries/
  defender-xdr/       Advanced Hunting versions of the Windows rules
  sentinel/           Sentinel hunts: BEC inbox rules, consent grants,
                      password spray, Kerberoasting, service installs
playbooks/            step-by-step DFIR response guides
tools/
  sentinel-move-check/  read-only check of a Sentinel workspace before the
                        move to the Defender portal
tests/                rule validation + positive/negative test events (CI-ready)
METHODOLOGY.md        how these detections are designed, tested, tuned
```

## Behaviour detections with test events

Each of these rules ships with test events in [`tests/rule_test_cases.json`](tests/rule_test_cases.json): at least one attack event it must fire on and one look-alike benign event it must stay quiet on. `python tests/sigma_eval.py` runs them all.

| Detection | What it catches | Data source | MITRE | Defender XDR query |
|---|---|---|---|---|
| [ClickFix: Explorer spawns script host with remote content](sigma/windows/proc_creation_win_clickfix_explorer_script_host_remote.yml) | User pastes a download-and-run command into Win+R after a fake "verify you are human" page | Process creation | T1204.004, T1059.001, T1218.005 | [KQL](hunting-queries/defender-xdr/proc_creation_win_clickfix_explorer_script_host_remote.kql) |
| [ClickFix: RunMRU holds a script host and a URL](sigma/windows/registry_set_win_clickfix_runmru_remote_command.yml) | The same lure, seen in the Run dialog history; good for scoping after the fact | Registry | T1204.004 | [KQL](hunting-queries/defender-xdr/registry_set_win_clickfix_runmru_remote_command.kql) |
| [Infostealer dead drop resolver](sigma/windows/net_conn_win_dead_drop_resolver_from_user_path.yml) | A binary in Temp or Downloads reads its C2 address from Telegram or Steam Community | Network connection | T1102.001 | [KQL](hunting-queries/defender-xdr/net_conn_win_dead_drop_resolver_from_user_path.kql) |
| [Portable RMM from a user folder](sigma/windows/proc_creation_win_portable_rmm_from_user_folder.yml) | Help-desk lure gets the user to run AnyDesk, ScreenConnect and similar tools without installing them | Process creation | T1219 | [KQL](hunting-queries/defender-xdr/proc_creation_win_portable_rmm_from_user_folder.kql) |
| [Service binary in a user-writable folder](sigma/windows/win_system_service_install_user_writable_path.yml) | PsExec-style remote execution and persistence through a temporary service | System log 7045 | T1543.003, T1569.002 | [Sentinel KQL](hunting-queries/sentinel/win_system_service_install_user_writable_path.kql) |
| [Scheduled task with a suspicious payload](sigma/windows/proc_creation_win_schtasks_create_suspicious_payload.yml) | Loader persistence pointing at Temp, Public, an encoded command or a URL | Process creation | T1053.005 | [KQL](hunting-queries/defender-xdr/proc_creation_win_schtasks_create_suspicious_payload.kql) |
| [LSASS dump via comsvcs.dll](sigma/windows/proc_creation_win_rundll32_comsvcs_minidump.yml) | Living-off-the-land credential dumping, including the #24 ordinal form | Process creation | T1003.001 | [KQL](hunting-queries/defender-xdr/proc_creation_win_rundll32_comsvcs_minidump.kql) |
| [Office app or browser launches encoded PowerShell](sigma/windows/proc_creation_win_office_browser_encoded_powershell.yml) | Malicious documents, HTML smuggling and fake browser updates | Process creation | T1059.001, T1027 | [KQL](hunting-queries/defender-xdr/proc_creation_win_office_browser_encoded_powershell.kql) |

Identity and Microsoft 365 hunts in [`hunting-queries/sentinel`](hunting-queries/sentinel): inbox rules that hide or forward mail after account takeover (T1564.008, T1114.003), consent to apps asking for mail or file access (T1528), password spray followed by a success from the same IP (T1110.003), and Kerberoasting bursts of RC4 service tickets (T1558.003).

## Sentinel move check

Microsoft Sentinel leaves the Azure portal after 31 March 2027. Most of a workspace carries over, but automation rules that match on incident titles, rules limited by incident provider, the Fusion rule and feeds on the retired HTTP Data Collector API can break quietly. [`tools/sentinel-move-check`](tools/sentinel-move-check) reads one workspace and lists what to fix before the move, with the Microsoft page behind each finding. It only reads. It has been tested on a made-up workspace and not yet on a live one: see [the sample report](tools/sentinel-move-check/docs/sample-report.md).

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
| Execution | T1059.001 (PowerShell), T1204.004 (Malicious Copy and Paste), T1569.002 (Service Execution) |
| Persistence | T1053.005 (Scheduled Task), T1543.003 (Windows Service) |
| Credential Access | T1003.001 (LSASS), T1110 (Brute Force), T1110.003 (Password Spraying), T1558.003 (Kerberoasting), T1528 (Steal Application Access Token) |
| Defense Evasion | T1027 (Obfuscation), T1218.005 (Mshta), T1218.011 (Rundll32), T1564.008 (Email Hiding Rules) |
| Discovery | T1580 (Cloud Infra Discovery) |
| Collection | T1114.003 (Email Forwarding Rule) |
| Command & Control | T1071.004 (DNS), T1102.001 (Dead Drop Resolver), T1219 (Remote Access Software) |
| Exfiltration | T1048.003 (Exfil over DNS) |
| Impact | T1490 (Inhibit System Recovery) |

## Validate the rules

```bash
python tests/validate_rules.py    # parses + checks required fields on every rule
python tests/sigma_eval.py        # runs the positive and negative test events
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
