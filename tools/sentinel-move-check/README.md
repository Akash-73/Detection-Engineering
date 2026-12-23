# sentinel-move-check

A read-only check for the Microsoft Sentinel move to the Defender portal.

After 31 March 2027, Microsoft Sentinel is no longer supported in the Azure portal and is available only in the [Microsoft Defender portal](https://learn.microsoft.com/azure/sentinel/microsoft-sentinel-defender-portal). Most of a workspace carries over unchanged, but a few things break quietly: automation rules that match on incident titles, rules limited by incident provider, the Fusion rule, Microsoft incident creation rules, and custom feeds still on the retired HTTP Data Collector API.

This tool reads one workspace and writes a short report in three parts: what to fix first, what changes after onboarding, and what is worth a look. Every finding says what happens, what to do, and which Microsoft page says so. [Here is a sample report](docs/sample-report.md) from a made-up workspace.

## Where it stands

Version 0.1. It passes its 29 tests and gives the sample report above from a made-up workspace. It has not been run on a live workspace yet, so check its findings against your own portal before you act on them. It only reads: nothing in the workspace is changed. If it gets something wrong on yours, please open an issue.

## What it checks

| Check | Level | What it looks for |
| --- | --- | --- |
| `automation-title` | fix | Automation rules that match on the incident title. Defender XDR correlation can merge and rename incidents. |
| `automation-provider` | fix or change | Automation rules limited by incident provider. The condition is removed, so the rule runs on every incident. It is a fix when the rule changes incidents or runs a playbook. |
| `automation-alert-trigger` | change | Alert-triggered automation rules, which act only on Microsoft Sentinel alerts in the Defender portal. |
| `automation-delay` | check | Automation rules can run up to 10 minutes after the alert. Worth checking for time-critical playbooks. |
| `fusion` | change | The Fusion rule, which is disabled on onboarding. |
| `incident-creation-rule` | change or check | Microsoft incident creation rules, which the Defender portal doesn't support, and the alert filters they apply. |
| `incident-description` | check | Analytics rules whose query reads the SecurityIncident table's Description field, which goes away. |
| `duplicate-rule-name` | check | Enabled analytics rules that share a name. |
| `playbook-azure-link` | change | Playbooks that build links to incidents in the Azure portal. |
| `playbook-provider` | check | Playbooks that read the incident's provider name. |
| `playbook-not-found` | check | Automation rules that run a playbook the report can't find. |
| `classic-table` | fix or check | Classic custom tables fed by the HTTP Data Collector API, with their volume over the last 14 days. A table that still gets data is a fix. |
| `legacy-codeless-connector` | check | Data connectors on the legacy Codeless Connector Platform. |

## Run it

You need Python 3.9 or later. The tool has no other dependencies.

```
git clone https://github.com/Akash-73/Detection-Engineering
cd Detection-Engineering/tools/sentinel-move-check
pip install .
```

**Live**, with your Azure CLI sign-in:

```
az login
sentinel-move-check \
  --workspace /subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.OperationalInsights/workspaces/<name> \
  --out report.md --json report.json
```

**Offline**, if you'd rather not run code against the tenant. Print the Azure CLI commands, run them in an empty folder (Azure Cloud Shell works), then point the tool at that folder:

```
mkdir workspace-export && cd workspace-export
sentinel-move-check --print-export-commands <workspace resource ID> > export.sh
bash export.sh
sentinel-move-check --from-dir . --out report.md
```

Without installing, run `python -m sentinel_move_check` from this folder instead of `sentinel-move-check`.

The export saves only the first page of each list. If a list has more, the report says so and you can use the live mode, which reads every page.

### Permissions

Reader on the resource group that holds the workspace, and on wherever the playbooks live, covers the configuration. The usage query also needs Log Analytics Reader on the workspace. If a read is refused, the report lists what it couldn't check rather than failing.

## What it doesn't do

- It changes nothing. It sends GET requests plus one Log Analytics query against the Usage table.
- It reads configuration only. It doesn't look at role assignments, workbooks, hunting queries or watchlists. It reads analytics rule queries only for the SecurityIncident Description field. It can't see playbooks in other subscriptions.
- Microsoft's guidance changes. Each finding links its source, so check it before you act, and move one workspace first.

## Tests

```
python -m unittest discover -s tests
```

The tests run the checks on the made-up workspace in `fixtures/contoso-soc`, and on a fake Azure API for the live mode.

## License

MIT. Not affiliated with Microsoft.
