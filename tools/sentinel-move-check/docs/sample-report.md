# Sentinel move check: contoso-soc

*A sample report. Contoso SOC is a made-up workspace in `fixtures/contoso-soc`, with a few problems planted on purpose.*

Read on 21 December 2026, 18:00 UTC. After 31 March 2027, Microsoft Sentinel is no longer supported in the Azure portal and is available only in the Microsoft Defender portal ([Microsoft Sentinel in the Microsoft Defender portal (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/microsoft-sentinel-defender-portal)). This report lists what in this workspace breaks, changes or needs a look when it moves.

| Fix first | Changes after onboarding | Worth a look |
| --- | --- | --- |
| 4 | 5 | 8 |

## Fix first

These break or start acting on the wrong incidents once the workspace is in the Defender portal, or they depend on something Microsoft no longer supports.

### Close informational Sentinel incidents

**What happens.** Limits itself by incident provider (Equals "Azure Sentinel"). After onboarding the Incident provider condition is removed and every incident has Microsoft XDR as its provider, so the rule runs on Microsoft Sentinel and Defender XDR incidents alike. Because it edits incidents, it would start doing that to incidents it never touched before.

**What to do.** Before you onboard, narrow the rule another way: by analytic rule name, alert product name or tag.

Check `automation-provider`. Sources: [Automation in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/automation/automation); [Microsoft Sentinel and Defender: ITSM integrations explained (Microsoft Sentinel blog)](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/microsoft-sentinel-and-defender-itsm-integrations-explained/4457282)

### Escalate brute force incidents

**What happens.** Matches on the incident title (Contains "Brute force"; Contains "Password spray"). After onboarding, the Defender XDR correlation engine can merge alerts and incidents and rename the result, so this condition can stop matching without any error.

**What to do.** Match on the analytics rule that created the alerts (the Analytic rule name condition), and add a tag from that rule if you need more detail.

Check `automation-title`. Sources: [Automation in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/automation/automation); [Create and use Microsoft Sentinel automation rules to manage response (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/create-manage-use-automation-rules)

### FirewallSyslog_CL

**What happens.** A classic custom table that received 812.4 MB in the last 14 days (latest record 2026-12-20T23:10:41Z). Classic tables take data from the legacy HTTP Data Collector API. Microsoft ended support for it on 14 September 2026: data still arrives from clients on TLS 1.2 or later, but tables and connectors that rely on it are no longer eligible for support, and Microsoft warns they may see ingestion issues.

**What to do.** Find what writes to it and move that feed to the Logs Ingestion API with a data collection rule, or to the connector's Codeless Connector Framework version in Content Hub.

Check `classic-table`. Sources: [Migrate from the HTTP Data Collector API to the Logs Ingestion API (Microsoft Learn)](https://learn.microsoft.com/azure/azure-monitor/logs/custom-logs-migrate); [Action Required: Transition from HTTP Data Collector API in Microsoft Sentinel (Microsoft Security blog)](https://techcommunity.microsoft.com/blog/microsoft-security-blog/action-required-transition-from-http-data-collector-api-in-microsoft-sentinel/4499777)

### Okta_CL

**What happens.** A classic custom table that received 95.2 MB in the last 14 days (latest record 2026-12-21T02:04:13Z). Classic tables take data from the legacy HTTP Data Collector API. Microsoft ended support for it on 14 September 2026: data still arrives from clients on TLS 1.2 or later, but tables and connectors that rely on it are no longer eligible for support, and Microsoft warns they may see ingestion issues.

**What to do.** Find what writes to it and move that feed to the Logs Ingestion API with a data collection rule, or to the connector's Codeless Connector Framework version in Content Hub.

Check `classic-table`. Sources: [Migrate from the HTTP Data Collector API to the Logs Ingestion API (Microsoft Learn)](https://learn.microsoft.com/azure/azure-monitor/logs/custom-logs-migrate); [Action Required: Transition from HTTP Data Collector API in Microsoft Sentinel (Microsoft Security blog)](https://techcommunity.microsoft.com/blog/microsoft-security-blog/action-required-transition-from-http-data-collector-api-in-microsoft-sentinel/4499777)

## Changes after onboarding

These keep working but behave differently. Plan for them so nobody is surprised.

### Notify on new alerts

**What happens.** Triggers on alerts. In the Defender portal, automation rules with alert triggers act only on Microsoft Sentinel alerts.

**What to do.** If it must also act on Defender XDR alerts, rebuild it on the Enhanced Alert Trigger.

Check `automation-alert-trigger`. Sources: [Automation in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/automation/automation); [Create and use Microsoft Sentinel automation rules to manage response (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/create-manage-use-automation-rules)

### Tag Defender for Endpoint incidents

**What happens.** Limits itself by incident provider (Equals "Microsoft 365 Defender"). After onboarding the Incident provider condition is removed and every incident has Microsoft XDR as its provider, so the rule runs on Microsoft Sentinel and Defender XDR incidents alike.

**What to do.** Before you onboard, narrow the rule another way: by analytic rule name, alert product name or tag.

Check `automation-provider`. Sources: [Automation in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/automation/automation); [Microsoft Sentinel and Defender: ITSM integrations explained (Microsoft Sentinel blog)](https://techcommunity.microsoft.com/blog/microsoftsentinelblog/microsoft-sentinel-and-defender-itsm-integrations-explained/4457282)

### Advanced Multistage Attack Detection

**What happens.** The Fusion rule (Advanced Multistage Attack Detection) is disabled when the workspace is onboarded. The Defender XDR correlation engine takes over its job.

**What to do.** Find automation, reports or runbooks that expect Fusion incidents and point them at the correlated incidents Defender XDR creates.

Check `fusion`. Source: [Advanced multistage attack detection in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/fusion)

### Create incidents based on Microsoft Defender for Cloud Apps alerts

**What happens.** A Microsoft incident creation rule (product Microsoft Cloud App Security, severities High, Medium). These rules aren't supported in the Defender portal, which creates incidents with its own engine, and Defender XDR raises the incidents for Microsoft Defender for Cloud Apps alerts itself. The filter this rule applies stops applying.

**What to do.** Write the filter down. Recreate it with alert tuning in the Defender portal, or with an automation rule that closes the incidents you don't want.

Check `incident-creation-rule`. Source: [Microsoft Defender XDR integration with Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration)

### PB-Escalate

**What happens.** Builds links to incidents in the Azure portal. After 31 March 2027, Microsoft Sentinel is no longer supported in the Azure portal.

**What to do.** Link to the incident in the Defender portal instead.

Check `playbook-azure-link`. Source: [Microsoft Sentinel in the Microsoft Defender portal (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/microsoft-sentinel-defender-portal)

## Worth a look

This report can't tell on its own whether these matter. Each takes a few minutes to confirm.

### 5 enabled automation rule(s)

**What happens.** In the Defender portal it can take up to 10 minutes from the alert that creates or updates an incident to the moment an automation rule runs.

**What to do.** Check any playbook that has to act within minutes, such as isolating a device or disabling an account.

Check `automation-delay`. Source: [Automation in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/automation/automation)

### HRApp_CL

**What happens.** A classic custom table with no data in the last 14 days.

**What to do.** If nothing should write to it, leave it or retire it. If something should, that feed has stopped. One known cause: since 1 March 2026 the API refuses clients that don't use TLS 1.2 or later.

Check `classic-table`. Source: [Migrate from the HTTP Data Collector API to the Logs Ingestion API (Microsoft Learn)](https://learn.microsoft.com/azure/azure-monitor/logs/custom-logs-migrate)

### Brute force attack against Azure Portal

**What happens.** 2 enabled analytics rules share this name. Automation keyed on the rule name can't tell them apart, and a practitioner write-up reports that the Defender portal matches incidents to analytics rules by title, not by rule ID.

**What to do.** Give each rule a unique name before you onboard.

Check `duplicate-rule-name`. Source: [Sentinel to Defender Portal Migration - my 5 Gotchas to help you (Microsoft Community Hub, practitioner post)](https://techcommunity.microsoft.com/discussions/microsoft-security/sentinel-to-defender-portal-migration---my-5-gotchas-to-help-you/4508616)

### Create incidents based on Microsoft Defender for IoT alerts

**What happens.** A Microsoft incident creation rule (product Azure Security Center for IoT, severities High). These rules aren't supported in the Defender portal, which creates incidents with its own engine. If this product's alerts don't reach Defender XDR, nothing turns them into incidents after the move.

**What to do.** Check whether these alerts reach Defender XDR. If they don't, Microsoft's advice is to replace the rule with a scheduled analytics rule before you onboard.

Check `incident-creation-rule`. Source: [Microsoft Defender XDR integration with Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration)

### High severity incident untouched for 24 hours

**What happens.** The rule's query reads the SecurityIncident table and mentions Description. After onboarding, the SecurityIncident table no longer has a Description field.

**What to do.** Read the query and take out its use of SecurityIncident's Description before you onboard.

Check `incident-description`. Source: [Automation in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/automation/automation)

### Okta Single Sign-On

**What happens.** Built on the first version of the Codeless Connector Platform (connector kind APIPolling), which Microsoft now calls legacy. Microsoft Sentinel is moving its connectors to the Codeless Connector Framework (CCF).

**What to do.** In Content Hub, look for this connector's version labeled "(via Codeless Connector Framework)". Both can run side by side: confirm data reaches the new table, then point rules, workbooks and playbooks at it.

Check `legacy-codeless-connector`. Sources: [Create a legacy codeless connector for Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/create-codeless-connector-legacy); [Action Required: Transition from HTTP Data Collector API in Microsoft Sentinel (Microsoft Security blog)](https://techcommunity.microsoft.com/blog/microsoft-security-blog/action-required-transition-from-http-data-collector-api-in-microsoft-sentinel/4499777)

### Notify on new alerts

**What happens.** Runs the playbook PB-Notify-Alert, which isn't in the subscription this report read. It may live in another subscription, or it may be gone.

**What to do.** Confirm the playbook exists and that the onboarded workspace can still run it.

Check `playbook-not-found`.

### PB-Escalate

**What happens.** Reads the incident's provider name. After onboarding every incident has Microsoft XDR as its provider, so a branch on the provider always takes the same path.

**What to do.** Branch on the analytics rule, the alert's product or a tag instead.

Check `playbook-provider`. Source: [Automation in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/azure/sentinel/automation/automation)

## What this report read

- Automation rules enabled: 5
- Analytics rules enabled: 1 Fusion, 2 Microsoft incident creation, 1 near-real-time, 4 scheduled
- Playbooks that use Microsoft Sentinel: 2
- Custom tables: 3 classic, 1 on data collection rules
- Data connectors: 4

## Limits

This report reads configuration only, and changes nothing. It does not look at role assignments, workbooks, hunting queries or watchlists, it reads analytics rule queries only for SecurityIncident's Description field, and it cannot see playbooks in other subscriptions. Microsoft's guidance changes, so check the linked sources before you act, and test the move on one workspace first.

Made with sentinel-move-check 0.1.0.
