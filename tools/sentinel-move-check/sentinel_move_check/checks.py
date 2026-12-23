"""The checks. Each reads the raw API objects in a Workspace and returns findings.

A finding has a level:
  fix     - fix first: it breaks or starts acting on the wrong incidents once the workspace is
            in the Defender portal, or it depends on something Microsoft no longer supports
  change  - keeps working but behaves differently after onboarding: plan for it
  check   - worth a look: this tool cannot tell on its own whether it matters
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass

from .collect import Workspace

LEVELS = ("fix", "change", "check")

SUNSET = "31 March 2027"

SOURCES = {
    "automation": (
        "Automation in Microsoft Sentinel (Microsoft Learn)",
        "https://learn.microsoft.com/azure/sentinel/automation/automation",
    ),
    "automation_rules": (
        "Create and use Microsoft Sentinel automation rules to manage response (Microsoft Learn)",
        "https://learn.microsoft.com/azure/sentinel/create-manage-use-automation-rules",
    ),
    "itsm": (
        "Microsoft Sentinel and Defender: ITSM integrations explained (Microsoft Sentinel blog)",
        "https://techcommunity.microsoft.com/blog/microsoftsentinelblog/microsoft-sentinel-and-defender-itsm-integrations-explained/4457282",
    ),
    "fusion": (
        "Advanced multistage attack detection in Microsoft Sentinel (Microsoft Learn)",
        "https://learn.microsoft.com/azure/sentinel/fusion",
    ),
    "xdr_integration": (
        "Microsoft Defender XDR integration with Microsoft Sentinel (Microsoft Learn)",
        "https://learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration",
    ),
    "custom_logs": (
        "Migrate from the HTTP Data Collector API to the Logs Ingestion API (Microsoft Learn)",
        "https://learn.microsoft.com/azure/azure-monitor/logs/custom-logs-migrate",
    ),
    "data_collector_transition": (
        "Action Required: Transition from HTTP Data Collector API in Microsoft Sentinel (Microsoft Security blog)",
        "https://techcommunity.microsoft.com/blog/microsoft-security-blog/action-required-transition-from-http-data-collector-api-in-microsoft-sentinel/4499777",
    ),
    "legacy_ccp": (
        "Create a legacy codeless connector for Microsoft Sentinel (Microsoft Learn)",
        "https://learn.microsoft.com/azure/sentinel/create-codeless-connector-legacy",
    ),
    "sunset": (
        "Microsoft Sentinel in the Microsoft Defender portal (Microsoft Learn)",
        "https://learn.microsoft.com/azure/sentinel/microsoft-sentinel-defender-portal",
    ),
    "community_titles": (
        "Sentinel to Defender Portal Migration - my 5 Gotchas to help you (Microsoft Community Hub, practitioner post)",
        "https://techcommunity.microsoft.com/discussions/microsoft-security/sentinel-to-defender-portal-migration---my-5-gotchas-to-help-you/4508616",
    ),
}

# Products whose alerts Defender XDR raises incidents for itself. Microsoft incident creation
# rules for these are deactivated on onboarding and Defender XDR keeps creating the incidents.
# Names are the productFilter values the Microsoft Sentinel API uses.
DEFENDER_XDR_PRODUCTS = {
    "Microsoft Defender Advanced Threat Protection": "Microsoft Defender for Endpoint",
    "Azure Advanced Threat Protection": "Microsoft Defender for Identity",
    "Office 365 Advanced Threat Protection": "Microsoft Defender for Office 365",
    "Microsoft Cloud App Security": "Microsoft Defender for Cloud Apps",
    "Azure Active Directory Identity Protection": "Microsoft Entra ID Protection",
}


@dataclass
class Finding:
    level: str
    check: str
    item: str
    what: str
    fix: str
    sources: tuple = ()

    def to_dict(self) -> dict:
        return {
            "level": self.level,
            "check": self.check,
            "item": self.item,
            "what": self.what,
            "fix": self.fix,
            "sources": [{"title": SOURCES[key][0], "url": SOURCES[key][1]} for key in self.sources],
        }


def _props(obj) -> dict:
    return (obj or {}).get("properties") or {}


def _name(obj) -> str:
    props = _props(obj)
    return props.get("displayName") or (obj or {}).get("name") or "(unnamed)"


def walk_conditions(conditions):
    """Yield every property-style condition, descending into Boolean and array conditions."""
    for condition in conditions or []:
        kind = condition.get("conditionType")
        props = condition.get("conditionProperties") or {}
        if kind == "Boolean":
            yield from walk_conditions(props.get("innerConditions"))
        elif kind == "PropertyArray":
            yield from walk_conditions(props.get("itemConditions"))
        else:
            yield kind, props


def _describe(props: dict) -> str:
    values = ", ".join(f'"{v}"' for v in props.get("propertyValues") or [])
    operator = props.get("operator") or props.get("changeType") or "matches"
    return f"{operator} {values}".strip()


def _closes_or_edits_incidents(actions) -> bool:
    for action in actions or []:
        if action.get("actionType") == "ModifyProperties":
            config = action.get("actionConfiguration") or {}
            if any(config.get(k) for k in ("status", "severity", "owner", "classification")):
                return True
    return False


def _runs_playbook(actions) -> list:
    return [
        (action.get("actionConfiguration") or {}).get("logicAppResourceId", "")
        for action in actions or []
        if action.get("actionType") == "RunPlaybook"
    ]


def _enabled_automation_rules(ws: Workspace) -> list:
    return [r for r in ws.automation_rules if (_props(r).get("triggeringLogic") or {}).get("isEnabled", True)]


def check_automation_rules(ws: Workspace) -> list:
    findings = []
    rules = _enabled_automation_rules(ws)
    for rule in rules:
        logic = _props(rule).get("triggeringLogic") or {}
        name = _name(rule)
        actions = _props(rule).get("actions") or []
        conditions = list(walk_conditions(logic.get("conditions")))
        titles = [p for _, p in conditions if p.get("propertyName") == "IncidentTitle"]
        if titles:
            findings.append(Finding(
                "fix", "automation-title", name,
                f"Matches on the incident title ({'; '.join(_describe(p) for p in titles)}). After "
                "onboarding, the Defender XDR correlation engine can merge alerts and incidents and "
                "rename the result, so this condition can stop matching without any error.",
                "Match on the analytics rule that created the alerts (the Analytic rule name condition), "
                "and add a tag from that rule if you need more detail.",
                ("automation", "automation_rules"),
            ))
        providers = [p for _, p in conditions if p.get("propertyName") == "IncidentProviderName"]
        if providers:
            doing = [label for label, hit in (
                ("edits incidents", _closes_or_edits_incidents(actions)),
                ("runs a playbook", bool(_runs_playbook(actions))),
            ) if hit]
            findings.append(Finding(
                "fix" if doing else "change", "automation-provider", name,
                f"Limits itself by incident provider ({'; '.join(_describe(p) for p in providers)}). After "
                "onboarding the Incident provider condition is removed and every incident has Microsoft "
                "XDR as its provider, so the rule runs on Microsoft Sentinel and Defender XDR incidents alike."
                + (f" Because it {' and '.join(doing)}, it would start doing that to incidents it never touched before." if doing else ""),
                "Before you onboard, narrow the rule another way: by analytic rule name, alert product name or tag.",
                ("automation", "itsm"),
            ))
        if logic.get("triggersOn") == "Alerts":
            findings.append(Finding(
                "change", "automation-alert-trigger", name,
                "Triggers on alerts. In the Defender portal, automation rules with alert triggers act only "
                "on Microsoft Sentinel alerts.",
                "If it must also act on Defender XDR alerts, rebuild it on the Enhanced Alert Trigger.",
                ("automation", "automation_rules"),
            ))
    if rules:
        findings.append(Finding(
            "check", "automation-delay", f"{len(rules)} enabled automation rule(s)",
            "In the Defender portal it can take up to 10 minutes from the alert that creates or updates "
            "an incident to the moment an automation rule runs.",
            "Check any playbook that has to act within minutes, such as isolating a device or disabling an account.",
            ("automation",),
        ))
    return findings


def _incident_creation_filter(props: dict) -> str:
    product = props.get("productFilter") or "a Microsoft product"
    severities = ", ".join(props.get("severitiesFilter") or []) or "all"
    text = f"product {product}, severities {severities}"
    if props.get("displayNamesFilter"):
        text += f", only alerts named {', '.join(props['displayNamesFilter'])}"
    if props.get("displayNamesExcludeFilter"):
        text += f", excluding {', '.join(props['displayNamesExcludeFilter'])}"
    return text


def check_analytics_rules(ws: Workspace) -> list:
    findings = []
    names = Counter()
    for rule in ws.alert_rules:
        props = _props(rule)
        if not props.get("enabled", False):
            continue
        kind = rule.get("kind")
        name = _name(rule)
        if kind == "Fusion":
            findings.append(Finding(
                "change", "fusion", name,
                "The Fusion rule (Advanced Multistage Attack Detection) is disabled when the workspace is "
                "onboarded. The Defender XDR correlation engine takes over its job.",
                "Find automation, reports or runbooks that expect Fusion incidents and point them at the "
                "correlated incidents Defender XDR creates.",
                ("fusion",),
            ))
        elif kind == "MicrosoftSecurityIncidentCreation":
            product = props.get("productFilter") or ""
            filters = _incident_creation_filter(props)
            if product in DEFENDER_XDR_PRODUCTS:
                findings.append(Finding(
                    "change", "incident-creation-rule", name,
                    f"A Microsoft incident creation rule ({filters}). These rules aren't supported in the "
                    "Defender portal, which creates incidents with its own engine, and Defender XDR raises "
                    f"the incidents for {DEFENDER_XDR_PRODUCTS[product]} alerts itself. The filter this "
                    "rule applies stops applying.",
                    "Write the filter down. Recreate it with alert tuning in the Defender portal, or with an "
                    "automation rule that closes the incidents you don't want.",
                    ("xdr_integration",),
                ))
            else:
                findings.append(Finding(
                    "check", "incident-creation-rule", name,
                    f"A Microsoft incident creation rule ({filters}). These rules aren't supported in the "
                    "Defender portal, which creates incidents with its own engine. If this product's alerts "
                    "don't reach Defender XDR, nothing turns them into incidents after the move.",
                    "Check whether these alerts reach Defender XDR. If they don't, Microsoft's advice is to "
                    "replace the rule with a scheduled analytics rule before you onboard.",
                    ("xdr_integration",),
                ))
        elif kind in ("Scheduled", "NRT"):
            names[name.strip().lower()] += 1
            query = (props.get("query") or "").lower()
            if "securityincident" in query and "description" in query:
                findings.append(Finding(
                    "check", "incident-description", name,
                    "The rule's query reads the SecurityIncident table and mentions Description. After "
                    "onboarding, the SecurityIncident table no longer has a Description field.",
                    "Read the query and take out its use of SecurityIncident's Description before you onboard.",
                    ("automation",),
                ))
    for lowered, count in sorted(names.items()):
        if count > 1:
            original = next(_name(r) for r in ws.alert_rules if _name(r).strip().lower() == lowered)
            findings.append(Finding(
                "check", "duplicate-rule-name", original.strip(),
                f"{count} enabled analytics rules share this name. Automation keyed on the rule name can't "
                "tell them apart, and a practitioner write-up reports that the Defender portal matches "
                "incidents to analytics rules by title, not by rule ID.",
                "Give each rule a unique name before you onboard.",
                ("community_titles",),
            ))
    return findings


SENTINEL_MARKERS = ("azuresentinel", "microsoft.securityinsights", "/incident-creation", "microsoft_sentinel")


def is_sentinel_playbook(workflow) -> bool:
    text = json.dumps(_props(workflow).get("definition") or {}).lower()
    return any(marker in text for marker in SENTINEL_MARKERS)


def _playbooks_were_read(ws: Workspace) -> bool:
    return not any("Could not read playbooks" in gap or "workflows.json is missing" in gap for gap in ws.gaps)


def check_playbooks(ws: Workspace) -> list:
    findings = []
    for workflow in ws.workflows:
        if not is_sentinel_playbook(workflow):
            continue
        name = workflow.get("name") or _name(workflow)
        lowered = json.dumps(_props(workflow).get("definition") or {}).lower()
        if "portal.azure.com" in lowered and ("microsoft_azure_security_insights" in lowered or "securityinsights" in lowered):
            findings.append(Finding(
                "change", "playbook-azure-link", name,
                f"Builds links to incidents in the Azure portal. After {SUNSET}, Microsoft Sentinel is no "
                "longer supported in the Azure portal.",
                "Link to the incident in the Defender portal instead.",
                ("sunset",),
            ))
        if "providername" in lowered:
            findings.append(Finding(
                "check", "playbook-provider", name,
                "Reads the incident's provider name. After onboarding every incident has Microsoft XDR as "
                "its provider, so a branch on the provider always takes the same path.",
                "Branch on the analytics rule, the alert's product or a tag instead.",
                ("automation",),
            ))
    if _playbooks_were_read(ws):
        known = {(w.get("id") or "").lower() for w in ws.workflows}
        for rule in _enabled_automation_rules(ws):
            for playbook in _runs_playbook(_props(rule).get("actions")):
                if playbook and playbook.lower() not in known:
                    findings.append(Finding(
                        "check", "playbook-not-found", _name(rule),
                        f"Runs the playbook {playbook.rstrip('/').split('/')[-1]}, which isn't in the "
                        "subscription this report read. It may live in another subscription, or it may be gone.",
                        "Confirm the playbook exists and that the onboarded workspace can still run it.",
                    ))
    return findings


def check_tables(ws: Workspace) -> list:
    findings = []
    legacy = (
        "Classic tables take data from the legacy HTTP Data Collector API. Microsoft ended support for "
        "it on 14 September 2026: data still arrives from clients on TLS 1.2 or later, but tables and "
        "connectors that rely on it are no longer eligible for support, and Microsoft warns they may "
        "see ingestion issues."
    )
    move = (
        "Find what writes to it and move that feed to the Logs Ingestion API with a data collection "
        "rule, or to the connector's Codeless Connector Framework version in Content Hub."
    )
    for table in ws.tables:
        schema = _props(table).get("schema") or {}
        if schema.get("tableType") != "CustomLog" or schema.get("tableSubType") != "Classic":
            continue
        name = schema.get("name") or table.get("name") or "(unnamed)"
        if ws.usage is None:
            findings.append(Finding(
                "check", "classic-table", name,
                f"A classic custom table. {legacy} This report couldn't read the table's recent volume.",
                move,
                ("custom_logs", "data_collector_transition"),
            ))
            continue
        recent = ws.usage.get(name)
        if recent and recent["mb"] > 0:
            findings.append(Finding(
                "fix", "classic-table", name,
                f"A classic custom table that received {recent['mb']:g} MB in the last 14 days (latest "
                f"record {recent['last_seen'] or 'unknown'}). {legacy}",
                move,
                ("custom_logs", "data_collector_transition"),
            ))
        else:
            findings.append(Finding(
                "check", "classic-table", name,
                "A classic custom table with no data in the last 14 days.",
                "If nothing should write to it, leave it or retire it. If something should, that feed has "
                "stopped. One known cause: since 1 March 2026 the API refuses clients that don't use TLS 1.2 or later.",
                ("custom_logs",),
            ))
    return findings


def check_connectors(ws: Workspace) -> list:
    findings = []
    for connector in ws.data_connectors:
        if connector.get("kind") != "APIPolling":
            continue
        ui = _props(connector).get("connectorUiConfig") or {}
        name = ui.get("title") or connector.get("name") or "(unnamed)"
        findings.append(Finding(
            "check", "legacy-codeless-connector", name,
            "Built on the first version of the Codeless Connector Platform (connector kind APIPolling), "
            "which Microsoft now calls legacy. Microsoft Sentinel is moving its connectors to the "
            "Codeless Connector Framework (CCF).",
            "In Content Hub, look for this connector's version labeled \"(via Codeless Connector "
            "Framework)\". Both can run side by side: confirm data reaches the new table, then point "
            "rules, workbooks and playbooks at it.",
            ("legacy_ccp", "data_collector_transition"),
        ))
    return findings


def inventory(ws: Workspace) -> dict:
    kinds = Counter(r.get("kind") for r in ws.alert_rules if _props(r).get("enabled"))
    custom = [(_props(t).get("schema") or {}) for t in ws.tables]
    return {
        "automation_rules_enabled": len(_enabled_automation_rules(ws)),
        "analytics_rules_enabled": dict(sorted(kinds.items(), key=lambda kv: str(kv[0]))),
        "sentinel_playbooks": sum(1 for w in ws.workflows if is_sentinel_playbook(w)),
        "classic_custom_tables": sum(1 for s in custom if s.get("tableType") == "CustomLog" and s.get("tableSubType") == "Classic"),
        "dcr_custom_tables": sum(1 for s in custom if s.get("tableType") == "CustomLog" and s.get("tableSubType") == "DataCollectionRuleBased"),
        "data_connectors": len(ws.data_connectors),
    }


def run_all(ws: Workspace) -> list:
    findings = (
        check_automation_rules(ws)
        + check_analytics_rules(ws)
        + check_playbooks(ws)
        + check_tables(ws)
        + check_connectors(ws)
    )
    order = {level: i for i, level in enumerate(LEVELS)}
    return sorted(findings, key=lambda f: (order[f.level], f.check, f.item.lower()))
