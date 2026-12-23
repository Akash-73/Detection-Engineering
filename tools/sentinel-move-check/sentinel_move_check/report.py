"""Write the findings as a Markdown report a client can read, and as JSON for tooling."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from . import __version__
from .checks import LEVELS, SOURCES, SUNSET, Finding, inventory

HEADINGS = {
    "fix": "Fix first",
    "change": "Changes after onboarding",
    "check": "Worth a look",
}

LEADS = {
    "fix": "These break or start acting on the wrong incidents once the workspace is in the Defender "
           "portal, or they depend on something Microsoft no longer supports.",
    "change": "These keep working but behave differently. Plan for them so nobody is surprised.",
    "check": "This report can't tell on its own whether these matter. Each takes a few minutes to confirm.",
}

KINDS = {
    "Scheduled": "scheduled",
    "NRT": "near-real-time",
    "Fusion": "Fusion",
    "MicrosoftSecurityIncidentCreation": "Microsoft incident creation",
    "MLBehaviorAnalytics": "ML behavior analytics",
    "ThreatIntelligence": "threat intelligence",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%d %B %Y, %H:%M UTC").lstrip("0")


def _sources(finding: Finding) -> str:
    links = [f"[{SOURCES[key][0]}]({SOURCES[key][1]})" for key in finding.sources]
    if not links:
        return ""
    return ("Source: " if len(links) == 1 else "Sources: ") + "; ".join(links)


def to_markdown(ws, findings: list, generated_at: str | None = None) -> str:
    generated_at = generated_at or _now()
    counts = {level: sum(1 for f in findings if f.level == level) for level in LEVELS}
    inv = inventory(ws)
    sunset_title, sunset_url = SOURCES["sunset"]
    lines = [
        f"# Sentinel move check: {ws.name}",
        "",
        f"Read on {generated_at}. After {SUNSET}, Microsoft Sentinel is no longer supported in the Azure "
        f"portal and is available only in the Microsoft Defender portal ([{sunset_title}]({sunset_url})). "
        "This report lists what in this workspace breaks, changes or needs a look when it moves.",
        "",
        f"| {HEADINGS['fix']} | {HEADINGS['change']} | {HEADINGS['check']} |",
        "| --- | --- | --- |",
        f"| {counts['fix']} | {counts['change']} | {counts['check']} |",
        "",
    ]
    if not findings:
        lines += ["Nothing this tool checks for turned up. Read the limits at the end before you rely on that.", ""]
    for level in LEVELS:
        group = [f for f in findings if f.level == level]
        if not group:
            continue
        lines += [f"## {HEADINGS[level]}", "", LEADS[level], ""]
        for f in group:
            lines += [
                f"### {f.item}",
                "",
                f"**What happens.** {f.what}",
                "",
                f"**What to do.** {f.fix}",
                "",
                " ".join(part for part in (f"Check `{f.check}`.", _sources(f)) if part),
                "",
            ]
    kinds = ", ".join(f"{n} {KINDS.get(k, str(k))}" for k, n in inv["analytics_rules_enabled"].items()) or "none"
    lines += [
        "## What this report read",
        "",
        f"- Automation rules enabled: {inv['automation_rules_enabled']}",
        f"- Analytics rules enabled: {kinds}",
        f"- Playbooks that use Microsoft Sentinel: {inv['sentinel_playbooks']}",
        f"- Custom tables: {inv['classic_custom_tables']} classic, {inv['dcr_custom_tables']} on data collection rules",
        f"- Data connectors: {inv['data_connectors']}",
        "",
    ]
    if ws.gaps:
        lines += ["## What this report could not read", ""] + [f"- {gap}" for gap in ws.gaps] + [""]
    lines += [
        "## Limits",
        "",
        "This report reads configuration only, and changes nothing. It does not look at role "
        "assignments, workbooks, hunting queries or watchlists, it reads analytics rule queries only "
        "for SecurityIncident's Description field, and it cannot see playbooks in other subscriptions. "
        "Microsoft's guidance changes, so check the linked sources before you act, and test the move "
        "on one workspace first.",
        "",
        f"Made with sentinel-move-check {__version__}.",
        "",
    ]
    return "\n".join(lines)


def to_json(ws, findings: list, generated_at: str | None = None) -> str:
    return json.dumps({
        "workspace": ws.name,
        "resource_id": ws.resource_id,
        "generated_at": generated_at or _now(),
        "sunset": SUNSET,
        "counts": {level: sum(1 for f in findings if f.level == level) for level in LEVELS},
        "findings": [f.to_dict() for f in findings],
        "inventory": inventory(ws),
        "gaps": ws.gaps,
        "version": __version__,
    }, indent=2)
