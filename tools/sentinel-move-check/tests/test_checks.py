import io
import json
import shutil
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from sentinel_move_check.__main__ import main
from sentinel_move_check.checks import (
    SOURCES,
    check_analytics_rules,
    check_automation_rules,
    check_playbooks,
    check_tables,
    inventory,
    is_sentinel_playbook,
    run_all,
    walk_conditions,
)
from sentinel_move_check.collect import (
    Client,
    Workspace,
    collect_live,
    export_commands,
    load_export,
    parse_workspace_id,
    usage_from_query_result,
)
from sentinel_move_check.report import to_json, to_markdown

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "contoso-soc"
WORKSPACE_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-soc/providers/"
    "Microsoft.OperationalInsights/workspaces/contoso-soc"
)

EXPECTED = {
    ("fix", "automation-provider", "Close informational Sentinel incidents"),
    ("fix", "automation-title", "Escalate brute force incidents"),
    ("fix", "classic-table", "FirewallSyslog_CL"),
    ("fix", "classic-table", "Okta_CL"),
    ("change", "automation-alert-trigger", "Notify on new alerts"),
    ("change", "automation-provider", "Tag Defender for Endpoint incidents"),
    ("change", "fusion", "Advanced Multistage Attack Detection"),
    ("change", "incident-creation-rule", "Create incidents based on Microsoft Defender for Cloud Apps alerts"),
    ("change", "playbook-azure-link", "PB-Escalate"),
    ("check", "automation-delay", "5 enabled automation rule(s)"),
    ("check", "classic-table", "HRApp_CL"),
    ("check", "duplicate-rule-name", "Brute force attack against Azure Portal"),
    ("check", "incident-creation-rule", "Create incidents based on Microsoft Defender for IoT alerts"),
    ("check", "incident-description", "High severity incident untouched for 24 hours"),
    ("check", "legacy-codeless-connector", "Okta Single Sign-On"),
    ("check", "playbook-not-found", "Notify on new alerts"),
    ("check", "playbook-provider", "PB-Escalate"),
}


def automation_rule(name, conditions=None, actions=None, triggers_on="Incidents", enabled=True):
    return {
        "id": f"/x/automationRules/{name}",
        "name": name,
        "properties": {
            "displayName": name,
            "triggeringLogic": {"isEnabled": enabled, "triggersOn": triggers_on, "conditions": conditions or []},
            "actions": actions or [],
        },
    }


def condition(prop, values, operator="Equals"):
    return {"conditionType": "Property", "conditionProperties": {"propertyName": prop, "operator": operator, "propertyValues": values}}


def keys(findings):
    return {(f.level, f.check, f.item) for f in findings}


class FixtureTest(unittest.TestCase):
    def setUp(self):
        self.ws = load_export(FIXTURE)
        self.findings = run_all(self.ws)

    def test_finds_exactly_the_planted_problems(self):
        self.assertEqual(keys(self.findings), EXPECTED)

    def test_order_is_fix_change_check(self):
        levels = [f.level for f in self.findings]
        self.assertEqual(levels, sorted(levels, key=["fix", "change", "check"].index))

    def test_every_source_key_resolves(self):
        for finding in self.findings:
            for key in finding.sources:
                self.assertIn(key, SOURCES)
            self.assertTrue(finding.what and finding.fix)

    def test_inventory(self):
        inv = inventory(self.ws)
        self.assertEqual(inv["automation_rules_enabled"], 5)
        self.assertEqual(inv["sentinel_playbooks"], 2)
        self.assertEqual(inv["classic_custom_tables"], 3)
        self.assertEqual(inv["dcr_custom_tables"], 1)
        self.assertEqual(inv["analytics_rules_enabled"]["Scheduled"], 4)

    def test_no_gaps_when_every_file_is_there(self):
        self.assertEqual(self.ws.gaps, [])

    def test_markdown_report(self):
        text = to_markdown(self.ws, self.findings, generated_at="1 January 2027, 09:00 UTC")
        self.assertIn("# Sentinel move check: contoso-soc", text)
        self.assertIn("| 4 | 5 | 8 |", text)
        for heading in ("## Fix first", "## Changes after onboarding", "## Worth a look", "## Limits"):
            self.assertIn(heading, text)
        self.assertIn("https://learn.microsoft.com/azure/sentinel/automation/automation", text)
        # A finding with no external claim prints no source line.
        block = text.split("### Notify on new alerts")[-1].split("###")[0]
        self.assertNotIn("Source", block)

    def test_json_report(self):
        data = json.loads(to_json(self.ws, self.findings, generated_at="x"))
        self.assertEqual(data["counts"], {"fix": 4, "change": 5, "check": 8})
        self.assertEqual(len(data["findings"]), len(EXPECTED))
        first = data["findings"][0]
        self.assertTrue(first["sources"][0]["url"].startswith("https://"))


class AutomationRuleTest(unittest.TestCase):
    def test_title_inside_boolean_or_is_found(self):
        rule = automation_rule("r", conditions=[{
            "conditionType": "Boolean",
            "conditionProperties": {"operator": "Or", "innerConditions": [
                condition("IncidentTitle", ["Brute force"], "Contains"),
                condition("IncidentSeverity", ["High"]),
            ]},
        }])
        found = check_automation_rules(Workspace(name="t", automation_rules=[rule]))
        self.assertIn(("fix", "automation-title", "r"), keys(found))

    def test_walk_conditions_reaches_array_items(self):
        nested = [{
            "conditionType": "PropertyArray",
            "conditionProperties": {"itemConditions": [condition("IncidentTitle", ["x"])]},
        }]
        self.assertEqual([p["propertyName"] for _, p in walk_conditions(nested)], ["IncidentTitle"])

    def test_provider_rule_that_only_tags_is_a_change(self):
        rule = automation_rule("tagger", [condition("IncidentProviderName", ["Azure Sentinel"])],
                               [{"actionType": "ModifyProperties", "actionConfiguration": {"labels": [{"labelName": "x"}]}}])
        found = check_automation_rules(Workspace(name="t", automation_rules=[rule]))
        self.assertIn(("change", "automation-provider", "tagger"), keys(found))

    def test_provider_rule_that_runs_a_playbook_is_a_fix(self):
        rule = automation_rule("runner", [condition("IncidentProviderName", ["Azure Sentinel"])],
                               [{"actionType": "RunPlaybook", "actionConfiguration": {"logicAppResourceId": "/x/workflows/pb"}}])
        found = check_automation_rules(Workspace(name="t", automation_rules=[rule]))
        self.assertIn(("fix", "automation-provider", "runner"), keys(found))

    def test_disabled_rules_are_ignored(self):
        rule = automation_rule("off", [condition("IncidentTitle", ["x"])], enabled=False)
        self.assertEqual(check_automation_rules(Workspace(name="t", automation_rules=[rule])), [])

    def test_no_delay_note_without_enabled_rules(self):
        self.assertEqual(check_automation_rules(Workspace(name="t")), [])


class AnalyticsRuleTest(unittest.TestCase):
    def msic(self, product):
        return {"kind": "MicrosoftSecurityIncidentCreation", "name": product,
                "properties": {"displayName": product, "enabled": True, "productFilter": product}}

    def test_incident_creation_rule_level_depends_on_product(self):
        ws = Workspace(name="t", alert_rules=[self.msic("Office 365 Advanced Threat Protection"), self.msic("Azure Security Center")])
        found = keys(check_analytics_rules(ws))
        self.assertIn(("change", "incident-creation-rule", "Office 365 Advanced Threat Protection"), found)
        self.assertIn(("check", "incident-creation-rule", "Azure Security Center"), found)

    def test_duplicate_names_ignore_case_and_spaces(self):
        rules = [
            {"kind": "Scheduled", "properties": {"displayName": "Same Rule", "enabled": True}},
            {"kind": "NRT", "properties": {"displayName": "same rule ", "enabled": True}},
            {"kind": "Scheduled", "properties": {"displayName": "Same Rule", "enabled": False}},
        ]
        found = check_analytics_rules(Workspace(name="t", alert_rules=rules))
        self.assertEqual([(f.check, f.item) for f in found], [("duplicate-rule-name", "Same Rule")])
        self.assertIn("2 enabled", found[0].what)

    def test_query_without_incident_description_is_quiet(self):
        rule = {"kind": "Scheduled", "properties": {"displayName": "q", "enabled": True,
                                                     "query": "SecurityIncident | project Title"}}
        self.assertEqual(check_analytics_rules(Workspace(name="t", alert_rules=[rule])), [])


class PlaybookTest(unittest.TestCase):
    def test_non_sentinel_logic_app_is_ignored(self):
        ws = load_export(FIXTURE)
        names = [w["name"] for w in ws.workflows if is_sentinel_playbook(w)]
        self.assertEqual(sorted(names), ["PB-Escalate", "PB-Isolate"])

    def test_missing_playbook_not_reported_when_playbooks_were_not_read(self):
        rule = automation_rule("r", actions=[{"actionType": "RunPlaybook", "actionConfiguration": {"logicAppResourceId": "/x/workflows/pb"}}])
        unread = Workspace(name="t", automation_rules=[rule], gaps=["workflows.json is missing, so workflows were not checked."])
        self.assertEqual(check_playbooks(unread), [])
        read = Workspace(name="t", automation_rules=[rule])
        self.assertEqual(keys(check_playbooks(read)), {("check", "playbook-not-found", "r")})


class TableTest(unittest.TestCase):
    def table(self, name, sub="Classic"):
        return {"name": name, "properties": {"schema": {"name": name, "tableType": "CustomLog", "tableSubType": sub}}}

    def test_unknown_usage_gives_a_check(self):
        found = check_tables(Workspace(name="t", tables=[self.table("A_CL")], usage=None))
        self.assertEqual(keys(found), {("check", "classic-table", "A_CL")})
        self.assertIn("couldn't read", found[0].what)

    def test_dcr_tables_are_fine(self):
        self.assertEqual(check_tables(Workspace(name="t", tables=[self.table("B_CL", "DataCollectionRuleBased")], usage={})), [])


class CollectTest(unittest.TestCase):
    def test_usage_parses_both_shapes(self):
        api = {"tables": [{"columns": [{"name": "DataType"}, {"name": "MB"}, {"name": "LastSeen"}],
                           "rows": [["A_CL", 12.5, "2026-12-01T00:00:00Z"]]}]}
        cli = [{"DataType": "A_CL", "MB": "12.5", "LastSeen": "2026-12-01T00:00:00Z"}]
        expected = {"A_CL": {"mb": 12.5, "last_seen": "2026-12-01T00:00:00Z"}}
        self.assertEqual(usage_from_query_result(api), expected)
        self.assertEqual(usage_from_query_result(cli), expected)
        self.assertEqual(usage_from_query_result({}), {})

    def test_workspace_id_is_validated(self):
        self.assertEqual(parse_workspace_id(WORKSPACE_ID)["name"], "contoso-soc")
        with self.assertRaises(ValueError):
            parse_workspace_id("contoso-soc")

    def test_export_commands_cover_every_file(self):
        text = export_commands(WORKSPACE_ID)
        for name in ("workspace.json", "automationRules.json", "alertRules.json", "dataConnectors.json",
                     "tables.json", "workflows.json", "usage.json"):
            self.assertIn(f"> {name}", text)
        self.assertNotIn("--method put", text)
        self.assertNotIn("--method delete", text)

    def test_first_page_only_export_is_flagged(self):
        folder = Path(tempfile.mkdtemp())
        try:
            for name in ("workspace.json", "alertRules.json", "dataConnectors.json", "tables.json", "workflows.json", "usage.json"):
                shutil.copy(FIXTURE / name, folder)
            document = json.loads((FIXTURE / "automationRules.json").read_text())
            document["nextLink"] = "https://management.azure.com/next"
            (folder / "automationRules.json").write_text(json.dumps(document))
            ws = load_export(folder)
            self.assertEqual(len(ws.gaps), 1)
            self.assertIn("first page", ws.gaps[0])
        finally:
            shutil.rmtree(folder)

    def test_missing_files_become_gaps(self):
        folder = Path(tempfile.mkdtemp())
        try:
            shutil.copy(FIXTURE / "automationRules.json", folder)
            ws = load_export(folder)
            self.assertEqual(len(ws.automation_rules), 6)
            self.assertIsNone(ws.usage)
            self.assertEqual(len(ws.gaps), 5)
        finally:
            shutil.rmtree(folder)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeOpener:
    """Answers Azure REST calls from a dict of URL fragments; records every request."""

    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        for fragment, answer in self.routes.items():
            if fragment in request.full_url:
                if isinstance(answer, Exception):
                    raise answer
                return FakeResponse(json.dumps(answer).encode())
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)


class LiveCollectTest(unittest.TestCase):
    def test_reads_pages_and_records_gaps(self):
        page2 = "https://management.azure.com/next-automation-page"
        opener = FakeOpener({
            "automationRules?": {"value": [automation_rule("one")], "nextLink": page2},
            "next-automation-page": {"value": [automation_rule("two")]},
            "alertRules?": {"value": []},
            "dataConnectors?": urllib.error.HTTPError("x", 403, "Forbidden", {}, None),
            "/tables?": {"value": []},
            "Microsoft.Logic/workflows?": {"value": []},
            "workspaces/contoso-soc?api-version": {"properties": {"customerId": "abc"}},
            "/v1/workspaces/abc/query": {"tables": [{"columns": [{"name": "DataType"}, {"name": "MB"}, {"name": "LastSeen"}], "rows": []}]},
        })
        client = Client(arm_token="arm", logs_token="logs", opener=opener)
        ws = collect_live(WORKSPACE_ID, client)
        self.assertEqual([r["name"] for r in ws.automation_rules], ["one", "two"])
        self.assertEqual(ws.usage, {})
        self.assertEqual(len(ws.gaps), 1)
        self.assertIn("data connectors", ws.gaps[0])
        self.assertIn("403", ws.gaps[0])
        methods = {r.get_method() for r in opener.requests}
        self.assertEqual(methods, {"GET", "POST"})
        posts = [r for r in opener.requests if r.get_method() == "POST"]
        self.assertTrue(all("/query" in r.full_url for r in posts))
        self.assertTrue(all(r.get_header("Authorization") in ("Bearer arm", "Bearer logs") for r in opener.requests))


class CommandLineTest(unittest.TestCase):
    def test_writes_report_files(self):
        folder = Path(tempfile.mkdtemp())
        try:
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["--from-dir", str(FIXTURE), "--out", str(folder / "r.md"), "--json", str(folder / "r.json")])
            self.assertEqual(code, 0)
            self.assertIn("4 fix first", err.getvalue())
            self.assertTrue((folder / "r.md").read_text().startswith("# Sentinel move check"))
            self.assertEqual(json.loads((folder / "r.json").read_text())["counts"]["fix"], 4)
        finally:
            shutil.rmtree(folder)

    def test_bad_folder_exits_2(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--from-dir", "/no/such/folder"]), 2)

    def test_prints_export_commands(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--print-export-commands", WORKSPACE_ID]), 0)
        self.assertIn("az rest --method get", out.getvalue())


if __name__ == "__main__":
    unittest.main()
