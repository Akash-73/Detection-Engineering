"""Read a workspace's configuration, live through the Azure REST API or from saved JSON files.

Everything here is read-only: GET requests, plus one Log Analytics query that sums the
last 14 days of the Usage table. Nothing in the workspace is changed.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ARM = "https://management.azure.com"
LOGS = "https://api.loganalytics.io"
SECURITY_INSIGHTS_API = "2024-09-01"
WORKSPACE_API = "2022-10-01"
LOGIC_API = "2019-05-01"

WORKSPACE_ID = re.compile(
    r"^/subscriptions/(?P<sub>[^/]+)/resourceGroups/(?P<rg>[^/]+)/providers/"
    r"Microsoft\.OperationalInsights/workspaces/(?P<name>[^/]+)$",
    re.IGNORECASE,
)

# The files an offline export holds, and the API each one comes from.
EXPORT_FILES = {
    "automationRules": "automationRules.json",
    "alertRules": "alertRules.json",
    "dataConnectors": "dataConnectors.json",
    "tables": "tables.json",
    "workflows": "workflows.json",
    "usage": "usage.json",
}

USAGE_QUERY = (
    "Usage | where TimeGenerated > ago(14d) | where DataType endswith '_CL' "
    "| summarize MB = round(sum(Quantity), 1), LastSeen = max(TimeGenerated) by DataType"
)


@dataclass
class Workspace:
    """What the checks need about one workspace. Each list holds raw API objects."""

    name: str
    resource_id: str = ""
    automation_rules: list = field(default_factory=list)
    alert_rules: list = field(default_factory=list)
    data_connectors: list = field(default_factory=list)
    tables: list = field(default_factory=list)
    workflows: list = field(default_factory=list)
    # DataType -> {"mb": float, "last_seen": str}; None when the query could not run.
    usage: dict | None = None
    # What could not be read, and why, so the report can say what it did not check.
    gaps: list = field(default_factory=list)


def parse_workspace_id(resource_id: str) -> dict:
    match = WORKSPACE_ID.match(resource_id.strip())
    if not match:
        raise ValueError(
            "Give the workspace's full resource ID: /subscriptions/<id>/resourceGroups/<group>/"
            "providers/Microsoft.OperationalInsights/workspaces/<name>"
        )
    return match.groupdict()


def _values(document) -> list:
    """API list responses wrap items in {"value": [...]}; accept a bare list too."""
    if isinstance(document, dict):
        return list(document.get("value", []))
    if isinstance(document, list):
        return document
    return []


def usage_from_query_result(document) -> dict:
    """Turn a usage query result into {DataType: {"mb", "last_seen"}}.

    Accepts the Log Analytics API shape ({"tables": [{"columns", "rows"}]}) and the list of
    row objects that `az monitor log-analytics query` prints.
    """
    if isinstance(document, list):
        rows = [r for r in document if isinstance(r, dict)]
    else:
        tables = (document or {}).get("tables") or []
        if not tables:
            return {}
        columns = [c["name"] for c in tables[0].get("columns", [])]
        rows = [dict(zip(columns, row)) for row in tables[0].get("rows", [])]
    out = {}
    for item in rows:
        if item.get("DataType"):
            out[item["DataType"]] = {"mb": float(item.get("MB") or 0), "last_seen": item.get("LastSeen")}
    return out


def load_export(folder: str | Path) -> Workspace:
    """Read a workspace from the JSON files `--print-export-commands` saves."""
    folder = Path(folder)
    if not folder.is_dir():
        raise FileNotFoundError(f"No folder at {folder}")
    meta = {}
    if (folder / "workspace.json").exists():
        meta = json.loads((folder / "workspace.json").read_text(encoding="utf-8"))
    ws = Workspace(name=meta.get("name") or folder.name, resource_id=meta.get("id", ""))
    lists = {
        "automationRules": "automation_rules",
        "alertRules": "alert_rules",
        "dataConnectors": "data_connectors",
        "tables": "tables",
        "workflows": "workflows",
    }
    for key, attr in lists.items():
        path = folder / EXPORT_FILES[key]
        if path.exists():
            document = json.loads(path.read_text(encoding="utf-8"))
            setattr(ws, attr, _values(document))
            if isinstance(document, dict) and document.get("nextLink"):
                ws.gaps.append(
                    f"{EXPORT_FILES[key]} holds only the first page of results (it has a nextLink), so some "
                    f"{attr.replace('_', ' ')} were not checked. Run the live mode, which reads every page."
                )
        else:
            ws.gaps.append(f"{EXPORT_FILES[key]} is missing, so {attr.replace('_', ' ')} were not checked.")
    usage_path = folder / EXPORT_FILES["usage"]
    if usage_path.exists():
        ws.usage = usage_from_query_result(json.loads(usage_path.read_text(encoding="utf-8")))
    else:
        ws.gaps.append("usage.json is missing, so the report cannot say which classic tables still receive data.")
    return ws


def export_commands(resource_id: str) -> str:
    """The az CLI commands that save everything this tool reads, for an offline run."""
    ids = parse_workspace_id(resource_id)
    sub = ids["sub"]
    base = f"{ARM}{resource_id}"
    si = f"{base}/providers/Microsoft.SecurityInsights"
    lines = [
        "# Bash commands for the Azure CLI (Azure Cloud Shell works). Run them in an empty folder,",
        "# signed in with read access to the workspace. They only read; nothing is changed.",
        "# Then: python -m sentinel_move_check --from-dir .",
        f'az rest --method get --url "{base}?api-version={WORKSPACE_API}" > workspace.json',
        f'az rest --method get --url "{si}/automationRules?api-version={SECURITY_INSIGHTS_API}" > automationRules.json',
        f'az rest --method get --url "{si}/alertRules?api-version={SECURITY_INSIGHTS_API}" > alertRules.json',
        f'az rest --method get --url "{si}/dataConnectors?api-version={SECURITY_INSIGHTS_API}" > dataConnectors.json',
        f'az rest --method get --url "{base}/tables?api-version={WORKSPACE_API}" > tables.json',
        f'az rest --method get --url "{ARM}/subscriptions/{sub}/providers/Microsoft.Logic/workflows?api-version={LOGIC_API}" > workflows.json',
        "# Recent volume per custom table, from the workspace's Usage table.",
        f'CUSTOMER_ID=$(az rest --method get --url "{base}?api-version={WORKSPACE_API}" --query properties.customerId -o tsv)',
        "cat > usage-query.json <<'EOF'",
        json.dumps({"query": USAGE_QUERY}),
        "EOF",
        f'az rest --method post --url "{LOGS}/v1/workspaces/$CUSTOMER_ID/query" --resource "{LOGS}" --body @usage-query.json > usage.json',
    ]
    return "\n".join(lines)


class Client:
    """A small read-only Azure REST client. Tokens come from the environment or the Azure CLI."""

    def __init__(self, arm_token: str | None = None, logs_token: str | None = None, opener=None):
        self._tokens = {ARM: arm_token or os.environ.get("AZURE_ACCESS_TOKEN"), LOGS: logs_token or os.environ.get("AZURE_LOGS_TOKEN")}
        self._open = opener or urllib.request.urlopen

    def token(self, resource: str) -> str:
        if not self._tokens.get(resource):
            try:
                out = subprocess.run(
                    ["az", "account", "get-access-token", "--resource", resource, "--query", "accessToken", "-o", "tsv"],
                    check=True, capture_output=True, text=True,
                )
            except (OSError, subprocess.CalledProcessError) as error:
                raise RuntimeError(
                    "Could not get a token. Sign in with `az login`, or set AZURE_ACCESS_TOKEN "
                    "(and AZURE_LOGS_TOKEN for the usage query)."
                ) from error
            self._tokens[resource] = out.stdout.strip()
        return self._tokens[resource]

    def _request(self, url: str, resource: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method="POST" if body is not None else "GET")
        req.add_header("Authorization", f"Bearer {self.token(resource)}")
        if body is not None:
            req.add_header("Content-Type", "application/json")
        with self._open(req) as response:
            return json.loads(response.read().decode("utf-8"))

    def get_all(self, url: str) -> list:
        """GET a list endpoint and follow nextLink pages."""
        items, next_url = [], url
        while next_url:
            page = self._request(next_url, ARM)
            items.extend(_values(page))
            next_url = page.get("nextLink") if isinstance(page, dict) else None
        return items

    def get(self, url: str):
        return self._request(url, ARM)

    def query(self, customer_id: str, kql: str):
        return self._request(f"{LOGS}/v1/workspaces/{customer_id}/query", LOGS, {"query": kql})


def _why(error: Exception) -> str:
    if isinstance(error, urllib.error.HTTPError):
        if error.code in (401, 403):
            return f"access was refused ({error.code}); the signed-in account needs read access"
        if error.code == 404:
            return "the API answered 404 (not found)"
        return f"the API answered {error.code}"
    return str(error) or error.__class__.__name__


def collect_live(resource_id: str, client: Client | None = None) -> Workspace:
    """Read one workspace through the Azure REST API."""
    ids = parse_workspace_id(resource_id)
    client = client or Client()
    base = f"{ARM}{resource_id}"
    si = f"{base}/providers/Microsoft.SecurityInsights"
    ws = Workspace(name=ids["name"], resource_id=resource_id)
    reads = [
        ("automation_rules", f"{si}/automationRules?api-version={SECURITY_INSIGHTS_API}", "automation rules"),
        ("alert_rules", f"{si}/alertRules?api-version={SECURITY_INSIGHTS_API}", "analytics rules"),
        ("data_connectors", f"{si}/dataConnectors?api-version={SECURITY_INSIGHTS_API}", "data connectors"),
        ("tables", f"{base}/tables?api-version={WORKSPACE_API}", "tables"),
        ("workflows", f"{ARM}/subscriptions/{ids['sub']}/providers/Microsoft.Logic/workflows?api-version={LOGIC_API}", "playbooks (Logic Apps)"),
    ]
    for attr, url, label in reads:
        try:
            setattr(ws, attr, client.get_all(url))
        except Exception as error:  # report the gap and keep going
            ws.gaps.append(f"Could not read {label}: {_why(error)}.")
    try:
        meta = client.get(f"{base}?api-version={WORKSPACE_API}")
        customer_id = (meta.get("properties") or {}).get("customerId")
        if customer_id:
            ws.usage = usage_from_query_result(client.query(customer_id, USAGE_QUERY))
        else:
            ws.gaps.append("The workspace did not report its customerId, so the usage query was skipped.")
    except Exception as error:
        ws.gaps.append(f"Could not run the usage query: {_why(error)}. Classic tables are listed without their recent volume.")
    return ws
