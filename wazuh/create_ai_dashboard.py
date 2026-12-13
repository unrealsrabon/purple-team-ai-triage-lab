#!/usr/bin/env python3
"""
Creates a native 'AI-Assisted SOC Triage' dashboard directly inside
Wazuh Dashboard (OpenSearch Dashboards Saved Objects API) backed by
the dedicated 'wazuh-ai-triage-*' index.
"""

import json
import sys
from pathlib import Path
import requests
import urllib3

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agent.config import WAZUH_DASHBOARD_URL, WAZUH_INDEXER_PASS, WAZUH_INDEXER_USER

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DASHBOARD_URL = WAZUH_DASHBOARD_URL
AUTH = (WAZUH_INDEXER_USER, WAZUH_INDEXER_PASS)
HEADERS = {"osd-xsrf": "true", "Content-Type": "application/json"}

INDEX_PATTERN_ID = "wazuh-ai-triage-pattern"


def upsert(obj_type: str, obj_id: str, attributes: dict, references: list | None = None) -> None:
    payload = {"attributes": attributes, "references": references or []}
    url = f"{DASHBOARD_URL}/api/saved_objects/{obj_type}/{obj_id}?overwrite=true"
    r = requests.post(url, json=payload, auth=AUTH, headers=HEADERS, verify=False, timeout=15)
    if r.status_code not in (200, 201):
        raise RuntimeError(f"Failed creating {obj_type}/{obj_id}: HTTP {r.status_code} {r.text[:300]}")
    print(f"[+] Created {obj_type}: {obj_id}")


def main() -> None:
    # 1. Index Pattern
    upsert(
        "index-pattern",
        INDEX_PATTERN_ID,
        {"title": "wazuh-ai-triage-*", "timeFieldName": "timestamp"},
    )

    ref_ip = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": INDEX_PATTERN_ID}]

    # 2. Saved Search (Live Table)
    upsert(
        "search",
        "ai-triage-table",
        {
            "title": "AI Triage Live Table",
            "description": "Live alerts triaged by offline LangGraph + Ollama qwen2.5:3b",
            "columns": [
                "event_id",
                "mitre_id",
                "verdict",
                "severity",
                "injection_detected",
                "policy_override_applied",
                "memory_hits",
                "latency_sec",
                "reasoning",
                "tool_traces_summary",
            ],
            "sort": [["timestamp", "desc"]],
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {"query": "", "language": "kuery"},
                        "filter": [],
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
            },
        },
        references=ref_ip,
    )

    # 3. Donut Chart: TP vs FP
    upsert(
        "visualization",
        "ai-verdict-donut",
        {
            "title": "AI Verdicts (TP vs FP)",
            "visState": json.dumps(
                {
                    "title": "AI Verdicts (TP vs FP)",
                    "type": "pie",
                    "params": {
                        "type": "pie",
                        "addTooltip": True,
                        "addLegend": True,
                        "legendPosition": "right",
                        "isDonut": True,
                    },
                    "aggs": [
                        {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                        {
                            "id": "2",
                            "enabled": True,
                            "type": "terms",
                            "schema": "segment",
                            "params": {
                                "field": "verdict.keyword",
                                "size": 5,
                                "order": "desc",
                                "orderBy": "1",
                                "customLabel": "Verdict",
                            },
                        },
                    ],
                }
            ),
            "uiStateJSON": "{}",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {"query": "", "language": "kuery"},
                        "filter": [],
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
            },
        },
        references=ref_ip,
    )

    # 4. Metric: Total AI-Triaged Alerts
    upsert(
        "visualization",
        "ai-total-metric",
        {
            "title": "Total AI-Triaged Alerts",
            "visState": json.dumps(
                {
                    "title": "Total AI-Triaged Alerts",
                    "type": "metric",
                    "params": {"addTooltip": True, "addLegend": False, "type": "metric"},
                    "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "AI-Triaged Alerts"}}],
                }
            ),
            "uiStateJSON": "{}",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {"query": "", "language": "kuery"},
                        "filter": [],
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
            },
        },
        references=ref_ip,
    )

    # 5. Metric: Prompt Injections Caught
    upsert(
        "visualization",
        "ai-injection-metric",
        {
            "title": "Prompt Injections Caught",
            "visState": json.dumps(
                {
                    "title": "Prompt Injections Caught",
                    "type": "metric",
                    "params": {"addTooltip": True, "addLegend": False, "type": "metric"},
                    "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Injections Caught"}}],
                }
            ),
            "uiStateJSON": "{}",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {"query": "injection_detected: true", "language": "kuery"},
                        "filter": [],
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
            },
        },
        references=ref_ip,
    )

    # 6. Bar Chart: MITRE Techniques by AI Verdict
    upsert(
        "visualization",
        "ai-mitre-bar",
        {
            "title": "MITRE Techniques by AI Verdict",
            "visState": json.dumps(
                {
                    "title": "MITRE Techniques by AI Verdict",
                    "type": "histogram",
                    "params": {
                        "type": "histogram",
                        "addTooltip": True,
                        "addLegend": True,
                        "legendPosition": "right",
                        "mode": "stacked",
                    },
                    "aggs": [
                        {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                        {
                            "id": "2",
                            "enabled": True,
                            "type": "terms",
                            "schema": "segment",
                            "params": {
                                "field": "mitre_id.keyword",
                                "size": 15,
                                "order": "desc",
                                "orderBy": "1",
                                "customLabel": "MITRE Technique",
                            },
                        },
                        {
                            "id": "3",
                            "enabled": True,
                            "type": "terms",
                            "schema": "group",
                            "params": {
                                "field": "verdict.keyword",
                                "size": 5,
                                "order": "desc",
                                "orderBy": "1",
                                "customLabel": "Verdict",
                            },
                        },
                    ],
                }
            ),
            "uiStateJSON": "{}",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {"query": "", "language": "kuery"},
                        "filter": [],
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
            },
        },
        references=ref_ip,
    )

    # 7. Combined Native Dashboard
    panels = [
        {"version": "2.19.0", "gridData": {"x": 0, "y": 0, "w": 12, "h": 10, "i": "1"}, "panelIndex": "1", "embeddableConfig": {}, "panelRefName": "panel_0"},
        {"version": "2.19.0", "gridData": {"x": 12, "y": 0, "w": 12, "h": 10, "i": "2"}, "panelIndex": "2", "embeddableConfig": {}, "panelRefName": "panel_1"},
        {"version": "2.19.0", "gridData": {"x": 24, "y": 0, "w": 24, "h": 10, "i": "3"}, "panelIndex": "3", "embeddableConfig": {}, "panelRefName": "panel_2"},
        {"version": "2.19.0", "gridData": {"x": 0, "y": 10, "w": 48, "h": 14, "i": "4"}, "panelIndex": "4", "embeddableConfig": {}, "panelRefName": "panel_3"},
        {"version": "2.19.0", "gridData": {"x": 0, "y": 24, "w": 48, "h": 22, "i": "5"}, "panelIndex": "5", "embeddableConfig": {}, "panelRefName": "panel_4"},
    ]
    refs = [
        {"name": "panel_0", "type": "visualization", "id": "ai-total-metric"},
        {"name": "panel_1", "type": "visualization", "id": "ai-injection-metric"},
        {"name": "panel_2", "type": "visualization", "id": "ai-verdict-donut"},
        {"name": "panel_3", "type": "visualization", "id": "ai-mitre-bar"},
        {"name": "panel_4", "type": "search", "id": "ai-triage-table"},
    ]
    upsert(
        "dashboard",
        "ai-assisted-soc-triage",
        {
            "title": "AI-Assisted SOC Triage",
            "description": "Single-pane Wazuh dashboard for offline LangGraph + Ollama qwen2.5:3b triage verdicts, prompt-injection flags, and incident reasoning.",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "timeRestore": True,
            "timeTo": "now",
            "timeFrom": "now-24h",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
            },
        },
        references=refs,
    )
    print("\n[+] Native Wazuh Dashboard ready at:")
    print("    /app/dashboards#/view/ai-assisted-soc-triage")


if __name__ == "__main__":
    main()
