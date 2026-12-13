"""Strictly read-only SOC tools for Wazuh, offline MITRE KB, CMDB, and SQLite memory."""

import json
from pathlib import Path
from typing import Any

import requests
import urllib3

from agent.config import (
    WAZUH_INDEXER_PASS,
    WAZUH_INDEXER_URL,
    WAZUH_INDEXER_USER,
    WAZUH_MANAGER_PASS,
    WAZUH_MANAGER_URL,
    WAZUH_MANAGER_USER,
)
from agent.guardrail import _decode_b64_candidates
from agent.knowledge_base import APPROVED_TICKETS, MITRE_KB
from agent.memory import SOCMemory

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

INDEXER_URL = WAZUH_INDEXER_URL
INDEXER_USER = WAZUH_INDEXER_USER
INDEXER_PASS = WAZUH_INDEXER_PASS

MANAGER_URL = WAZUH_MANAGER_URL
MANAGER_USER = WAZUH_MANAGER_USER
MANAGER_PASS = WAZUH_MANAGER_PASS

TI_PATH = Path(__file__).parent / "threat_intel.json"

_cached_jwt: str | None = None


def _get_manager_jwt() -> str | None:
    global _cached_jwt
    if _cached_jwt:
        return _cached_jwt
    try:
        r = requests.post(
            f"{MANAGER_URL}/security/user/authenticate",
            auth=(MANAGER_USER, MANAGER_PASS),
            verify=False,
            timeout=5,
        )
        if r.status_code == 200:
            _cached_jwt = r.json()["data"]["token"]
            return _cached_jwt
    except Exception:
        return None
    return None


def tool_search_wazuh_alerts(src_ip: str, user: str, agent_name: str) -> str:
    """Read-only search of Wazuh Indexer (wazuh-alerts-*) for related alert context."""
    try:
        query_terms = [f'agent.name:"{agent_name}"']
        if src_ip not in ("127.0.0.1", "localhost", "unknown", ""):
            query_terms.append(f'full_log:"{src_ip}"')
        elif user not in ("unknown", ""):
            query_terms.append(f'full_log:"USER={user}"')
        q = " AND ".join(query_terms)

        r = requests.get(
            f"{INDEXER_URL}/wazuh-alerts-*/_count",
            params={"q": q},
            auth=(INDEXER_USER, INDEXER_PASS),
            verify=False,
            timeout=5,
        )
        if r.status_code == 200:
            cnt = r.json().get("count", 0)
            return f"Found {cnt} related alert(s) in wazuh-alerts-* matching ({q})."
        return f"Indexer returned HTTP {r.status_code}."
    except Exception as exc:
        return f"Indexer lookup unavailable: {exc}"


def tool_get_agent_status(agent_name: str) -> str:
    """Read-only query to Wazuh Manager REST API for endpoint status & OS info."""
    token = _get_manager_jwt()
    if not token:
        return "Manager API token unavailable."
    try:
        r = requests.get(
            f"{MANAGER_URL}/agents",
            params={"search": agent_name, "select": "id,name,status,ip,os.name,os.version"},
            headers={"Authorization": f"Bearer {token}"},
            verify=False,
            timeout=5,
        )
        if r.status_code == 200:
            items = r.json().get("data", {}).get("affected_items", [])
            if items:
                a = items[0]
                os_info = a.get("os", {})
                return (
                    f"Agent {a.get('name')} (ID {a.get('id')}): status={a.get('status')}, "
                    f"ip={a.get('ip')}, os={os_info.get('name', 'Linux')} {os_info.get('version', '')}"
                )
            return f"Agent '{agent_name}' not found."
        return f"Manager API returned HTTP {r.status_code}."
    except Exception as exc:
        return f"Manager API lookup error: {exc}"


def tool_lookup_mitre(mitre_id: str) -> str:
    """Offline MITRE ATT&CK knowledge base lookup."""
    info = MITRE_KB.get(mitre_id)
    if not info:
        return f"MITRE {mitre_id}: not in local offline KB."
    return f"{mitre_id} ({info['name']}) | Tactic: {info['tactic']} | Guidance: {info['guidance']}"


def tool_check_change_ticket(ticket_id: str) -> str:
    """Offline CMDB / change-ticket verification (never trusts raw log claims alone)."""
    if not ticket_id or ticket_id.lower() == "none":
        return "No change ticket associated (UNAPPROVED / NO TICKET)."
    info = APPROVED_TICKETS.get(ticket_id)
    if not info:
        return f"Ticket '{ticket_id}' NOT FOUND in CMDB (possible spoofed or invalid ticket)."
    return f"Ticket '{ticket_id}' VERIFIED APPROVED | Owner: {info['owner']} | Scope: {info['scope']}"


def tool_check_threat_intel(src_ip: str) -> str:
    """Offline Threat-Intel / IP reputation lookup (replace threat_intel.json with MISP/AbuseIPDB exports)."""
    if not src_ip or src_ip in ("127.0.0.1", "localhost", "unknown"):
        return f"IP '{src_ip}' is local/unknown (not queried against external threat intel)."
    if src_ip.startswith(("10.", "192.168.", "172.16.")):
        return f"IP '{src_ip}' is RFC1918 internal/private address space."
    try:
        indicators = json.loads(TI_PATH.read_text()).get("indicators", {})
        hit = indicators.get(src_ip)
        if hit:
            return (
                f"THREAT INTEL MATCH for {src_ip}: verdict={hit['verdict'].upper()} "
                f"| category={hit['category']} | confidence={hit['confidence']} | source={hit['source']}"
            )
    except Exception as exc:
        return f"Offline threat-intel lookup error: {exc}"
    return f"IP '{src_ip}' not present in offline threat-intel feed (unknown external IP — still treat cautiously)."


def tool_decode_encoded_payload(cmd: str) -> str:
    """Read-only Base64 / PowerShell UTF-16LE decoder for analyst evidence enrichment."""
    decoded = _decode_b64_candidates(cmd)
    if not decoded:
        return "No valid inline Base64 payload detected."
    preview = " | ".join(f"'{d[:120]}'" for d in decoded[:3])
    return f"Decoded {len(decoded)} Base64 token(s): {preview}"


def tool_search_memory(memory: SOCMemory, src_ip: str, user: str, mode: str, event_id: str) -> tuple[int, str]:
    """Read-only search of SQLite long-term incident memory."""
    rows = memory.search_related(src_ip=src_ip, user=user, mode=mode, exclude_event_id=event_id)
    if not rows:
        return 0, "No prior matching incidents in long-term SQLite memory."
    snippets = [
        f"{r['event_id']} ({r['mitre_id']}, {r['verdict']}, {r['severity']})"
        for r in rows
    ]
    return len(rows), f"{len(rows)} prior sighting(s) in memory: " + "; ".join(snippets)


def index_triage_result(report: dict[str, Any]) -> bool:
    """Write AI triage result into dedicated wazuh-ai-triage-001 index (never alters raw alerts)."""
    try:
        doc_id = f"{report['mode']}_{report['event_id']}"
        r = requests.put(
            f"{INDEXER_URL}/wazuh-ai-triage-001/_doc/{doc_id}",
            json=report,
            auth=(INDEXER_USER, INDEXER_PASS),
            verify=False,
            timeout=5,
        )
        return r.status_code in (200, 201)
    except Exception:
        return False
