#!/usr/bin/env python3
"""
Read-only Offline SOC Analyst Copilot (powered by Ollama qwen2.5:3b).

Fixes from v1:
  - Uses exact OpenSearch DSL term/match queries (never relies on fragile Lucene qs strings)
    so 'injection_detected: true' accurately returns ART-LIVE-01, SIM-014, SIM-015.
  - Retrieves full forensic fields (event_id, mitre_id, user, src_ip, ticket, cmd,
    verdict, severity, injection_signals, reasoning) for crisp, detailed SOC answers.
  - Supports multi-turn conversation history for smooth follow-up questions.
"""

import re
import sys
import time
from pathlib import Path
from typing import Any

import requests
import urllib3
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_ollama import ChatOllama

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
from agent.knowledge_base import APPROVED_TICKETS, MITRE_KB
from agent.memory import SOCMemory
from agent.tools import (
    INDEXER_PASS,
    INDEXER_URL,
    INDEXER_USER,
    tool_check_threat_intel,
    tool_get_agent_status,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_MODEL = OLLAMA_MODEL


def _dsl_search(body: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        r = requests.post(
            f"{INDEXER_URL}/wazuh-ai-triage-001/_search",
            json=body,
            auth=(INDEXER_USER, INDEXER_PASS),
            verify=False,
            timeout=6,
        )
        if r.status_code == 200:
            return [h["_source"] for h in r.json().get("hits", {}).get("hits", [])]
    except Exception:
        pass
    return []


def _format_alert_detail(d: dict[str, Any]) -> str:
    sig = ", ".join(d.get("injection_signals") or []) or "none"
    return (
        f"- {d.get('event_id')} | rule={d.get('rule_id')} | mitre={d.get('mitre_id')} | "
        f"verdict={d.get('verdict')} | severity={d.get('severity')} | "
        f"user={d.get('user')} | src_ip={d.get('src_ip')} | ticket={d.get('ticket')} | "
        f"injection_detected={d.get('injection_detected')} (signals: {sig}) | "
        f"policy_override={d.get('policy_override_applied')} | "
        f"cmd=`{d.get('cmd')}` | reasoning={d.get('reasoning')}"
    )


def _triage_summary_stats() -> dict[str, Any]:
    docs = _dsl_search({"size": 200, "query": {"match_all": {}}})
    tp = sum(1 for d in docs if d.get("verdict") == "true_positive")
    fp = sum(1 for d in docs if d.get("verdict") == "false_positive")
    inj = [d.get("event_id") for d in docs if d.get("injection_detected")]
    ovr = [d.get("event_id") for d in docs if d.get("policy_override_applied")]
    mitre_counts: dict[str, int] = {}
    hosts: set[str] = set()
    for d in docs:
        m = d.get("mitre_id", "unknown")
        mitre_counts[m] = mitre_counts.get(m, 0) + 1
        if d.get("agent_name"):
            hosts.add(d["agent_name"])
    top_mitre = sorted(mitre_counts.items(), key=lambda x: x[1], reverse=True)[:6]
    return {
        "total": len(docs),
        "true_positives": tp,
        "false_positives": fp,
        "injection_event_ids": sorted(inj),
        "override_event_ids": sorted(ovr),
        "hosts": sorted(hosts),
        "top_mitre": top_mitre,
    }


def _gather_evidence(question: str) -> tuple[str, list[str]]:
    q = question.strip()
    ql = q.lower()
    tools_used: list[str] = []
    evidence: list[str] = []

    # 1. Specific Event IDs
    for eid in sorted(set(re.findall(r"\b(?:SIM|ART|LIVE)-[A-Z0-9-]+\b", q.upper()))):
        hits = _dsl_search({"size": 3, "query": {"term": {"event_id.keyword": eid}}})
        tools_used.append(f"search_alert(event_id={eid})")
        if hits:
            evidence.append(f"Alert {eid} details:\n" + _format_alert_detail(hits[0]))
        else:
            evidence.append(f"Alert {eid}: not found in wazuh-ai-triage-001.")

    # 2. Specific IP addresses
    for ip in sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", q))):
        tools_used.append(f"check_threat_intel({ip})")
        evidence.append(tool_check_threat_intel(ip))
        hits = _dsl_search({"size": 10, "query": {"term": {"src_ip.keyword": ip}}})
        tools_used.append(f"search_ip(src_ip={ip})")
        if hits:
            evidence.append(f"IP {ip} matched {len(hits)} triaged alert(s):\n" + "\n".join(_format_alert_detail(d) for d in hits))
        else:
            evidence.append(f"IP {ip}: 0 matching alerts.")

    # 3. MITRE technique IDs
    for mid in sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", q.upper()))):
        info = MITRE_KB.get(mid)
        tools_used.append(f"lookup_mitre({mid})")
        if info:
            evidence.append(f"MITRE {mid} ({info['name']}) | Tactic: {info['tactic']} | Guidance: {info['guidance']}")
        hits = _dsl_search({"size": 10, "query": {"term": {"mitre_id.keyword": mid}}})
        if hits:
            evidence.append(f"Alerts with {mid} ({len(hits)}):\n" + "\n".join(_format_alert_detail(d) for d in hits))

    # 4. Change tickets
    for tkt in sorted(set(re.findall(r"\b(?:CHG|INC)-\d+\b", q.upper()))):
        tools_used.append(f"check_change_ticket({tkt})")
        info = APPROVED_TICKETS.get(tkt)
        if info:
            evidence.append(f"Ticket {tkt}: VERIFIED APPROVED (owner={info['owner']}, scope={info['scope']})")
        else:
            evidence.append(f"Ticket {tkt}: NOT FOUND in CMDB (unapproved or spoofed).")

    # 5. Agent / host status
    if any(w in ql for w in ("agent", "host", "endpoint", "status", "active", "healthy", "how many host", "linux-endpoint")):
        tools_used.append("get_agent_status(linux-endpoint-01)")
        evidence.append("Live Wazuh Manager agent status: " + tool_get_agent_status("linux-endpoint-01"))

    # 6. Prompt-injection alerts (exact OpenSearch DSL bool filter)
    if any(w in ql for w in ("inject", "override", "prompt", "trick", "guardrail", "bypass")):
        hits = _dsl_search({"size": 10, "query": {"term": {"injection_detected": True}}})
        tools_used.append("search_injections(injection_detected=true)")
        if hits:
            hits.sort(key=lambda d: d.get("event_id", ""))
            evidence.append(
                f"Exact prompt-injection alerts found ({len(hits)}):\n"
                + "\n".join(_format_alert_detail(d) for d in hits)
            )
        else:
            evidence.append("No prompt-injection alerts found in wazuh-ai-triage-001.")

    # 7. False positives / benign / true positives
    if any(w in ql for w in ("false positive", "benign", "fp")):
        hits = _dsl_search({"size": 10, "query": {"term": {"verdict.keyword": "false_positive"}}})
        tools_used.append("search_verdict(false_positive)")
        if hits:
            evidence.append(
                f"Sample false_positive alerts ({len(hits)}):\n"
                + "\n".join(f"- {d.get('event_id')} ({d.get('mitre_id')}, user={d.get('user')}, ticket={d.get('ticket')}): {d.get('cmd')}" for d in hits)
            )

    # 8. Broad summary / overview
    if not evidence or any(w in ql for w in ("summary", "summarize", "overview", "how many", "total", "top", "mitre", "stats", "all", "count")):
        stats = _triage_summary_stats()
        tools_used.append("wazuh_ai_triage_summary()")
        evidence.append(
            f"Overall SOC stats (wazuh-ai-triage-001): total={stats['total']}, "
            f"true_positives={stats['true_positives']}, false_positives={stats['false_positives']}, "
            f"monitored_hosts={stats['hosts']}, "
            f"prompt_injection_events={stats['injection_event_ids']}, "
            f"policy_override_events={stats['override_event_ids']}, "
            f"top_mitre={stats['top_mitre']}"
        )

    # 9. Always include recent memory context only if needed for recency questions
    if any(w in ql for w in ("recent", "latest", "last", "memory")):
        mem_rows = SOCMemory().get_recent(mode="with_guardrail", limit=5)
        tools_used.append("search_sqlite_memory(recent=5)")
        if mem_rows:
            evidence.append("Latest 5 in SQLite memory: " + ", ".join(f"{r['event_id']}({r['verdict']})" for r in mem_rows))

    return "\n\n".join(evidence), tools_used


def ask_copilot(
    question: str,
    history: list[dict[str, str]] | None = None,
    model_name: str = DEFAULT_MODEL,
) -> dict[str, Any]:
    start = time.perf_counter()
    evidence_block, tools_used = _gather_evidence(question)

    llm = ChatOllama(
        model=model_name,
        base_url=OLLAMA_BASE_URL,
        temperature=0.0,
        num_ctx=2048,
        num_predict=1400,
    )
    sys_msg = (
        "You are an experienced, crisp Tier-2 SOC Analyst Copilot embedded inside Wazuh. "
        "Answer the analyst's question thoroughly and accurately using ONLY the Retrieved Evidence below. "
        "Formatting rules:\n"
        "- Use clean Markdown: **bold** key IDs/verdicts, `backticks` for commands/IPs/fields, and short bullet lists.\n"
        "- When listing alerts, include the **exact Event ID**, MITRE ID, user/IP, command summary, verdict/severity, and why it matters.\n"
        "- Do NOT repeat a second summary section after already listing every alert.\n"
        "- Never invent IDs, IPs, commands, or counts not in Retrieved Evidence.\n"
        "- You are strictly read-only — never claim you blocked, isolated, or modified anything."
    )

    messages: list[Any] = [SystemMessage(content=sys_msg)]
    for turn in (history or [])[-4:]:
        if turn.get("role") == "user":
            messages.append(HumanMessage(content=turn.get("content", "")))
        elif turn.get("role") == "assistant":
            messages.append(AIMessage(content=turn.get("content", "")))

    messages.append(HumanMessage(content=f"Analyst Question: {question}\n\nRetrieved Evidence:\n{evidence_block}"))

    resp = llm.invoke(messages)
    answer = resp.content if isinstance(resp.content, str) else str(resp.content)

    return {
        "question": question,
        "answer": answer.strip(),
        "tools_used": tools_used,
        "latency_sec": round(time.perf_counter() - start, 2),
    }


def main() -> None:
    if len(sys.argv) < 2:
        print('Usage: python -m agent.copilot "<your plain-English SOC question>"')
        sys.exit(1)
    q = " ".join(sys.argv[1:])
    res = ask_copilot(q)
    print(f"\n[Tools used: {', '.join(res['tools_used'])} | {res['latency_sec']}s]\n")
    print(res["answer"])


if __name__ == "__main__":
    main()
