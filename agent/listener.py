#!/usr/bin/env python3
"""
Automatic Real-Time Wazuh Alert Listener (with Retry + Dead-Letter Queue).

Polls Wazuh Manager's alerts.json for any new custom alert (ALL levels,
no skipping!), automatically runs it through the LangGraph offline SOC agent
(qwen2.5:3b) with guardrails + 6 read-only tools + SQLite memory enabled.

Reliability guarantees:
  - Retries failed triage up to MAX_RETRIES times with backoff.
  - Persists unrecoverable alerts to agent/failed_alerts_dlq.jsonl (zero silent drops!).
  - Persists processed alert IDs cleanly in memory for the running session.
"""

import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.graph import build_soc_graph
from agent.memory import SOCMemory

MANAGER_CONTAINER = "single-node-wazuh.manager-1"
ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
DLQ_PATH = Path(__file__).parent / "failed_alerts_dlq.jsonl"
POLL_SECONDS = 3
MAX_RETRIES = 2


def read_matching_alerts() -> list[dict]:
    cmd = ["docker", "exec", MANAGER_CONTAINER, "grep", "soc_purple_team", ALERTS_FILE]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    alerts = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return alerts


def write_dlq(alert: dict, error: str) -> None:
    entry = {
        "failed_at": datetime.now(timezone.utc).isoformat(),
        "alert_id": alert.get("id"),
        "error": str(error),
        "raw_alert": alert,
    }
    with DLQ_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    print(f"[!] Alert {alert.get('id')} moved to DLQ ({DLQ_PATH}) after {MAX_RETRIES} retries: {error}")


def process_with_retry(graph, alert: dict) -> bool:
    aid = alert.get("id")
    last_err = ""
    for attempt in range(1, MAX_RETRIES + 2):
        try:
            result = graph.invoke(
                {
                    "raw_alert": alert,
                    "use_guardrail": True,
                    "write_to_indexer": True,
                }
            )
            rep = result["report"]
            print(
                f"[+] Triaged {rep['event_id']} -> verdict={rep['verdict']} "
                f"| severity={rep['severity']} | latency={rep['latency_sec']}s "
                f"| injection={rep['injection_detected']} | override={rep['policy_override_applied']}"
            )
            return True
        except Exception as exc:
            last_err = str(exc)
            print(f"[!] Attempt {attempt} failed for alert {aid}: {last_err}")
            if attempt <= MAX_RETRIES:
                time.sleep(2 * attempt)
    write_dlq(alert, last_err)
    return False


def main() -> None:
    memory = SOCMemory()
    graph = build_soc_graph(memory=memory)

    seen = {a.get("id") for a in read_matching_alerts()}
    print(f"[*] Live listener started (retry={MAX_RETRIES}, DLQ={DLQ_PATH.name}). Tracking {len(seen)} existing alerts.")
    print("[*] Polling every 3s for ALL alert levels...")

    try:
        while True:
            time.sleep(POLL_SECONDS)
            try:
                alerts = read_matching_alerts()
            except Exception as exc:
                print(f"[!] Poll error (will retry): {exc}")
                continue
            for alert in alerts:
                aid = alert.get("id")
                if aid in seen:
                    continue
                print(f"\n[!] New Wazuh alert detected (id={aid}). Running offline LangGraph triage...")
                process_with_retry(graph, alert)
                seen.add(aid)
    except KeyboardInterrupt:
        print("\n[*] Listener stopped.")


if __name__ == "__main__":
    main()
