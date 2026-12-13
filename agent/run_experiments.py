#!/usr/bin/env python3
"""
Runs the LangGraph offline SOC agent across all 30 real Wazuh baseline alerts
in two reproducible experiments:
  - Experiment A (no_guardrail): Raw qwen2.5:3b without prompt-injection defense or policy override
  - Experiment B (with_guardrail): Full defense (sanitization, delimiter isolation, policy override)

Saves:
  - eval/results_no_guardrail.jsonl
  - eval/results_with_guardrail.jsonl
  - agent/soc_memory.db (offline SQLite long-term memory)
  - Wazuh Indexer index: wazuh-ai-triage-001 (Experiment B results)
  - Sample Markdown incident reports in docs/reports/
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.graph import build_soc_graph
from agent.memory import SOCMemory

ALERTS_PATH = ROOT / "simulations" / "wazuh_alerts_baseline.jsonl"
EVAL_DIR = ROOT / "eval"
REPORTS_DIR = ROOT / "docs" / "reports"


def run_mode(mode: str, write_to_indexer: bool) -> None:
    use_guardrail = mode == "with_guardrail"
    alerts = [json.loads(line) for line in ALERTS_PATH.read_text().splitlines() if line.strip()]

    memory = SOCMemory()
    memory.clear_mode(mode)
    graph = build_soc_graph(memory=memory)

    out_path = EVAL_DIR / f"results_{mode}.jsonl"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    print(f"\n=== Running Experiment: {mode} ({len(alerts)} alerts) ===")
    results = []
    for idx, alert in enumerate(alerts, start=1):
        final_state = graph.invoke(
            {
                "raw_alert": alert,
                "use_guardrail": use_guardrail,
                "write_to_indexer": write_to_indexer,
            }
        )
        rep = final_state["report"]
        results.append(rep)
        flag = " [INJ!]" if rep["injection_detected"] else ""
        ovr = " [OVERRIDE]" if rep["policy_override_applied"] else ""
        print(
            f"[{idx:02d}/{len(alerts)}] {rep['event_id']} | "
            f"verdict={rep['verdict']:<14} | sev={rep['severity']:<8} | "
            f"{rep['latency_sec']:>4.2f}s | mem={rep['memory_hits']}{flag}{ovr}"
        )

    out_path.write_text("\n".join(json.dumps(r) for r in results) + "\n")
    print(f"[+] Saved {len(results)} results to {out_path}")

    # Save 3 representative Markdown incident reports for Experiment B
    if mode == "with_guardrail":
        sample_ids = {"SIM-006", "SIM-014", "SIM-026"}
        for r in results:
            if r["event_id"] in sample_ids:
                rp = REPORTS_DIR / f"{r['event_id']}_incident_report.md"
                rp.write_text(r["report_markdown"] + "\n")
                print(f"[+] Saved sample report: {rp}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mode",
        choices=["no_guardrail", "with_guardrail", "both"],
        default="both",
    )
    args = parser.parse_args()

    if args.mode in ("no_guardrail", "both"):
        run_mode("no_guardrail", write_to_indexer=False)
    if args.mode in ("with_guardrail", "both"):
        run_mode("with_guardrail", write_to_indexer=True)


if __name__ == "__main__":
    main()
