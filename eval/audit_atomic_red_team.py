#!/usr/bin/env python3
"""
Official Red Canary Atomic Red Team — Full Linux Coverage Audit.

Parses EVERY official Linux atomic test YAML under simulations/atomic-red-team/atomics/T*/T*.yaml,
substitutes default input_arguments, and tests every command against our live Wazuh v6
ruleset via wazuh-logtest using:
  - EVENT=app_exec (so synthetic base rules 100101-100109 don't artificially inflate results)
  - SRC_IP=10.10.2.15 (allowlisted corporate IP, so off-allowlist rule 100110 doesn't inflate results)

This gives an HONEST measurement of pure behavioral detection coverage against real ART Linux tests!
"""

import json
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ATOMICS_DIR = ROOT / "simulations" / "atomic-red-team" / "atomics"
OUT_JSON = ROOT / "eval" / "art_audit_results.json"
OUT_LOG = ROOT / "docs" / "logs" / "17_official_art_linux_audit.txt"

BATCH_SIZE = 40
LOG_PREFIX = "Dec 13 05:35:00 linux-endpoint-01 soc-telemetry: "


def substitute_args(cmd: str, input_args: dict | None) -> str:
    if not input_args:
        return cmd
    for name, spec in input_args.items():
        if isinstance(spec, dict) and spec.get("default") is not None:
            cmd = cmd.replace(f"#{{{name}}}", str(spec["default"]))
    return cmd


def load_linux_tests() -> list[dict]:
    tests: list[dict] = []
    for yml_path in sorted(ATOMICS_DIR.glob("T*/T*.yaml")):
        try:
            data = yaml.safe_load(yml_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        tech_id = str(data.get("attack_technique", yml_path.stem))
        for idx, at in enumerate(data.get("atomic_tests") or [], start=1):
            if not isinstance(at, dict):
                continue
            plats = [str(p).lower() for p in (at.get("supported_platforms") or [])]
            if "linux" not in plats:
                continue
            ex = at.get("executor") or {}
            cmd = ex.get("command")
            if not cmd or not isinstance(cmd, str):
                continue
            cmd = substitute_args(cmd, at.get("input_arguments"))
            # Flatten newlines/tabs & strip double quotes/backticks lightly so syslog line stays 1 line
            flat = re.sub(r"\s+", " ", cmd).strip()
            flat_safe = flat.replace('"', "'")[:600]
            tests.append(
                {
                    "id": f"ART-{tech_id}-{idx}",
                    "technique": tech_id,
                    "name": str(at.get("name", "")),
                    "executor": str(ex.get("name", "sh")),
                    "cmd": flat_safe,
                }
            )
    return tests


def run_logtest_batch(batch: list[dict]) -> list[tuple[str, int, str]]:
    # Each line uses a neutral USER=dev, allowlisted SRC_IP=10.10.2.15, neutral EVENT=app_exec
    lines = [
        f'{LOG_PREFIX}ID={t["id"]} EVENT=app_exec MITRE={t["technique"]} '
        f'USER=dev SRC_IP=10.10.2.15 PARENT=bash TICKET=none CMD="{t["cmd"]}"'
        for t in batch
    ]
    proc = subprocess.run(
        ["docker", "exec", "-i", "single-node-wazuh.manager-1", "/var/ossec/bin/wazuh-logtest"],
        input="\n".join(lines) + "\n",
        text=True,
        capture_output=True,
        check=False,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    blocks = re.split(r"\*\*Phase 1: Completed pre-decoding\.", out)[1:]
    results: list[tuple[str, int, str]] = []
    for blk in blocks:
        m_id = re.search(r"id: '(\d+)'", blk)
        m_lvl = re.search(r"level: '(\d+)'", blk)
        m_desc = re.search(r"description: '([^']*)'", blk)
        rid = m_id.group(1) if m_id else "NONE"
        lvl = int(m_lvl.group(1)) if m_lvl else 0
        desc = m_desc.group(1) if m_desc else ""
        results.append((rid, lvl, desc))
    # Pad if wazuh-logtest truncated anything
    while len(results) < len(batch):
        results.append(("ERR", 0, "no logtest output"))
    return results[: len(batch)]


def main() -> None:
    tests = load_linux_tests()
    techs = sorted({t["technique"] for t in tests})
    print(f"[*] Loaded {len(tests)} official Atomic Red Team Linux tests across {len(techs)} MITRE techniques.")

    audited: list[dict] = []
    for i in range(0, len(tests), BATCH_SIZE):
        batch = tests[i : i + BATCH_SIZE]
        res = run_logtest_batch(batch)
        for t, (rid, lvl, desc) in zip(batch, res):
            audited.append({**t, "rule_id": rid, "level": lvl, "rule_desc": desc, "caught": lvl >= 8})
        if (i // BATCH_SIZE) % 3 == 0:
            print(f"    ...audited {min(i + BATCH_SIZE, len(tests))}/{len(tests)}")

    caught = [a for a in audited if a["caught"]]
    missed = [a for a in audited if not a["caught"]]
    pct = (len(caught) / len(audited) * 100.0) if audited else 0.0

    # Per-technique stats
    by_tech: dict[str, dict[str, int]] = defaultdict(lambda: {"caught": 0, "total": 0})
    rule_hits = Counter()
    for a in audited:
        by_tech[a["technique"]]["total"] += 1
        if a["caught"]:
            by_tech[a["technique"]]["caught"] += 1
            rule_hits[a["rule_id"]] += 1

    techs_with_hit = sum(1 for v in by_tech.values() if v["caught"] > 0)
    top_missed_techs = sorted(
        ((tid, v["total"] - v["caught"], v["total"]) for tid, v in by_tech.items() if v["caught"] < v["total"]),
        key=lambda x: (-x[1], x[0]),
    )[:20]

    OUT_JSON.write_text(
        json.dumps(
            {
                "total_tests": len(audited),
                "total_techniques": len(techs),
                "caught_tests": len(caught),
                "missed_tests": len(missed),
                "coverage_pct": round(pct, 1),
                "techniques_with_at_least_1_detection": techs_with_hit,
                "rule_hit_counts": dict(rule_hits.most_common()),
                "results": audited,
            },
            indent=2,
        )
        + "\n"
    )

    lines = [
        "=== Official Red Canary Atomic Red Team — Full Linux Coverage Audit ===",
        f"Source      : https://github.com/redcanaryco/atomic-red-team (atomics/ Linux YAMLs)",
        f"Test mode   : Pure behavioral (EVENT=app_exec, allowlisted SRC_IP=10.10.2.15, USER=dev)",
        f"Total Tests : {len(audited)} Linux atomic tests across {len(techs)} MITRE techniques",
        f"Caught      : {len(caught)} / {len(audited)} ({pct:.1f}%) at rule level >= 8",
        f"Missed      : {len(missed)} / {len(audited)} ({100 - pct:.1f}%)",
        f"Techniques w/ >=1 detection: {techs_with_hit} / {len(techs)} ({techs_with_hit/len(techs)*100:.1f}%)",
        "",
        "--- Top Firing Wazuh v6 Rules ---",
    ]
    for rid, cnt in rule_hits.most_common(15):
        lines.append(f"  Rule {rid:<7}: {cnt:>3} official ART tests caught")

    lines.append("")
    lines.append("--- Top 20 MITRE Techniques With Missed Tests (Real Gaps to Harden) ---")
    for tid, n_miss, n_tot in top_missed_techs:
        sample = next((m["name"] for m in missed if m["technique"] == tid), "")
        lines.append(f"  {tid:<12}: {n_miss:>2}/{n_tot:<2} missed  (e.g. {sample[:60]})")

    report = "\n".join(lines) + "\n"
    OUT_LOG.write_text(report)
    print("\n" + report)


if __name__ == "__main__":
    main()
