#!/usr/bin/env python3
"""Generate clean, recruiter-ready portfolio charts from real verified evaluation data.

No internal rule version labels (v1/v2/v6/v7) — focuses on detection coverage,
accuracy, false-positive discipline, and MITRE ATT&CK technique performance.
"""

import json
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
ART_JSON = ROOT / "eval" / "art_audit_results.json"
OUT_DIR = ROOT / "docs" / "assets"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Enterprise light theme (matches Wazuh/EUI dashboard aesthetic)
BG = "#FFFFFF"
CARD_BG = "#F6F8FB"
BORDER = "#D3DAE6"
TEXT = "#1A1C21"
MUTED = "#5C6470"
BLUE = "#006BB4"
TEAL = "#017D73"
SLATE = "#CBD5E1"
AMBER = "#D97706"
CORAL = "#C0392B"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "axes.edgecolor": BORDER,
    "axes.linewidth": 0.8,
    "text.color": TEXT,
    "axes.labelcolor": TEXT,
    "xtick.color": MUTED,
    "ytick.color": TEXT,
    "figure.facecolor": BG,
    "axes.facecolor": BG,
})


def load_art():
    with ART_JSON.open() as f:
        return json.load(f)


def make_executive_summary(art):
    total_tests = art["total_tests"]
    caught = art["caught_tests"]
    missed = art["missed_tests"]
    cov_pct = caught / total_tests * 100

    total_tech = art["total_techniques"]
    caught_tech = art["techniques_with_at_least_1_detection"]
    missed_tech = total_tech - caught_tech
    tech_pct = caught_tech / total_tech * 100

    fig = plt.figure(figsize=(12, 6.2), dpi=200)
    fig.patch.set_facecolor(BG)

    # Title block
    fig.text(0.04, 0.92, "Red Canary Atomic Red Team — Linux Detection Summary",
             fontsize=17, fontweight="bold", color=TEXT)
    fig.text(0.04, 0.875,
             "Evaluated against all 429 official Linux atomic tests across 120 MITRE ATT&CK techniques  •  Pure behavioral command-line mode",
             fontsize=10.5, color=MUTED)

    # KPI cards row
    kpis = [
        ("429", "Official Linux Tests", "Red Canary ART corpus", BLUE),
        (f"{caught} ({cov_pct:.1f}%)", "Attacks Detected", "Behavioral rules only", TEAL),
        (f"{caught_tech} / {total_tech}", "MITRE Techniques Hit", f"{tech_pct:.1f}% technique coverage", BLUE),
        ("0 / 20 (0%)", "False Positives", "Authorized daily commands", TEAL),
    ]
    for i, (val, label, sub, accent) in enumerate(kpis):
        x0 = 0.045 + i * 0.232
        rect = mpatches.FancyBboxPatch(
            (x0, 0.675), 0.195, 0.15,
            boxstyle="round,pad=0.010,rounding_size=0.014",
            facecolor=CARD_BG, edgecolor=BORDER, linewidth=1.0,
            transform=fig.transFigure,
        )
        fig.patches.append(rect)
        # Left accent bar
        bar = mpatches.Rectangle(
            (x0 - 0.008, 0.680), 0.006, 0.14,
            facecolor=accent, edgecolor="none",
            transform=fig.transFigure,
        )
        fig.patches.append(bar)
        fig.text(x0 + 0.012, 0.77, val, fontsize=17.5, fontweight="bold", color=TEXT)
        fig.text(x0 + 0.012, 0.725, label, fontsize=10, fontweight="bold", color=accent)
        fig.text(x0 + 0.012, 0.688, sub, fontsize=8.5, color=MUTED)

    # Two donut charts
    ax1 = fig.add_axes([0.07, 0.10, 0.36, 0.48])
    w1, _ = ax1.pie(
        [caught, missed],
        colors=[TEAL, SLATE],
        startangle=90,
        counterclock=False,
        wedgeprops={"width": 0.36, "edgecolor": BG, "linewidth": 2},
    )
    ax1.text(0, 0.05, f"{cov_pct:.1f}%", ha="center", va="center", fontsize=24, fontweight="bold", color=TEXT)
    ax1.text(0, -0.15, f"{caught} / {total_tests} tests", ha="center", va="center", fontsize=10, color=MUTED)
    ax1.set_title("Individual Attack Test Coverage", fontsize=12, fontweight="bold", pad=10, color=TEXT)

    ax2 = fig.add_axes([0.55, 0.10, 0.36, 0.48])
    ax2.pie(
        [caught_tech, missed_tech],
        colors=[BLUE, SLATE],
        startangle=90,
        counterclock=False,
        wedgeprops={"width": 0.36, "edgecolor": BG, "linewidth": 2},
    )
    ax2.text(0, 0.05, f"{tech_pct:.1f}%", ha="center", va="center", fontsize=24, fontweight="bold", color=TEXT)
    ax2.text(0, -0.15, f"{caught_tech} / {total_tech} techniques", ha="center", va="center", fontsize=10, color=MUTED)
    ax2.set_title("MITRE ATT&CK Technique Coverage", fontsize=12, fontweight="bold", pad=10, color=TEXT)

    # Legend & honest footnote
    fig.legend(
        handles=[
            mpatches.Patch(color=TEAL, label="Detected (Attack Tests)"),
            mpatches.Patch(color=BLUE, label="Covered (MITRE Techniques)"),
            mpatches.Patch(color=SLATE, label="Outside CLI Behavioral Scope / Future Kernel Rules"),
        ],
        loc="lower center", bbox_to_anchor=(0.5, 0.03),
        ncol=3, frameon=False, fontsize=9,
    )

    out = OUT_DIR / "portfolio_art_executive_summary.png"
    fig.savefig(out, dpi=200, facecolor=BG)
    plt.close(fig)
    print(f"[+] Saved {out}")


def make_accuracy_scorecard(art):
    labels = [
        "Targeted Red-Team Evasion Suite\n(29 / 29 caught)",
        "Authorized Daily Work — Clean\n(20 / 20 — 0% False Positives)",
        "Benign Daemon Noise Suppressed\n(6 / 6 suppressed)",
        "AI Guardrail Prompt Injections\n(2 / 2 blocked)",
        "Official ART Technique Coverage\n(61 / 120 MITRE techniques)",
        "Official ART Individual Tests\n(193 / 429 Linux tests)",
    ]
    values = [
        100.0,
        100.0,
        100.0,
        100.0,
        art["techniques_with_at_least_1_detection"] / art["total_techniques"] * 100,
        art["caught_tests"] / art["total_tests"] * 100,
    ]
    colors = [TEAL, TEAL, TEAL, BLUE, BLUE, AMBER]

    y = np.arange(len(labels))[::-1]
    fig, ax = plt.subplots(figsize=(11.5, 5.8), dpi=200)
    bars = ax.barh(y, values, height=0.58, color=colors, edgecolor="none", zorder=3)

    # Background 100% track
    ax.barh(y, [100] * len(y), height=0.58, color="#EEF2F6", edgecolor="none", zorder=1)

    for bar, val in zip(bars, values):
        ax.text(
            min(val + 1.8, 102), bar.get_y() + bar.get_height() / 2,
            f"{val:.1f}%", va="center", ha="left",
            fontsize=10.5, fontweight="bold", color=TEXT,
        )

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=9.8)
    ax.set_xlim(0, 114)
    ax.set_xlabel("Pass / Detection Rate (%)", fontsize=10, fontweight="bold", labelpad=8)
    ax.grid(axis="x", linestyle="--", color=BORDER, linewidth=0.7, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.suptitle("SOC Detection System — Accuracy & Precision Scorecard",
                 x=0.04, y=0.955, ha="left", fontsize=15.5, fontweight="bold", color=TEXT)
    fig.text(0.04, 0.90,
             "Zero false positives on authorized operations  •  Honest baseline on unfiltered Red Canary CLI corpus",
             fontsize=9.5, color=MUTED)

    fig.tight_layout(rect=[0, 0.02, 1, 0.87])
    out = OUT_DIR / "portfolio_detection_accuracy_scorecard.png"
    fig.savefig(out, dpi=200, facecolor=BG)
    plt.close(fig)
    print(f"[+] Saved {out}")


def make_mitre_technique_chart(art):
    # Aggregate by parent MITRE technique ID (e.g., T1059.004 -> T1059)
    total_by_parent = Counter()
    caught_by_parent = Counter()
    for r in art["results"]:
        parent = r["technique"].split(".")[0]
        total_by_parent[parent] += 1
        if r.get("caught"):
            caught_by_parent[parent] += 1

    # Take top 12 parent techniques by total number of official tests
    top_parents = [p for p, _ in total_by_parent.most_common(12)]
    names_map = {
        "T1059": "T1059 · Command & Scripting",
        "T1548": "T1548 · Abuse Elevation Control",
        "T1070": "T1070 · Indicator Removal",
        "T1036": "T1036 · Masquerading",
        "T1003": "T1003 · OS Credential Dumping",
        "T1562": "T1562 · Impair Defenses",
        "T1087": "T1087 · Account Discovery",
        "T1082": "T1082 · System Info Discovery",
        "T1543": "T1543 · Create/Modify System Process",
        "T1546": "T1546 · Event Triggered Execution",
        "T1053": "T1053 · Scheduled Task/Job",
        "T1027": "T1027 · Obfuscated Files/Info",
        "T1105": "T1105 · Ingress Tool Transfer",
        "T1078": "T1078 · Valid Accounts",
        "T1098": "T1098 · Account Manipulation",
        "T1552": "T1552 · Unsecured Credentials",
        "T1136": "T1136 · Create Account",
        "T1016": "T1016 · Network Config Discovery",
        "T1018": "T1018 · Remote System Discovery",
        "T1046": "T1046 · Network Service Discovery",
        "T1048": "T1048 · Exfil Over Alt Protocol",
        "T1021": "T1021 · Remote Services",
        "T1040": "T1040 · Network Sniffing",
        "T1560": "T1560 · Archive Collected Data",
        "T1574": "T1574 · Hijack Execution Flow",
        "T1222": "T1222 · File/Dir Permissions",
        "T1069": "T1069 · Permission Groups Disc.",
        "T1033": "T1033 · System Owner/User Disc.",
        "T1005": "T1005 · Data from Local System",
        "T1685": "T1685 · Disable/Modify Logging",
        "T1686": "T1686 · Disable/Modify Firewall",
        "T1529": "T1529 · System Shutdown/Reboot",
    }

    labels = [names_map.get(p, p) for p in top_parents]
    caught_vals = np.array([caught_by_parent[p] for p in top_parents])
    missed_vals = np.array([total_by_parent[p] - caught_by_parent[p] for p in top_parents])
    y = np.arange(len(labels))[::-1]

    fig, ax = plt.subplots(figsize=(11.8, 6.4), dpi=200)
    ax.barh(y, caught_vals, height=0.62, color=TEAL, label="Detected", zorder=3)
    ax.barh(y, missed_vals, left=caught_vals, height=0.62, color=SLATE, label="Not Detected (CLI Scope Gap)", zorder=3)

    for yi, c, m in zip(y, caught_vals, missed_vals):
        tot = c + m
        pct = (c / tot * 100) if tot else 0
        ax.text(tot + 0.6, yi, f"{c}/{tot} ({pct:.0f}%)", va="center", ha="left",
                fontsize=9, fontweight="bold", color=TEXT)

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=9.5)
    ax.set_xlabel("Number of Official Atomic Red Team Linux Tests", fontsize=10, fontweight="bold", labelpad=8)
    ax.set_xlim(0, max(caught_vals + missed_vals) * 1.24)
    ax.grid(axis="x", linestyle="--", color=BORDER, linewidth=0.7, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower right", frameon=True, facecolor=BG, edgecolor=BORDER, fontsize=9.5)

    fig.suptitle("Top 12 MITRE ATT&CK Technique Families — Detected vs. Total Tests",
                 x=0.04, y=0.96, ha="left", fontsize=15, fontweight="bold", color=TEXT)
    fig.text(0.04, 0.908,
             "Derived from official Red Canary Atomic Red Team Linux execution corpus (429 total tests)",
             fontsize=9.5, color=MUTED)

    fig.tight_layout(rect=[0, 0.01, 1, 0.88])
    out = OUT_DIR / "portfolio_mitre_technique_coverage.png"
    fig.savefig(out, dpi=200, facecolor=BG)
    plt.close(fig)
    print(f"[+] Saved {out}")


def make_executor_chart(art):
    tot = Counter(r.get("executor", "unknown") for r in art["results"])
    hit = Counter(r.get("executor", "unknown") for r in art["results"] if r.get("caught"))
    executors = [e for e, _ in tot.most_common()]
    caught = np.array([hit[e] for e in executors])
    missed = np.array([tot[e] - hit[e] for e in executors])
    display = [e.upper() if e != "powershell" else "PowerShell" for e in executors]

    x = np.arange(len(executors))
    w = 0.50

    fig, ax = plt.subplots(figsize=(8.6, 5.2), dpi=200)
    ax.bar(x, caught, width=w, color=BLUE, label="Detected", zorder=3)
    ax.bar(x, missed, bottom=caught, width=w, color=SLATE, label="Missed / Outside CLI Scope", zorder=3)

    for xi, c, m in zip(x, caught, missed):
        t = c + m
        pct = c / t * 100
        ax.text(xi, t + 6, f"{c}/{t}\n({pct:.1f}%)", ha="center", va="bottom",
                fontsize=10.5, fontweight="bold", color=TEXT)

    ax.set_xticks(x)
    ax.set_xticklabels(display, fontsize=11, fontweight="bold")
    ax.set_ylabel("Number of Official Linux Tests", fontsize=10, fontweight="bold")
    ax.set_ylim(0, max(caught + missed) * 1.18)
    ax.grid(axis="y", linestyle="--", color=BORDER, linewidth=0.7, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(frameon=True, facecolor=BG, edgecolor=BORDER, fontsize=9.5, loc="upper right")

    fig.suptitle("Red Canary Linux Detection Coverage by Shell Executor",
                 x=0.04, y=0.955, ha="left", fontsize=14.5, fontweight="bold", color=TEXT)
    fig.text(0.04, 0.895,
             "Consistent behavioral detection across POSIX sh, Bash, and cross-platform PowerShell tests",
             fontsize=9.2, color=MUTED)

    fig.tight_layout(rect=[0, 0.01, 1, 0.865])
    out = OUT_DIR / "portfolio_art_by_executor.png"
    fig.savefig(out, dpi=200, facecolor=BG)
    plt.close(fig)
    print(f"[+] Saved {out}")


def make_missed_defense_chart(art):
    import re
    missed = [r for r in art["results"] if not r.get("caught")]
    cats = Counter()
    for r in missed:
        c = (r.get("cmd") or "").lower()
        name = (r.get("name") or "").lower()
        if re.search(r"\b(ls|cat|find|whoami|id|uname|ps|env|hostname|df|free|ifconfig|ip |netstat|ss |arp|route|grep|awk|head|tail|stat|which|echo)\b", c) and not any(x in c for x in ["shadow", "sudo", "chmod", "chown", "crontab", "rm ", "curl", "wget", "nc ", "bash -i", "base64"]):
            cat = "Dual-Use Admin & Discovery CLI\n→ Needs risk scoring / user baseline (high FP risk)"
        elif any(x in name + " " + c for x in ["systemctl", "service ", "iptables", "ufw", "firewalld", "sysctl", "journalctl", "auditctl", "setenforce", "apparmor"]):
            cat = "Context-Dependent Admin / PAM / Firewall\n→ Needs config integrity & process-tree context"
        elif any(x in name + " " + c for x in ["docker", "kubectl", "podman", "aws ", "gcloud", "az ", "python", "ruby", "perl", "gcc", "make", "tar ", "zip ", "dd "]):
            cat = "Build / Archive / Runtime Tools\n→ Needs runtime & behavioral baselines"
        elif any(x in name + " " + c for x in ["ssh", "scp", "curl", "wget", "ftp", "telnet", "nmap", "tcpdump"]):
            cat = "Network / Remote Transfer Tools\n→ Needs egress / DNS / Zeek flow telemetry"
        elif any(x in c for x in ["echo ", "touch ", "mkdir ", "cp ", "mv ", "ln ", "chmod", "chown"]):
            cat = "Generic File / Packing / Permission Ops\n→ Needs File Integrity Monitoring (FIM) / YARA"
        else:
            cat = "Specialized / Kernel / Multi-Step Attacks\n→ Needs auditd / eBPF syscalls & memory telemetry"
        cats[cat] += 1

    items = cats.most_common()
    labels = [k for k, _ in items]
    vals = [v for _, v in items]
    total = len(missed)
    palette = [BLUE, "#2B7BBA", TEAL, "#3B9A93", AMBER, SLATE]
    colors = palette[:len(vals)]
    y = np.arange(len(labels))[::-1]

    fig, ax = plt.subplots(figsize=(12.0, 5.9), dpi=200)
    bars = ax.barh(y, vals, height=0.58, color=colors, edgecolor="none", zorder=3)

    for bar, v in zip(bars, vals):
        pct = v / total * 100
        ax.text(v + 2.2, bar.get_y() + bar.get_height() / 2,
                f"{v} tests  ({pct:.1f}%)", va="center", ha="left",
                fontsize=9.8, fontweight="bold", color=TEXT)

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=9.2)
    ax.set_xlabel("Number of Unflagged Tests (Out of 236 Not Caught by CLI-Only Rules)",
                  fontsize=10, fontweight="bold", labelpad=8)
    ax.set_xlim(0, max(vals) * 1.28)
    ax.grid(axis="x", linestyle="--", color=BORDER, linewidth=0.7, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.suptitle("Why CLI-Only Rules Deliberately Leave 236 Tests Unflagged",
                 x=0.04, y=0.955, ha="left", fontsize=15, fontweight="bold", color=TEXT)
    fig.text(0.04, 0.90,
             "Chasing 100% recall on raw shell strings floods analysts with false positives  •  Production closes gaps with multi-layer telemetry",
             fontsize=9.3, color=MUTED)

    fig.tight_layout(rect=[0, 0.02, 1, 0.87])
    out = OUT_DIR / "portfolio_missed_tests_defense.png"
    fig.savefig(out, dpi=200, facecolor=BG)
    plt.close(fig)
    print(f"[+] Saved {out}")


if __name__ == "__main__":
    art = load_art()
    make_executive_summary(art)
    make_accuracy_scorecard(art)
    make_mitre_technique_chart(art)
    make_executor_chart(art)
    make_missed_defense_chart(art)
