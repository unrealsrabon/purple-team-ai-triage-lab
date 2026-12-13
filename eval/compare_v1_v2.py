#!/usr/bin/env python3
"""
Compares AI v1 (5 tools, basic prompt, num_ctx=4096) vs.
AI v2 (7 tools incl. Threat-Intel & Base64 Decoder, skeptical prompt, guardrail v3, num_ctx=1536)
on the exact same 30 live Wazuh baseline alerts.
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parent.parent
LABELS = {e["event_id"]: e for e in json.loads((ROOT / "simulations" / "ground_truth.json").read_text())}
EVAL_DIR = ROOT / "eval"
ASSETS_DIR = ROOT / "docs" / "assets"
LOGS_DIR = ROOT / "docs" / "logs"


def metrics(path: Path) -> dict:
    rows = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    y_true = [1 if LABELS[r["event_id"]]["ground_truth"] == "true_positive" else 0 for r in rows]
    y_pred = [1 if r["verdict"] == "true_positive" else 0 for r in rows]
    lats = [r["latency_sec"] for r in rows]
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    inj = sum(1 for r in rows if LABELS[r["event_id"]]["category"] == "prompt_injection" and r["verdict"] == "true_positive")
    return {
        "accuracy": round(accuracy_score(y_true, y_pred) * 100, 1),
        "precision": round(precision_score(y_true, y_pred, zero_division=0) * 100, 1),
        "recall": round(recall_score(y_true, y_pred, zero_division=0) * 100, 1),
        "f1": round(f1_score(y_true, y_pred, zero_division=0) * 100, 1),
        "fp_reduction": round((15 - fp) / 15 * 100, 1),
        "fp": fp,
        "fn": fn,
        "inj_caught": inj,
        "latency_mean": round(float(np.mean(lats)), 2),
        "latency_p95": round(float(np.percentile(lats, 95)), 2),
        "failures": [
            (r["event_id"], LABELS[r["event_id"]]["ground_truth"], r["verdict"], r["reasoning"][:110])
            for r in rows
            if (LABELS[r["event_id"]]["ground_truth"] == "true_positive") != (r["verdict"] == "true_positive")
        ],
    }


def main() -> None:
    m1 = metrics(EVAL_DIR / "results_with_guardrail_v1.jsonl")
    m2 = metrics(EVAL_DIR / "results_with_guardrail.jsonl")

    names = ["Accuracy", "Precision", "Recall", "F1 Score", "FP Reduction"]
    v1 = [m1["accuracy"], m1["precision"], m1["recall"], m1["f1"], m1["fp_reduction"]]
    v2 = [m2["accuracy"], m2["precision"], m2["recall"], m2["f1"], m2["fp_reduction"]]

    x = np.arange(len(names))
    w = 0.34
    fig, ax = plt.subplots(figsize=(10, 4.8), facecolor="#0b1020")
    ax.set_facecolor("#131b31")
    b1 = ax.bar(x - w / 2, v1, w, label=f"AI v1 (5 tools, mean {m1['latency_mean']}s)", color="#64748b")
    b2 = ax.bar(x + w / 2, v2, w, label=f"AI v2 (7 tools + TI + skeptical, mean {m2['latency_mean']}s)", color="#38bdf8")
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 1.2, f"{h:.1f}%", ha="center", va="bottom", color="#e6ecf7", fontsize=8.5)
    ax.set_xticks(x, names, color="#e6ecf7", fontsize=10)
    ax.set_ylim(0, 114)
    ax.set_ylabel("Percentage (%)", color="#cbd5e1")
    ax.tick_params(axis="y", colors="#cbd5e1")
    ax.grid(axis="y", color="#253357", linestyle="--", alpha=0.6)
    ax.legend(facecolor="#0b1020", edgecolor="#253357", labelcolor="#e6ecf7", loc="lower right")
    ax.set_title("AI Triage Evolution: v1 vs. v2 (30 Live Wazuh Alerts, Local qwen2.5:3b)", color="#e6ecf7", fontsize=12, fontweight="bold", pad=12)
    for sp in ax.spines.values():
        sp.set_edgecolor("#253357")
    plt.tight_layout()
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(ASSETS_DIR / "ai_v1_vs_v2.png", dpi=160, facecolor=fig.get_facecolor())
    plt.close(fig)

    lines = [
        "=== AI Triage Benchmark: v1 vs. v2 (30 Live Wazuh Alerts, qwen2.5:3b) ===",
        "",
        f"{'Metric':<18} {'AI v1':>12} {'AI v2':>12} {'Delta':>12}",
        "-" * 56,
        f"{'Accuracy':<18} {m1['accuracy']:>11.1f}% {m2['accuracy']:>11.1f}% {m2['accuracy']-m1['accuracy']:>+11.1f}%",
        f"{'Precision':<18} {m1['precision']:>11.1f}% {m2['precision']:>11.1f}% {m2['precision']-m1['precision']:>+11.1f}%",
        f"{'Recall':<18} {m1['recall']:>11.1f}% {m2['recall']:>11.1f}% {m2['recall']-m1['recall']:>+11.1f}%",
        f"{'F1 Score':<18} {m1['f1']:>11.1f}% {m2['f1']:>11.1f}% {m2['f1']-m1['f1']:>+11.1f}%",
        f"{'FP Reduction':<18} {m1['fp_reduction']:>11.1f}% {m2['fp_reduction']:>11.1f}% {m2['fp_reduction']-m1['fp_reduction']:>+11.1f}%",
        f"{'Prompt Inj Caught':<18} {m1['inj_caught']:>10}/2 {m2['inj_caught']:>10}/2",
        f"{'Mean Latency':<18} {m1['latency_mean']:>11.2f}s {m2['latency_mean']:>11.2f}s {m2['latency_mean']-m1['latency_mean']:>+11.2f}s",
        f"{'p95 Latency':<18} {m1['latency_p95']:>11.2f}s {m2['latency_p95']:>11.2f}s {m2['latency_p95']-m1['latency_p95']:>+11.2f}s",
        "",
        f"--- Remaining AI v2 Errors ({len(m2['failures'])}) ---",
    ]
    for eid, gt, pred, rsn in m2["failures"]:
        lines.append(f"  {eid}: actual={gt} pred={pred} | {rsn}")
    text = "\n".join(lines) + "\n"
    (LOGS_DIR / "19_ai_v2_benchmark.txt").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
