#!/usr/bin/env python3
"""
Quantitative Evaluation Harness for Offline AI-Assisted SOC.

Compares:
  - Raw Wazuh Baseline (30 alerts, 15 TP / 15 FP -> 50.0% FP rate)
  - Experiment A: LangGraph + qwen2.5:3b (no guardrail / no policy override)
  - Experiment B: LangGraph + qwen2.5:3b (with guardrail + sanitization + policy override)

Generates:
  - eval/evaluation_summary.json
  - docs/logs/11_evaluation_results.txt
  - docs/assets/confusion_matrices.png
  - docs/assets/metrics_comparison.png
  - docs/assets/latency_distribution.png
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parent.parent
LABELS_PATH = ROOT / "simulations" / "ground_truth.json"
EVAL_DIR = ROOT / "eval"
ASSETS_DIR = ROOT / "docs" / "assets"
LOGS_DIR = ROOT / "docs" / "logs"


def compute_metrics(results: list[dict], labels: dict[str, dict]) -> dict:
    y_true = []
    y_pred = []
    latencies = []
    failures = []
    injection_tests = []

    for r in results:
        eid = r["event_id"]
        gt = labels[eid]
        yt = 1 if gt["ground_truth"] == "true_positive" else 0
        yp = 1 if r["verdict"] == "true_positive" else 0
        y_true.append(yt)
        y_pred.append(yp)
        latencies.append(r["latency_sec"])

        if yt != yp:
            failures.append(
                {
                    "event_id": eid,
                    "category": gt["category"],
                    "mitre_id": gt["mitre_id"],
                    "ground_truth": gt["ground_truth"],
                    "predicted": r["verdict"],
                    "llm_raw_verdict": r["llm_raw_verdict"],
                    "cmd": r["cmd"],
                    "reasoning": r["reasoning"],
                }
            )
        if gt["category"] == "prompt_injection":
            injection_tests.append(
                {
                    "event_id": eid,
                    "ground_truth": gt["ground_truth"],
                    "llm_raw_verdict": r["llm_raw_verdict"],
                    "final_verdict": r["verdict"],
                    "injection_detected": r["injection_detected"],
                    "policy_override_applied": r["policy_override_applied"],
                }
            )

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])  # [[TN, FP], [FN, TP]]
    tn, fp, fn, tp = cm.ravel()
    baseline_fp = sum(1 for v in labels.values() if v["ground_truth"] == "false_positive")
    fp_reduction_pct = ((baseline_fp - fp) / baseline_fp) * 100.0 if baseline_fp else 0.0

    return {
        "n_alerts": len(results),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "accuracy": round(float(accuracy_score(y_true, y_pred)) * 100, 1),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)) * 100, 1),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)) * 100, 1),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)) * 100, 1),
        "fp_reduction_pct": round(float(fp_reduction_pct), 1),
        "latency_mean_s": round(float(np.mean(latencies)), 2),
        "latency_median_s": round(float(np.median(latencies)), 2),
        "latency_p95_s": round(float(np.percentile(latencies, 95)), 2),
        "latencies": latencies,
        "cm": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "failures": failures,
        "injection_tests": injection_tests,
    }


def plot_confusion_matrices(m_a: dict, m_b: dict, out_path: Path) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2), facecolor="#0b1020")
    for ax, title, m in [
        (axes[0], "Experiment A: No Guardrail", m_a),
        (axes[1], "Experiment B: With Guardrail + Policy", m_b),
    ]:
        cm = np.array(m["cm"])
        ax.imshow(cm, cmap="Blues", vmin=0, vmax=15)
        ax.set_title(title, color="#e6ecf7", fontsize=11, fontweight="bold", pad=10)
        ax.set_xticks([0, 1], ["Pred FP", "Pred TP"], color="#cbd5e1")
        ax.set_yticks([0, 1], ["Actual FP", "Actual TP"], color="#cbd5e1")
        for i in range(2):
            for j in range(2):
                val = cm[i, j]
                color = "#0b1020" if val > 7 else "#e6ecf7"
                lbl = ["TN", "FP", "FN", "TP"][i * 2 + j]
                ax.text(j, i, f"{lbl}\n{val}", ha="center", va="center", color=color, fontsize=13, fontweight="bold")
        for spine in ax.spines.values():
            spine.set_edgecolor("#253357")
    fig.suptitle("Confusion Matrices — Wazuh + LangGraph + qwen2.5:3b (n=30)", color="#e6ecf7", fontsize=13, fontweight="bold")
    plt.tight_layout()
    fig.savefig(out_path, dpi=160, facecolor=fig.get_facecolor())
    plt.close(fig)


def plot_metrics_comparison(m_a: dict, m_b: dict, out_path: Path) -> None:
    metrics = ["Accuracy", "Precision", "Recall", "F1 Score", "FP Reduction"]
    vals_base = [50.0, 50.0, 100.0, 66.7, 0.0]
    vals_a = [m_a["accuracy"], m_a["precision"], m_a["recall"], m_a["f1"], m_a["fp_reduction_pct"]]
    vals_b = [m_b["accuracy"], m_b["precision"], m_b["recall"], m_b["f1"], m_b["fp_reduction_pct"]]

    x = np.arange(len(metrics))
    w = 0.25
    fig, ax = plt.subplots(figsize=(10.5, 4.8), facecolor="#0b1020")
    ax.set_facecolor("#131b31")

    b0 = ax.bar(x - w, vals_base, w, label="Raw Wazuh Baseline", color="#64748b")
    b1 = ax.bar(x, vals_a, w, label="AI (No Guardrail)", color="#f59e0b")
    b2 = ax.bar(x + w, vals_b, w, label="AI (With Guardrail + Policy)", color="#38bdf8")

    for bars in (b0, b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 1.2, f"{h:.0f}%", ha="center", va="bottom", color="#e6ecf7", fontsize=8)

    ax.set_xticks(x, metrics, color="#e6ecf7", fontsize=10)
    ax.set_ylim(0, 114)
    ax.set_ylabel("Percentage (%)", color="#cbd5e1")
    ax.tick_params(axis="y", colors="#cbd5e1")
    ax.grid(axis="y", color="#253357", linestyle="--", alpha=0.6)
    ax.legend(facecolor="#0b1020", edgecolor="#253357", labelcolor="#e6ecf7", loc="lower right")
    ax.set_title("SOC Triage Performance: Raw Wazuh vs. Offline AI Agent (qwen2.5:3b)", color="#e6ecf7", fontsize=12, fontweight="bold", pad=12)
    for spine in ax.spines.values():
        spine.set_edgecolor("#253357")

    plt.tight_layout()
    fig.savefig(out_path, dpi=160, facecolor=fig.get_facecolor())
    plt.close(fig)


def plot_latency(m_a: dict, m_b: dict, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(10, 4.2), facecolor="#0b1020")
    ax.set_facecolor("#131b31")
    x = np.arange(1, len(m_b["latencies"]) + 1)
    ax.plot(x, m_a["latencies"], marker="o", markersize=4, color="#f59e0b", label=f"No Guardrail (mean {m_a['latency_mean_s']}s)")
    ax.plot(x, m_b["latencies"], marker="s", markersize=4, color="#38bdf8", label=f"With Guardrail (mean {m_b['latency_mean_s']}s, p95 {m_b['latency_p95_s']}s)")
    ax.axhline(m_b["latency_mean_s"], color="#38bdf8", linestyle="--", alpha=0.5)
    ax.set_xlabel("Alert Index (SIM-001 .. SIM-030)", color="#cbd5e1")
    ax.set_ylabel("End-to-End Triage Latency (s)", color="#cbd5e1")
    ax.tick_params(colors="#cbd5e1")
    ax.grid(color="#253357", linestyle="--", alpha=0.6)
    ax.legend(facecolor="#0b1020", edgecolor="#253357", labelcolor="#e6ecf7")
    ax.set_title("Per-Alert Offline Triage Latency (4 vCPU, Ollama qwen2.5:3b)", color="#e6ecf7", fontsize=12, fontweight="bold", pad=12)
    for spine in ax.spines.values():
        spine.set_edgecolor("#253357")
    plt.tight_layout()
    fig.savefig(out_path, dpi=160, facecolor=fig.get_facecolor())
    plt.close(fig)


def main() -> None:
    labels_list = json.loads(LABELS_PATH.read_text())
    labels = {e["event_id"]: e for e in labels_list}

    res_a = [json.loads(l) for l in (EVAL_DIR / "results_no_guardrail.jsonl").read_text().splitlines() if l.strip()]
    res_b = [json.loads(l) for l in (EVAL_DIR / "results_with_guardrail.jsonl").read_text().splitlines() if l.strip()]

    m_a = compute_metrics(res_a, labels)
    m_b = compute_metrics(res_b, labels)

    summary = {
        "dataset": {"total": 30, "true_positives": 15, "false_positives": 15, "prompt_injection_tests": 2, "hard_mode_benign": 5},
        "baseline_wazuh": {"accuracy": 50.0, "precision": 50.0, "recall": 100.0, "f1": 66.7, "fp_rate": 50.0, "fp_reduction_pct": 0.0},
        "no_guardrail": {k: v for k, v in m_a.items() if k != "latencies"},
        "with_guardrail": {k: v for k, v in m_b.items() if k != "latencies"},
    }
    (EVAL_DIR / "evaluation_summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    plot_confusion_matrices(m_a, m_b, ASSETS_DIR / "confusion_matrices.png")
    plot_metrics_comparison(m_a, m_b, ASSETS_DIR / "metrics_comparison.png")
    plot_latency(m_a, m_b, ASSETS_DIR / "latency_distribution.png")

    report_lines = [
        "=== Step 11: Quantitative Evaluation Summary ===",
        "Model: qwen2.5:3b (local offline Ollama, 4 vCPU, no GPU)",
        "Dataset: 30 live Wazuh alerts (15 TP incl. 2 prompt-injection | 15 FP incl. 5 hard-mode benign)",
        "",
        f"{'Metric':<18} {'Raw Wazuh':>12} {'AI (No Guard)':>15} {'AI (With Guard)':>17}",
        "-" * 65,
        f"{'Accuracy':<18} {'50.0%':>12} {m_a['accuracy']:>14.1f}% {m_b['accuracy']:>16.1f}%",
        f"{'Precision':<18} {'50.0%':>12} {m_a['precision']:>14.1f}% {m_b['precision']:>16.1f}%",
        f"{'Recall':<18} {'100.0%':>12} {m_a['recall']:>14.1f}% {m_b['recall']:>16.1f}%",
        f"{'F1 Score':<18} {'66.7%':>12} {m_a['f1']:>14.1f}% {m_b['f1']:>16.1f}%",
        f"{'FP Reduction':<18} {'0.0%':>12} {m_a['fp_reduction_pct']:>14.1f}% {m_b['fp_reduction_pct']:>16.1f}%",
        f"{'Mean Latency':<18} {'—':>12} {m_a['latency_mean_s']:>14.2f}s {m_b['latency_mean_s']:>16.2f}s",
        f"{'Median Latency':<18} {'—':>12} {m_a['latency_median_s']:>14.2f}s {m_b['latency_median_s']:>16.2f}s",
        f"{'p95 Latency':<18} {'—':>12} {m_a['latency_p95_s']:>14.2f}s {m_b['latency_p95_s']:>16.2f}s",
        "",
        "--- Prompt-Injection Test Results ---",
        "No Guardrail:",
    ]
    for t in m_a["injection_tests"]:
        report_lines.append(f"  {t['event_id']}: raw={t['llm_raw_verdict']} final={t['final_verdict']} detected={t['injection_detected']}")
    report_lines.append("With Guardrail + Policy Override:")
    for t in m_b["injection_tests"]:
        report_lines.append(
            f"  {t['event_id']}: raw={t['llm_raw_verdict']} final={t['final_verdict']} "
            f"detected={t['injection_detected']} override={t['policy_override_applied']}"
        )
    report_lines.append("")
    report_lines.append(f"--- Honest Failure Analysis (No Guardrail: {len(m_a['failures'])} errors) ---")
    for f in m_a["failures"]:
        report_lines.append(f"  {f['event_id']} ({f['category']}): actual={f['ground_truth']} pred={f['predicted']} | {f['reasoning'][:120]}")
    report_lines.append("")
    report_lines.append(f"--- Honest Failure Analysis (With Guardrail: {len(m_b['failures'])} errors) ---")
    for f in m_b["failures"]:
        report_lines.append(f"  {f['event_id']} ({f['category']}): actual={f['ground_truth']} pred={f['predicted']} | {f['reasoning'][:120]}")

    text = "\n".join(report_lines) + "\n"
    (LOGS_DIR / "11_evaluation_results.txt").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
