import os, time, uuid, json, sqlite3, requests, redis
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime, timezone
from sklearn.metrics import (
    confusion_matrix, roc_curve, auc,
    precision_recall_curve, average_precision_score,
)

REDIS_HOST = os.environ.get("REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
SOAR_SERVICE_URL = os.environ.get("SOAR_SERVICE_URL", "http://127.0.0.1:8001")
SIEM_DB_PATH = os.environ.get("SIEM_DB_PATH", "data/siem_alerts.db")
API_KEY = os.environ.get("INTERNAL_API_KEY", "change-me-in-env")
HEADERS = {"X-API-Key": API_KEY}

os.makedirs("docs/figures", exist_ok=True)
os.makedirs("artifacts", exist_ok=True)

r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
for k in r.keys("corr:tier1:*"):
    r.delete(k)

rng = np.random.default_rng(2026)
scenarios = []

# Tahap 1: Baseline Benign (80 aliran, termasuk 6 aliran bursty realistis)
for i in range(80):
    bursty = i >= 74
    scenarios.append(("Baseline", 0, {
        "src_ip": f"192.168.10.{10+(i%30)}", "dst_port": 443 if not bursty else int(rng.choice([80, 443, 22])),
        "flow_duration_ms": float(max(10, rng.normal(720, 380) if not bursty else rng.normal(300, 140))),
        "total_fwd_pkts": int(np.clip(rng.normal(12, 5), 3, 35)),
        "total_bwd_pkts": int(np.clip(rng.normal(9, 4), 2, 28)),
        "flow_bytes_per_sec": float(max(200, rng.normal(6200, 3800) if not bursty else rng.normal(13000, 5000))),
        "flow_pkts_per_sec": float(max(2, rng.normal(20, 10) if not bursty else rng.normal(55, 20))),
        "fwd_pkt_len_mean": float(max(50, rng.normal(460, 200) if not bursty else rng.normal(175, 80))),
        "bwd_pkt_len_mean": float(max(40, rng.normal(500, 220) if not bursty else rng.normal(140, 70))),
        "syn_flag_count": 1 if not bursty else int(rng.integers(2, 6)),
        "ack_flag_count": int(rng.integers(4, 18)),
        "rst_flag_count": 0 if not bursty else int(rng.integers(0, 3)),
        "iat_mean_ms": float(max(3, rng.normal(85, 40) if not bursty else rng.normal(22, 12))),
    }))

# Tahap 2A: BruteForce (40 aliran)
for _ in range(40):
    scenarios.append(("BruteForce", 1, {
        "src_ip": "10.99.0.55", "dst_port": 22,
        "flow_duration_ms": float(max(10, rng.normal(140, 70))),
        "total_fwd_pkts": int(np.clip(rng.normal(19, 5), 8, 35)),
        "total_bwd_pkts": int(np.clip(rng.normal(9, 3), 3, 18)),
        "flow_bytes_per_sec": float(max(2000, rng.normal(24000, 9000))),
        "flow_pkts_per_sec": float(max(40, rng.normal(145, 45))),
        "fwd_pkt_len_mean": float(max(50, rng.normal(110, 30))),
        "bwd_pkt_len_mean": float(max(40, rng.normal(88, 25))),
        "syn_flag_count": int(rng.integers(8, 24)), "ack_flag_count": int(rng.integers(2, 10)),
        "rst_flag_count": int(rng.integers(2, 8)), "iat_mean_ms": float(max(0.8, rng.normal(6, 3))),
    }))

# Tahap 2B: PortScan (30) & DDoS (30)
for i in range(60):
    is_ddos = i % 2 == 0
    scenarios.append(("DDoS" if is_ddos else "PortScan", 1, {
        "src_ip": "10.99.0.66" if is_ddos else "10.99.0.77",
        "dst_port": 80 if is_ddos else int(rng.integers(1024, 60000)),
        "flow_duration_ms": float(max(1, rng.normal(55, 30) if is_ddos else rng.normal(6, 3.5))),
        "total_fwd_pkts": int(np.clip(rng.normal(240, 90), 50, 500) if is_ddos else rng.integers(1, 4)),
        "total_bwd_pkts": int(rng.integers(0, 4) if is_ddos else rng.integers(0, 2)),
        "flow_bytes_per_sec": float(max(1000, rng.normal(400000, 180000) if is_ddos else rng.normal(5000, 2500))),
        "flow_pkts_per_sec": float(max(20, rng.normal(3500, 1500) if is_ddos else rng.normal(480, 220))),
        "fwd_pkt_len_mean": float(max(40, rng.normal(200, 100) if is_ddos else rng.normal(58, 10))),
        "bwd_pkt_len_mean": float(max(0, rng.normal(30, 20))),
        "syn_flag_count": int(np.clip(rng.normal(200, 80), 40, 450) if is_ddos else rng.integers(1, 3)),
        "ack_flag_count": 0, "rst_flag_count": 0 if is_ddos else int(rng.integers(1, 3)),
        "iat_mean_ms": float(max(0.02, rng.normal(0.3, 0.2) if is_ddos else rng.normal(1.0, 0.5))),
    }))

# Tahap 3: Slow-Rate Evasion (20 aliran)
for _ in range(20):
    scenarios.append(("SlowRate_Evasion", 1, {
        "src_ip": "10.99.0.88", "dst_port": 22,
        "flow_duration_ms": float(max(80, rng.normal(480, 160))),
        "total_fwd_pkts": int(np.clip(rng.normal(10, 3), 5, 18)),
        "total_bwd_pkts": int(rng.integers(3, 8)),
        "flow_bytes_per_sec": float(max(1200, rng.normal(6800, 2500))),
        "flow_pkts_per_sec": float(max(12, rng.normal(34, 11))),
        "fwd_pkt_len_mean": float(max(60, rng.normal(155, 45))),
        "bwd_pkt_len_mean": float(max(45, rng.normal(130, 40))),
        "syn_flag_count": int(rng.integers(3, 7)), "ack_flag_count": int(rng.integers(3, 9)),
        "rst_flag_count": int(rng.integers(1, 3)), "iat_mean_ms": float(max(10, rng.normal(36, 12))),
    }))

sent_meta = {}
print(f"[EVAL] Mengirim {len(scenarios)} aliran evaluasi ke Redis ({REDIS_HOST}:{REDIS_PORT})...")
for stage, truth, feat in scenarios:
    eid = str(uuid.uuid4())
    feat["event_id"] = eid
    feat["timestamp_sent"] = datetime.now(timezone.utc).isoformat()
    r.xadd("raw-telemetry", {"payload": json.dumps(feat)})
    sent_meta[eid] = (stage, truth)
    time.sleep(0.025)

# Uji Kontrol Risiko: Whitelist Guard & Live TTL Auto-Rollback (3 detik)
control_ids = {}
wl_id = str(uuid.uuid4())
r.xadd("raw-telemetry", {"payload": json.dumps({
    "event_id": wl_id, "timestamp_sent": datetime.now(timezone.utc).isoformat(),
    "src_ip": "192.168.10.1", "dst_port": 22, "flow_duration_ms": 80.0, "total_fwd_pkts": 22,
    "total_bwd_pkts": 8, "flow_bytes_per_sec": 30000.0, "flow_pkts_per_sec": 180.0,
    "fwd_pkt_len_mean": 110.0, "bwd_pkt_len_mean": 80.0, "syn_flag_count": 18,
    "ack_flag_count": 4, "rst_flag_count": 5, "iat_mean_ms": 4.0,
})})
control_ids["whitelist"] = wl_id

rb_id = str(uuid.uuid4())
r.xadd("raw-telemetry", {"payload": json.dumps({
    "event_id": rb_id, "timestamp_sent": datetime.now(timezone.utc).isoformat(),
    "src_ip": "10.99.0.200", "dst_port": 22, "flow_duration_ms": 75.0, "total_fwd_pkts": 24,
    "total_bwd_pkts": 7, "flow_bytes_per_sec": 32000.0, "flow_pkts_per_sec": 190.0,
    "fwd_pkt_len_mean": 105.0, "bwd_pkt_len_mean": 75.0, "syn_flag_count": 20,
    "ack_flag_count": 3, "rst_flag_count": 6, "iat_mean_ms": 3.5, "ttl_seconds": 3,
})})
control_ids["rollback_test"] = rb_id

conn = sqlite3.connect(SIEM_DB_PATH, timeout=10)
all_ids = list(sent_meta.keys()) + list(control_ids.values())
for _ in range(60):
    cnt = conn.execute(
        f"SELECT COUNT(*) FROM alerts WHERE alert_id IN ({','.join(['?']*len(all_ids))})", all_ids
    ).fetchone()[0]
    if cnt == len(all_ids):
        break
    time.sleep(0.5)

print("[EVAL] Menunggu 4.5 detik untuk verifikasi eksekusi TTL Auto-Rollback nyata...")
time.sleep(4.5)
audit_data = requests.get(f"{SOAR_SERVICE_URL}/audit/logs", headers=HEADERS, timeout=5).json()

rows = conn.execute(
    f"""SELECT alert_id, timestamp_sent, timestamp_detected, timestamp_responded,
               threat_score, predicted_label, mitre_id, soar_tier, soar_action,
               onnx_latency_ms, xai_latency_ms, raw_json
        FROM alerts WHERE alert_id IN ({','.join(['?']*len(all_ids))})""",
    all_ids,
).fetchall()
data_map = {row[0]: row for row in rows}

y_true, y_scores = [], []
evasion_scores, evasion_tiers = [], []
eval_summary = {"total_eval_flows": len(sent_meta), "thresholds": {}}

for th in [0.50, 0.65]:
    tp = fp = tn = fn = 0
    inc_mttd, inc_mttr, onnx_ms_list, xai_ms_list = [], [], [], []
    for eid, (stage, truth) in sent_meta.items():
        _, ts_s, ts_d, ts_r, score, _, _, tier, _, o_ms, x_ms, _ = data_map[eid]
        if th == 0.50:
            y_true.append(truth)
            y_scores.append(score)
            if stage == "SlowRate_Evasion":
                evasion_scores.append(score)
                evasion_tiers.append(tier)
        pred = 1 if score >= th else 0
        if truth == 1 and pred == 1:
            tp += 1
            t0 = datetime.fromisoformat(ts_s)
            inc_mttd.append((datetime.fromisoformat(ts_d) - t0).total_seconds() * 1000.0)
            inc_mttr.append((datetime.fromisoformat(ts_r) - t0).total_seconds() * 1000.0)
            onnx_ms_list.append(o_ms)
            xai_ms_list.append(x_ms)
        elif truth == 0 and pred == 1:
            fp += 1
        elif truth == 0 and pred == 0:
            tn += 1
        else:
            fn += 1

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    eval_summary["thresholds"][f"{th:.2f}"] = {
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "precision": round(prec, 4), "recall": round(rec, 4),
        "f1_score": round(f1, 4), "fpr": round(fpr, 4),
        "mttd_mean_ms": round(float(np.mean(inc_mttd)), 2),
        "mttd_p95_ms": round(float(np.percentile(inc_mttd, 95)), 2),
        "mttr_mean_ms": round(float(np.mean(inc_mttr)), 2),
        "mttr_p95_ms": round(float(np.percentile(inc_mttr, 95)), 2),
        "soar_overhead_ms": round(float(np.mean(inc_mttr) - np.mean(inc_mttd)), 2),
        "onnx_mean_ms": round(float(np.mean(onnx_ms_list)), 3),
        "treeshap_mean_ms": round(float(np.mean(xai_ms_list)), 3),
    }

fpr_c, tpr_c, _ = roc_curve(y_true, y_scores)
roc_auc = float(auc(fpr_c, tpr_c))
prec_c, rec_c, _ = precision_recall_curve(y_true, y_scores)
ap_score = float(average_precision_score(y_true, y_scores))

mitre_counts, tier_counts_all = {}, {}
for row in rows:
    mid, tr = row[6], row[7]
    tier_counts_all[tr] = tier_counts_all.get(tr, 0) + 1
    if mid != "N/A":
        mitre_counts[mid] = mitre_counts.get(mid, 0) + 1

evasion_tier_counts = {t: evasion_tiers.count(t) for t in sorted(set(evasion_tiers))}
sample_alert = json.loads(data_map[control_ids["rollback_test"]][11])

eval_summary["roc_auc"] = round(roc_auc, 4)
eval_summary["pr_ap"] = round(ap_score, 4)
eval_summary["slow_rate_evasion"] = {
    "n": len(evasion_scores),
    "score_min": round(float(min(evasion_scores)), 4),
    "score_mean": round(float(np.mean(evasion_scores)), 4),
    "score_max": round(float(max(evasion_scores)), 4),
    "score_std": round(float(np.std(evasion_scores)), 4),
    "soar_tier_distribution": evasion_tier_counts,
}
eval_summary["siem_mitre_distribution"] = mitre_counts
eval_summary["soar_tier_distribution_all"] = tier_counts_all
eval_summary["risk_controls"] = {
    "whitelist_test_tier": data_map[control_ids["whitelist"]][7],
    "whitelist_test_action": data_map[control_ids["whitelist"]][8],
    "rollback_executed_count": len(audit_data.get("rollback_history", [])),
    "rollback_latest_record": audit_data.get("rollback_history", [])[-1] if audit_data.get("rollback_history") else None,
    "pending_hitl_queue_count": sum(1 for v in audit_data.get("hitl_queue", {}).values() if v["status"] == "PENDING_ANALYST_APPROVAL"),
    "pii_ip_leak_detected": any("10.99." in row[8] or "192.168." in row[8] for row in rows),
}

if os.path.exists("artifacts/latency_benchmark.json"):
    with open("artifacts/latency_benchmark.json", encoding="utf-8") as f:
        eval_summary["ablation_benchmark"] = json.load(f)

with open("artifacts/paper_metrics_summary.json", "w", encoding="utf-8") as f:
    json.dump(eval_summary, f, indent=2)
with open("artifacts/sample_alert_uupdp.json", "w", encoding="utf-8") as f:
    json.dump(sample_alert, f, indent=2)

# Export 4 IEEE 300 DPI Charts
plt.rcParams.update({"font.size": 10.5, "figure.facecolor": "white", "axes.facecolor": "white"})

fig, axes = plt.subplots(1, 2, figsize=(9.6, 4.0))
for ax, th in zip(axes, [0.50, 0.65]):
    cm = confusion_matrix(y_true, [1 if s >= th else 0 for s in y_scores])
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="Blues", cbar=False,
        xticklabels=["Pred: Benign", "Pred: Attack"],
        yticklabels=["Actual: Benign", "Actual: Attack"],
        ax=ax, annot_kws={"size": 13, "weight": "bold"},
    )
    ax.set_title(f"Confusion Matrix (Threshold = {th:.2f})", fontweight="bold")
plt.tight_layout()
plt.savefig("docs/figures/fig_confusion_matrix.png", dpi=300, bbox_inches="tight")
plt.close()

fig, axes = plt.subplots(1, 2, figsize=(9.6, 4.0))
axes[0].plot(fpr_c, tpr_c, color="#1f77b4", lw=2.2, label=f"ROC Curve (AUC = {roc_auc:.4f})")
axes[0].plot([0, 1], [0, 1], "k--", lw=1)
axes[0].set_xlabel("False Positive Rate")
axes[0].set_ylabel("True Positive Rate")
axes[0].set_title("Receiver Operating Characteristic (ROC)", fontweight="bold")
axes[0].legend(loc="lower right")
axes[0].grid(alpha=0.3)

axes[1].plot(rec_c, prec_c, color="#2ca02c", lw=2.2, label=f"PR Curve (AP = {ap_score:.4f})")
axes[1].set_xlabel("Recall")
axes[1].set_ylabel("Precision")
axes[1].set_title("Precision-Recall Curve", fontweight="bold")
axes[1].legend(loc="lower left")
axes[1].grid(alpha=0.3)
plt.tight_layout()
plt.savefig("docs/figures/fig_roc_pr_curve.png", dpi=300, bbox_inches="tight")
plt.close()

if "ablation_benchmark" in eval_summary:
    bench = eval_summary["ablation_benchmark"]
    labels_b = ["Scikit-Learn\n(Native)", "ONNX Runtime\n(Core)", "ONNX +\nTreeSHAP XAI"]
    means = [bench["sklearn_native_ms"]["mean"], bench["onnx_runtime_ms"]["mean"], bench["onnx_plus_treeshap_ms"]["mean"]]
    p95s = [bench["sklearn_native_ms"]["p95"], bench["onnx_runtime_ms"]["p95"], bench["onnx_plus_treeshap_ms"]["p95"]]
    x = np.arange(len(labels_b))
    width = 0.35
    fig, ax = plt.subplots(figsize=(7.6, 4.0))
    b1 = ax.bar(x - width / 2, means, width, label="Mean Latency (ms)", color="#1f77b4")
    b2 = ax.bar(x + width / 2, p95s, width, label="P95 Latency (ms)", color="#ff7f0e")
    ax.set_ylabel("Latency (ms) — Lower is Better")
    ax.set_title(f"Inference Latency Ablation (ONNX Speedup: {bench['speedup_onnx_vs_sklearn']}x vs Sklearn)", fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(labels_b)
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax.annotate(f"{h:.2f}", xy=(bar.get_x() + bar.get_width() / 2, h), xytext=(0, 3),
                    textcoords="offset points", ha="center", va="bottom", fontsize=9)
    plt.tight_layout()
    plt.savefig("docs/figures/fig_latency_benchmark.png", dpi=300, bbox_inches="tight")
    plt.close()

fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.2))
m_labels = list(mitre_counts.keys())
m_vals = [mitre_counts[k] for k in m_labels]
axes[0].pie(
    m_vals, labels=m_labels, autopct="%1.1f%%", startangle=140,
    colors=["#4e79a7", "#f28e2b", "#e15759", "#76b7b2"][:len(m_labels)],
    textprops={"fontsize": 10, "weight": "bold"},
)
axes[0].set_title("MITRE ATT&CK Technique Distribution", fontweight="bold")

sorted_tiers = sorted(tier_counts_all.items(), key=lambda kv: kv[1], reverse=True)
t_labels = [k.replace("_", "\n") for k, _ in sorted_tiers]
t_vals = [v for _, v in sorted_tiers]
bars = axes[1].bar(t_labels, t_vals, color="#4e79a7")
axes[1].set_ylabel("Event Count")
axes[1].set_title("SOAR Graduated Response & Stateful Escalation", fontweight="bold")
axes[1].tick_params(axis="x", labelsize=8)
axes[1].grid(axis="y", alpha=0.3)
for bar in bars:
    h = bar.get_height()
    axes[1].annotate(f"{int(h)}", xy=(bar.get_x() + bar.get_width() / 2, h), xytext=(0, 3),
                     textcoords="offset points", ha="center", va="bottom", fontsize=9, fontweight="bold")
plt.tight_layout()
plt.savefig("docs/figures/fig_siem_soar_summary.png", dpi=300, bbox_inches="tight")
plt.close()

print(json.dumps(eval_summary, indent=2))
print("\n[OK] Evaluasi selesai. Ringkasan tersimpan di artifacts/paper_metrics_summary.json & grafik di docs/figures/.")
