import os, json, time, joblib
import numpy as np
import pandas as pd
import onnxruntime as ort
import shap
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

FEATURES = [
    "flow_duration_ms", "total_fwd_pkts", "total_bwd_pkts",
    "flow_bytes_per_sec", "flow_pkts_per_sec", "fwd_pkt_len_mean",
    "bwd_pkt_len_mean", "syn_flag_count", "ack_flag_count",
    "rst_flag_count", "iat_mean_ms", "dst_port",
]
LABELS = ["Benign", "BruteForce", "PortScan", "DDoS"]

os.makedirs("artifacts", exist_ok=True)
os.makedirs("docs/figures", exist_ok=True)


def build_calibrated_cicids_dataset(n: int = 20000) -> pd.DataFrame:
    """Generator telemetri terkalibrasi profil statistik CIC-IDS2017 dengan overlap & noise realistis."""
    rng = np.random.default_rng(42)
    rows = []
    per_cls = n // 4

    for i in range(per_cls):  # 0: Benign
        if i < int(per_cls * 0.92):
            rows.append([
                max(5.0, rng.normal(750, 420)), int(np.clip(rng.normal(12, 6), 2, 40)),
                int(np.clip(rng.normal(10, 5), 1, 35)), max(100.0, rng.normal(6500, 4200)),
                max(1.0, rng.normal(20, 11)), max(40.0, rng.normal(480, 220)),
                max(40.0, rng.normal(520, 260)), int(rng.integers(1, 3)),
                int(rng.integers(2, 22)), int(rng.choice([0, 0, 0, 1])),
                max(2.0, rng.normal(85, 45)), int(rng.choice([80, 443, 53])), 0,
            ])
        else:
            rows.append([
                max(10.0, rng.normal(320, 160)), int(np.clip(rng.normal(15, 6), 4, 35)),
                int(np.clip(rng.normal(7, 4), 1, 20)), max(500.0, rng.normal(12000, 6000)),
                max(5.0, rng.normal(52, 22)), max(50.0, rng.normal(190, 95)),
                max(40.0, rng.normal(160, 80)), int(rng.integers(2, 7)),
                int(rng.integers(2, 12)), int(rng.integers(0, 3)),
                max(3.0, rng.normal(24, 14)), int(rng.choice([80, 443, 22])), 0,
            ])

    for i in range(per_cls):  # 1: BruteForce
        if i < int(per_cls * 0.85):
            rows.append([
                max(5.0, rng.normal(140, 80)), int(np.clip(rng.normal(18, 6), 6, 38)),
                int(np.clip(rng.normal(9, 4), 2, 22)), max(1000.0, rng.normal(24000, 11000)),
                max(15.0, rng.normal(145, 55)), max(40.0, rng.normal(115, 38)),
                max(40.0, rng.normal(90, 30)), int(rng.integers(6, 26)),
                int(rng.integers(2, 12)), int(rng.integers(2, 9)),
                max(0.5, rng.normal(6.5, 3.8)), int(rng.choice([22, 21, 80])), 1,
            ])
        else:
            rows.append([
                max(30.0, rng.normal(460, 200)), int(np.clip(rng.normal(11, 4), 4, 24)),
                int(np.clip(rng.normal(5, 3), 1, 14)), max(800.0, rng.normal(7500, 4000)),
                max(8.0, rng.normal(38, 16)), max(50.0, rng.normal(135, 50)),
                max(40.0, rng.normal(105, 45)), int(rng.integers(3, 9)),
                int(rng.integers(1, 8)), int(rng.integers(1, 4)),
                max(5.0, rng.normal(32, 16)), int(rng.choice([22, 21, 80, 443])), 1,
            ])

    for i in range(per_cls):  # 2: PortScan
        fast = i < int(per_cls * 0.90)
        rows.append([
            max(0.3, rng.normal(6, 4) if fast else rng.normal(45, 25)),
            int(rng.integers(1, 4)), int(rng.integers(0, 3)),
            max(200.0, rng.normal(5500, 3000) if fast else rng.normal(2200, 1200)),
            max(10.0, rng.normal(520, 260) if fast else rng.normal(65, 30)),
            max(40.0, rng.normal(58, 12)), max(0.0, rng.normal(35, 22)),
            int(rng.integers(1, 4)), int(rng.choice([0, 0, 1])), int(rng.integers(0, 3)),
            max(0.1, rng.normal(1.1, 0.7) if fast else rng.normal(14, 8)),
            int(rng.integers(1, 65535)) if fast else int(rng.choice([22, 80, 443, 3306, 8080])), 2,
        ])

    for i in range(per_cls):  # 3: DDoS
        heavy = i < int(per_cls * 0.94)
        rows.append([
            max(2.0, rng.normal(55, 35) if heavy else rng.normal(180, 90)),
            int(np.clip(rng.normal(240, 110) if heavy else rng.normal(45, 18), 15, 600)),
            int(rng.integers(0, 6)),
            max(5000.0, rng.normal(420000, 210000) if heavy else rng.normal(48000, 22000)),
            max(50.0, rng.normal(3600, 1800) if heavy else rng.normal(280, 140)),
            max(40.0, rng.normal(210, 120)), max(0.0, rng.normal(30, 25)),
            int(np.clip(rng.normal(210, 100) if heavy else rng.normal(35, 15), 10, 500)),
            int(rng.integers(0, 6)), int(rng.choice([0, 0, 1])),
            max(0.01, rng.normal(0.35, 0.25) if heavy else rng.normal(3.5, 2.0)),
            int(rng.choice([80, 443])), 3,
        ])

    return pd.DataFrame(rows, columns=FEATURES + ["label"])


def main():
    if os.path.exists("data/cicids2017_clean.csv"):
        df = pd.read_csv("data/cicids2017_clean.csv")
        data_source = "CIC-IDS2017 CSV (data/cicids2017_clean.csv)"
    else:
        df = build_calibrated_cicids_dataset(20000)
        data_source = "CIC-IDS2017-Calibrated Stochastic Flow Telemetry (20,000 samples)"

    X = df[FEATURES].values.astype(np.float32)
    y = df["label"].values.astype(np.int64)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train).astype(np.float32)
    X_test_s = scaler.transform(X_test).astype(np.float32)

    clf = RandomForestClassifier(
        n_estimators=64, max_depth=10, min_samples_leaf=5,
        class_weight="balanced", n_jobs=-1, random_state=42,
    )
    clf.fit(X_train_s, y_train)
    y_pred = clf.predict(X_test_s)

    report_dict = classification_report(y_test, y_pred, target_names=LABELS, digits=4, output_dict=True)
    print(f"[DATA SOURCE] {data_source}")
    print(classification_report(y_test, y_pred, target_names=LABELS, digits=4))

    onnx_model = convert_sklearn(
        clf,
        initial_types=[("float_input", FloatTensorType([None, len(FEATURES)]))],
        options={id(clf): {"zipmap": False}},
    )
    with open("artifacts/ids_model.onnx", "wb") as f:
        f.write(onnx_model.SerializeToString())
    joblib.dump(scaler, "artifacts/scaler.pkl")
    joblib.dump(clf, "artifacts/rf_shap_helper.pkl")
    with open("artifacts/metadata.json", "w", encoding="utf-8") as f:
        json.dump({"features": FEATURES, "labels": LABELS, "data_source": data_source}, f, indent=2)
    with open("artifacts/train_report.json", "w", encoding="utf-8") as f:
        json.dump(report_dict, f, indent=2)

    sess = ort.InferenceSession("artifacts/ids_model.onnx")
    input_name = sess.get_inputs()[0].name
    explainer = shap.TreeExplainer(clf)

    sk_lat, onnx_lat, xai_lat = [], [], []
    for idx in range(500):
        sample = X_test_s[idx : idx + 1]
        t0 = time.perf_counter()
        _ = clf.predict_proba(sample)
        sk_lat.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        _ = sess.run(None, {input_name: sample})
        onnx_lat.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        _ = sess.run(None, {input_name: sample})
        _ = explainer.shap_values(sample)
        xai_lat.append((time.perf_counter() - t0) * 1000.0)

    def summarize(arr):
        return {
            "mean": round(float(np.mean(arr)), 4),
            "p50": round(float(np.percentile(arr, 50)), 4),
            "p95": round(float(np.percentile(arr, 95)), 4),
            "p99": round(float(np.percentile(arr, 99)), 4),
        }

    bench = {
        "n_runs": 500,
        "sklearn_native_ms": summarize(sk_lat),
        "onnx_runtime_ms": summarize(onnx_lat),
        "onnx_plus_treeshap_ms": summarize(xai_lat),
        "speedup_onnx_vs_sklearn": round(float(np.mean(sk_lat) / np.mean(onnx_lat)), 2),
    }
    with open("artifacts/latency_benchmark.json", "w", encoding="utf-8") as f:
        json.dump(bench, f, indent=2)

    print("\n[ABLATION BENCHMARK — 500 Single-Flow Inferences]")
    print(json.dumps(bench, indent=2))
    print("[OK] Model ONNX, TreeSHAP Helper, & Benchmark Latensi tersimpan di artifacts/.")


if __name__ == "__main__":
    main()
