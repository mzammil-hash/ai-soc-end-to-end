import os, time, hmac, hashlib, json, sqlite3, requests, redis, yaml
from datetime import datetime, timezone

POLICY_PATH = os.environ.get("POLICY_PATH", "playbooks/soar_policy.yaml")
SIEM_DB_PATH = os.environ.get("SIEM_DB_PATH", "data/siem_alerts.db")
REDIS_HOST = os.environ.get("REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
AI_SERVICE_URL = os.environ.get("AI_SERVICE_URL", "http://127.0.0.1:8000")
SOAR_SERVICE_URL = os.environ.get("SOAR_SERVICE_URL", "http://127.0.0.1:8001")

PDP_SECRET = os.environ.get("PDP_SECRET_KEY", "change-me-in-env").encode()
API_KEY = os.environ.get("INTERNAL_API_KEY", "change-me-in-env")
HEADERS = {"X-API-Key": API_KEY}

with open(POLICY_PATH, encoding="utf-8") as f:
    POLICY = yaml.safe_load(f)

CORR_CFG = POLICY["siem_correlation"]
SOAR_TH = POLICY["soar_response"]["thresholds"]
CORR_WINDOW_SEC = int(CORR_CFG["window_seconds"])
CORR_THRESHOLD = int(CORR_CFG["tier1_escalation_hits"])
MITRE_MAP = CORR_CFG["mitre_mapping"]

FEAT_KEYS = [
    "flow_duration_ms", "total_fwd_pkts", "total_bwd_pkts", "flow_bytes_per_sec",
    "flow_pkts_per_sec", "fwd_pkt_len_mean", "bwd_pkt_len_mean", "syn_flag_count",
    "ack_flag_count", "rst_flag_count", "iat_mean_ms", "dst_port",
]

os.makedirs(os.path.dirname(SIEM_DB_PATH) or ".", exist_ok=True)
conn = sqlite3.connect(SIEM_DB_PATH, check_same_thread=False, timeout=10)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("""
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    timestamp_sent TEXT,
    timestamp_detected TEXT,
    timestamp_responded TEXT,
    src_ip_pseudonym TEXT,
    dst_port INTEGER,
    threat_score REAL,
    predicted_label TEXT,
    mitre_id TEXT,
    mitre_tactic TEXT,
    soar_tier TEXT,
    soar_action TEXT,
    onnx_latency_ms REAL,
    xai_latency_ms REAL,
    raw_json TEXT
)
""")
conn.commit()

r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
http = requests.Session()
http.headers.update(HEADERS)


def wait_for_dependencies():
    for name, url in [("AI Engine", f"{AI_SERVICE_URL}/health"), ("SOAR Engine", f"{SOAR_SERVICE_URL}/health")]:
        for _ in range(30):
            try:
                if requests.get(url, timeout=2).status_code == 200:
                    print(f"[Worker] Connected to {name} ({url})")
                    break
            except Exception:
                time.sleep(1)


def run_worker():
    wait_for_dependencies()
    last_id = "0-0"
    print(
        f"[Worker] Listening on Redis Stream 'raw-telemetry' ({REDIS_HOST}:{REDIS_PORT}) "
        f"| Stateful Correlation: >={CORR_THRESHOLD} hits/{CORR_WINDOW_SEC}s"
    )
    while True:
        entries = r.xread({"raw-telemetry": last_id}, count=20, block=1000)
        if not entries:
            continue
        for _, msgs in entries:
            for msg_id, fields in msgs:
                last_id = msg_id
                raw = json.loads(fields["payload"])
                src_ip = raw["src_ip"]
                pseudo = "hmac_" + hmac.new(PDP_SECRET, src_ip.encode(), hashlib.sha256).hexdigest()[:20]

                ai_res = http.post(
                    f"{AI_SERVICE_URL}/predict",
                    json={"flow_features": {k: raw[k] for k in FEAT_KEYS}},
                    timeout=5,
                ).json()
                t_det = datetime.now(timezone.utc).isoformat()

                mitre = MITRE_MAP.get(ai_res["predicted_label"], MITRE_MAP["Benign"])
                score = ai_res["threat_score"]

                # Layer 4 Stateful Sliding-Window Correlation (Anti Slow-Rate Evasion)
                correlated_escalation = False
                tier1_window_count = 0
                if SOAR_TH["tier1_log_min"] <= score < SOAR_TH["tier2_hitl_min"]:
                    now_ts = time.time()
                    zkey = f"corr:tier1:{pseudo}"
                    r.zadd(zkey, {raw["event_id"]: now_ts})
                    r.zremrangebyscore(zkey, 0, now_ts - CORR_WINDOW_SEC)
                    r.expire(zkey, CORR_WINDOW_SEC + 10)
                    tier1_window_count = int(r.zcard(zkey))
                    if tier1_window_count >= CORR_THRESHOLD:
                        correlated_escalation = True

                soar_res = {"tier": "BENIGN_IGNORED", "action_taken": "NONE", "hitl_required": False}
                if score >= SOAR_TH["tier1_log_min"]:
                    soar_payload = {
                        "alert_id": raw["event_id"],
                        "target_ip": src_ip,
                        "src_ip_pseudonym": pseudo,
                        "threat_score": score,
                        "predicted_label": ai_res["predicted_label"],
                        "mitre_attack": mitre,
                        "xai_top_features": ai_res["xai_top_features"],
                        "correlated_escalation": correlated_escalation,
                    }
                    if "ttl_seconds" in raw:
                        soar_payload["ttl_seconds"] = int(raw["ttl_seconds"])
                    soar_res = http.post(f"{SOAR_SERVICE_URL}/webhook/alert", json=soar_payload, timeout=5).json()
                t_resp = datetime.now(timezone.utc).isoformat()

                full_doc = {
                    "alert_id": raw["event_id"],
                    "timestamp_sent": raw["timestamp_sent"],
                    "timestamp_detected": t_det,
                    "timestamp_responded": t_resp,
                    "privacy_compliance": {"uu_pdp_anonymized": True, "src_ip_pseudonym": pseudo},
                    "network_context": {"dst_port": int(raw["dst_port"]), "protocol": "TCP"},
                    "ai_inference": ai_res,
                    "siem_correlation": {
                        "window_seconds": CORR_WINDOW_SEC,
                        "tier1_hits_in_window": tier1_window_count,
                        "correlated_escalation": correlated_escalation,
                    },
                    "mitre_attack": mitre,
                    "soar_action": soar_res,
                }
                conn.execute(
                    "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        raw["event_id"], raw["timestamp_sent"], t_det, t_resp, pseudo,
                        int(raw["dst_port"]), score, ai_res["predicted_label"],
                        mitre["technique_id"], mitre["tactic"], soar_res["tier"],
                        soar_res["action_taken"], ai_res["onnx_latency_ms"],
                        ai_res["xai_latency_ms"], json.dumps(full_doc),
                    ),
                )
                conn.commit()


if __name__ == "__main__":
    run_worker()
