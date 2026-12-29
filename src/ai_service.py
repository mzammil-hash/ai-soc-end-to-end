import os, json, time, hmac, joblib, shap, yaml
import numpy as np
import onnxruntime as ort
from fastapi import FastAPI, Header, HTTPException, Depends
from pydantic import BaseModel
from typing import Dict

POLICY_PATH = os.environ.get("POLICY_PATH", "playbooks/soar_policy.yaml")
with open(POLICY_PATH, encoding="utf-8") as f:
    POLICY = yaml.safe_load(f)

AI_CFG = POLICY["ai_inference"]
API_KEY = os.environ.get("INTERNAL_API_KEY", "change-me-in-env")


def verify_api_key(x_api_key: str = Header(default="")):
    if not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid X-API-Key")


with open(AI_CFG["metadata_path"], encoding="utf-8") as f:
    META = json.load(f)
FEATURES, LABELS = META["features"], META["labels"]

scaler = joblib.load(AI_CFG["scaler_path"])
explainer = shap.TreeExplainer(joblib.load(AI_CFG["shap_helper_path"]))
sess = ort.InferenceSession(AI_CFG["model_path"])
input_name = sess.get_inputs()[0].name
XAI_THRESHOLD = float(AI_CFG["xai_trigger_threshold"])
XAI_TOP_K = int(AI_CFG["xai_top_k"])

app = FastAPI(
    title="Layer 3 — AI Inference & Selective TreeSHAP Engine",
    version="2.0.0",
)


class FlowReq(BaseModel):
    flow_features: Dict[str, float]


@app.get("/health")
def health():
    return {"status": "ok", "layer": "ai_inference", "model_version": "rf-onnx-v2.0"}


@app.post("/predict", dependencies=[Depends(verify_api_key)])
def predict(req: FlowReq):
    t0 = time.perf_counter()
    raw_vec = np.array([[float(req.flow_features.get(f, 0.0)) for f in FEATURES]], dtype=np.float32)
    scaled = scaler.transform(raw_vec).astype(np.float32)
    pred_lbl, probs = sess.run(None, {input_name: scaled})
    t1 = time.perf_counter()

    pred_idx, prob_arr = int(pred_lbl[0]), probs[0]
    score = float(1.0 - prob_arr[0])

    top_xai = []
    if score >= XAI_THRESHOLD:
        sv = explainer.shap_values(scaled)
        cls_sv = sv[pred_idx][0] if isinstance(sv, list) else (sv[0, :, pred_idx] if sv.ndim == 3 else sv[0])
        ranked = sorted(zip(FEATURES, raw_vec[0], cls_sv), key=lambda x: abs(x[2]), reverse=True)[:XAI_TOP_K]
        top_xai = [
            {"feature": n, "value": round(float(v), 3), "shap_contribution": round(float(s), 4)}
            for n, v, s in ranked
        ]
    t2 = time.perf_counter()

    return {
        "model_version": "rf-onnx-v2.0",
        "onnx_latency_ms": round((t1 - t0) * 1000.0, 4),
        "xai_latency_ms": round((t2 - t1) * 1000.0, 4),
        "inference_latency_ms": round((t2 - t0) * 1000.0, 4),
        "threat_score": round(score, 4),
        "predicted_label": LABELS[pred_idx],
        "xai_top_features": top_xai,
    }
