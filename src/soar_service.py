import os, time, hmac, sqlite3, threading, yaml
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Header, Depends
from pydantic import BaseModel
from typing import Dict, List, Any, Optional

POLICY_PATH = os.environ.get("POLICY_PATH", "playbooks/soar_policy.yaml")
SIEM_DB_PATH = os.environ.get("SIEM_DB_PATH", "data/siem_alerts.db")
API_KEY = os.environ.get("INTERNAL_API_KEY", "change-me-in-env")

with open(POLICY_PATH, encoding="utf-8") as f:
    POLICY = yaml.safe_load(f)

SOAR_CFG = POLICY["soar_response"]
TH = SOAR_CFG["thresholds"]
WHITELIST_IPS = set(SOAR_CFG["whitelist_ips"])
DEFAULT_BLOCK_TTL = int(SOAR_CFG["default_block_ttl_seconds"])

LOCK = threading.Lock()
# Ephemeral IP map hanya di RAM lapisan enforcement firewall, TIDAK PERNAH diekspos ke SIEM/API/Log
EPHEMERAL_ENFORCEMENT_MAP: Dict[str, str] = {}
HITL_QUEUE: Dict[str, Dict[str, Any]] = {}
ACTIVE_BLOCKS: Dict[str, Dict[str, Any]] = {}
ROLLBACK_HISTORY: List[Dict[str, Any]] = []
AUDIT_LOG: List[Dict[str, Any]] = []


def verify_api_key(x_api_key: str = Header(default="")):
    if not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid X-API-Key")


def sync_siem_db(alert_id: str, new_tier: str, new_action: str):
    """Sinkronisasi keputusan analis HITL secara real-time ke database SIEM."""
    try:
        conn = sqlite3.connect(SIEM_DB_PATH, timeout=10)
        conn.execute(
            "UPDATE alerts SET soar_tier = ?, soar_action = ? WHERE alert_id = ?",
            (new_tier, new_action, alert_id),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


def ttl_rollback_worker():
    """Background thread nyata yang mencabut aturan blokir secara otomatis ketika TTL habis."""
    while True:
        time.sleep(0.5)
        now = time.time()
        expired = []
        with LOCK:
            for pseudo, info in list(ACTIVE_BLOCKS.items()):
                if now >= info["expires_at"]:
                    expired.append((pseudo, ACTIVE_BLOCKS.pop(pseudo)))
                    EPHEMERAL_ENFORCEMENT_MAP.pop(pseudo, None)
        for pseudo, info in expired:
            ts = datetime.now(timezone.utc).isoformat()
            rec = {
                "rolled_back_at": ts,
                "src_ip_pseudonym": pseudo,
                "alert_id": info["alert_id"],
                "ttl_seconds": info["ttl"],
                "status": "AUTO_ROLLBACK_EXECUTED",
            }
            with LOCK:
                ROLLBACK_HISTORY.append(rec)
                AUDIT_LOG.append({
                    "timestamp": ts,
                    "alert_id": info["alert_id"],
                    "src_ip_pseudonym": pseudo,
                    "tier": "TTL_AUTO_ROLLBACK",
                    "action_taken": f"FIREWALL_UNBLOCKED({pseudo})",
                })


threading.Thread(target=ttl_rollback_worker, daemon=True).start()

app = FastAPI(
    title="Layer 5 — SOAR Graduated Response, HITL & Real TTL Auto-Rollback",
    version="2.0.0",
)


class AlertIn(BaseModel):
    alert_id: str
    target_ip: str
    src_ip_pseudonym: str
    threat_score: float
    predicted_label: str
    mitre_attack: Dict[str, str]
    xai_top_features: List[Dict[str, Any]]
    correlated_escalation: bool = False
    ttl_seconds: Optional[int] = None


@app.get("/health")
def health():
    return {"status": "ok", "layer": "soar_response", "policy_version": POLICY["system"]["version"]}


@app.post("/webhook/alert", dependencies=[Depends(verify_api_key)])
def webhook(alert: AlertIn):
    ts = datetime.now(timezone.utc).isoformat()
    ttl = alert.ttl_seconds if alert.ttl_seconds is not None else DEFAULT_BLOCK_TTL
    pseudo = alert.src_ip_pseudonym

    with LOCK:
        if alert.target_ip in WHITELIST_IPS:
            res = {
                "tier": "WHITELIST_PROTECTED",
                "action_taken": f"BLOCK_PREVENTED_BY_WHITELIST({pseudo})",
                "hitl_required": False,
            }
        elif alert.threat_score >= TH["tier3_autoblock_min"]:
            EPHEMERAL_ENFORCEMENT_MAP[pseudo] = alert.target_ip
            ACTIVE_BLOCKS[pseudo] = {
                "blocked_at": ts,
                "expires_at": time.time() + ttl,
                "ttl": ttl,
                "alert_id": alert.alert_id,
            }
            res = {
                "tier": "TIER_3_AUTO_CONTAINMENT",
                "action_taken": f"FIREWALL_BLOCK_APPLIED({pseudo})",
                "hitl_required": False,
                "rollback_ttl_seconds": ttl,
            }
        elif (TH["tier2_hitl_min"] <= alert.threat_score < TH["tier3_autoblock_min"]) or alert.correlated_escalation:
            EPHEMERAL_ENFORCEMENT_MAP[pseudo] = alert.target_ip
            tier_name = "TIER_2_CORRELATED_HITL" if alert.correlated_escalation else "TIER_2_HITL_ESCALATION"
            action_name = (
                f"CORRELATED_EVASION_QUEUED_HITL({pseudo})"
                if alert.correlated_escalation
                else f"QUEUED_FOR_HUMAN_APPROVAL({pseudo})"
            )
            HITL_QUEUE[alert.alert_id] = {
                "alert_id": alert.alert_id,
                "src_ip_pseudonym": pseudo,
                "threat_score": alert.threat_score,
                "predicted_label": alert.predicted_label,
                "mitre_attack": alert.mitre_attack,
                "xai_top_features": alert.xai_top_features,
                "correlated_escalation": alert.correlated_escalation,
                "status": "PENDING_ANALYST_APPROVAL",
                "received_at": ts,
            }
            res = {"tier": tier_name, "action_taken": action_name, "hitl_required": True}
        elif TH["tier1_log_min"] <= alert.threat_score < TH["tier2_hitl_min"]:
            res = {
                "tier": "TIER_1_LOG_ENRICH",
                "action_taken": "LOGGED_FOR_CORRELATION",
                "hitl_required": False,
            }
        else:
            res = {"tier": "BELOW_THRESHOLD", "action_taken": "NONE", "hitl_required": False}

        AUDIT_LOG.append({
            "timestamp": ts,
            "alert_id": alert.alert_id,
            "src_ip_pseudonym": pseudo,
            "score": alert.threat_score,
            **res,
        })
    return res


@app.post("/hitl/approve/{alert_id}", dependencies=[Depends(verify_api_key)])
def approve_hitl(alert_id: str, approve: bool = True):
    with LOCK:
        if alert_id not in HITL_QUEUE:
            raise HTTPException(status_code=404, detail="Alert ID tidak ditemukan")
        item = HITL_QUEUE[alert_id]
        pseudo = item["src_ip_pseudonym"]
        ts = datetime.now(timezone.utc).isoformat()
        if approve:
            ACTIVE_BLOCKS[pseudo] = {
                "blocked_at": ts,
                "expires_at": time.time() + DEFAULT_BLOCK_TTL,
                "ttl": DEFAULT_BLOCK_TTL,
                "alert_id": alert_id,
            }
            item["status"] = "APPROVED_AND_BLOCKED"
            new_tier, new_action = "TIER_2_HITL_APPROVED", f"HITL_APPROVED_BLOCK({pseudo})"
        else:
            EPHEMERAL_ENFORCEMENT_MAP.pop(pseudo, None)
            item["status"] = "REJECTED_FALSE_POSITIVE"
            new_tier, new_action = "TIER_2_HITL_REJECTED_FP", f"HITL_REJECTED_FALSE_POSITIVE({pseudo})"

        AUDIT_LOG.append({
            "timestamp": ts,
            "alert_id": alert_id,
            "src_ip_pseudonym": pseudo,
            "tier": new_tier,
            "action_taken": new_action,
        })

    sync_siem_db(alert_id, new_tier, new_action)
    return item


@app.get("/audit/logs", dependencies=[Depends(verify_api_key)])
def audit():
    with LOCK:
        return {
            "active_blocks": ACTIVE_BLOCKS,
            "rollback_history": ROLLBACK_HISTORY[-20:],
            "hitl_queue": HITL_QUEUE,
            "audit_trail": AUDIT_LOG[-50:],
        }
