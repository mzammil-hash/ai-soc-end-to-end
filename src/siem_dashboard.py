import os, sqlite3, requests
import pandas as pd
import streamlit as st
import plotly.express as px

SIEM_DB_PATH = os.environ.get("SIEM_DB_PATH", "data/siem_alerts.db")
SOAR_SERVICE_URL = os.environ.get("SOAR_SERVICE_URL", "http://127.0.0.1:8001")
API_KEY = os.environ.get("INTERNAL_API_KEY", "change-me-in-env")
ANALYST_PIN = os.environ.get("ANALYST_PIN", "SOC2026")
HEADERS = {"X-API-Key": API_KEY}

st.set_page_config(page_title="AI-SOC SIEM & SOAR Console v2.0", layout="wide")
st.title("End-to-End AI Security System — SIEM & SOAR Console (v2.0 Release)")

with st.sidebar:
    st.header("Autentikasi Analis SOC")
    pin_input = st.text_input("PIN Analis (untuk eksekusi HITL)", type="password", placeholder="Masukkan PIN...")
    is_auth = (pin_input == ANALYST_PIN)
    if is_auth:
        st.success("Sesi Analis Terverifikasi")
    else:
        st.info("Mode Read-Only. Masukkan PIN untuk mengaktifkan tombol HITL.")
    st.divider()
    st.caption("Kepatuhan: UU PDP No. 27/2022 (HMAC-SHA256 Zero-PII Logging)")

if not os.path.exists(SIEM_DB_PATH):
    st.warning("Database SIEM belum memiliki data. Jalankan skrip simulasi: `python scripts/run_redteam_eval.py`.")
    st.stop()

conn = sqlite3.connect(SIEM_DB_PATH, check_same_thread=False)
df = pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp_detected DESC", conn)

try:
    audit = requests.get(f"{SOAR_SERVICE_URL}/audit/logs", headers=HEADERS, timeout=5).json()
except Exception as e:
    st.error(f"Gagal terhubung ke SOAR Service ({SOAR_SERVICE_URL}): {e}")
    audit = {"hitl_queue": {}, "rollback_history": [], "active_blocks": {}}

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Telemetri", len(df))
c2.metric("Ancaman (Score >= 0.50)", int((df["threat_score"] >= 0.50).sum()) if len(df) else 0)
c3.metric("Auto-Blocked (Tier 3)", int((df["soar_tier"] == "TIER_3_AUTO_CONTAINMENT").sum()) if len(df) else 0)
c4.metric(
    "Menunggu HITL (Tier 2)",
    sum(1 for v in audit.get("hitl_queue", {}).values() if v["status"] == "PENDING_ANALYST_APPROVAL"),
)
c5.metric("Auto-Rollback Selesai", len(audit.get("rollback_history", [])))

if len(df):
    col_l, col_r = st.columns(2)
    with col_l:
        st.subheader("Pemetaan MITRE ATT&CK Techniques")
        mitre_df = df[df["mitre_id"] != "N/A"]
        if len(mitre_df):
            fig1 = px.pie(mitre_df, names="mitre_id", title="Distribusi Teknik Serangan", template="plotly_white")
            fig1.update_traces(textfont_size=14)
            st.plotly_chart(fig1, use_container_width=True)
    with col_r:
        st.subheader("SOAR Graduated Response & Stateful Correlation")
        tier_df = df["soar_tier"].value_counts().rename_axis("soar_tier").reset_index(name="count")
        fig2 = px.bar(tier_df, x="soar_tier", y="count", title="Aksi Mitigasi SOAR", template="plotly_white")
        fig2.update_layout(xaxis_tickangle=-20, font=dict(size=12))
        st.plotly_chart(fig2, use_container_width=True)

    st.subheader("Audit Log SIEM (100% Pseudonimisasi UU PDP No. 27/2022)")
    st.dataframe(
        df[[
            "alert_id", "src_ip_pseudonym", "dst_port", "predicted_label",
            "threat_score", "mitre_id", "soar_tier", "soar_action",
        ]].head(25),
        use_container_width=True,
    )

with st.expander("Riwayat Eksekusi TTL Auto-Rollback (Firewall Unblock)"):
    rb = audit.get("rollback_history", [])
    if rb:
        st.dataframe(pd.DataFrame(rb), use_container_width=True)
    else:
        st.info("Belum ada blokir yang kedaluwarsa.")

st.subheader("Human-in-the-Loop (HITL) Approval Console")
pending = {k: v for k, v in audit.get("hitl_queue", {}).items() if v["status"] == "PENDING_ANALYST_APPROVAL"}
if not pending:
    st.info("Tidak ada insiden yang menunggu persetujuan HITL saat ini.")
else:
    for aid, info in list(pending.items())[:10]:
        tag = " [CORRELATED SLOW-RATE EVASION]" if info.get("correlated_escalation") else ""
        with st.expander(f"Alert {aid[:13]}... | Score: {info['threat_score']} | {info['mitre_attack']['technique_id']}{tag}"):
            st.write(f"**Pseudonim Sumber:** `{info['src_ip_pseudonym']}` | **Label:** `{info['predicted_label']}`")
            st.json(info["xai_top_features"])
            b1, b2 = st.columns(2)
            if b1.button("Approve & Block IP", key=f"app_{aid}", disabled=not is_auth):
                requests.post(f"{SOAR_SERVICE_URL}/hitl/approve/{aid}?approve=true", headers=HEADERS, timeout=5)
                st.success("Blokir disetujui & disinkronkan ke database SIEM!")
                st.rerun()
            if b2.button("Reject (False Positive)", key=f"rej_{aid}", disabled=not is_auth):
                requests.post(f"{SOAR_SERVICE_URL}/hitl/approve/{aid}?approve=false", headers=HEADERS, timeout=5)
                st.warning("Ditandai sebagai False Positive & disinkronkan ke database SIEM!")
                st.rerun()
