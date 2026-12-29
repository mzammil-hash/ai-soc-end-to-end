# End-to-End AI Security System (AI-SOC v2.0)

Prototipe **Sistem Deteksi dan Pencegahan Intrusi Berbasis AI secara *End-to-End*** dengan *Explainable AI* (**TreeSHAP**), optimasi inferensi **ONNX Runtime**, korelasi **SIEM *Stateful* berbasis MITRE ATT&CK**, kepatuhan privasi data **UU PDP No. 27 Tahun 2022** (*Zero-PII Logging*), serta orkestrasi **SOAR *Graduated Response*** (*Whitelist Guard*, *Human-in-the-Loop*, dan *Live TTL Auto-Rollback*).

> **Mata Kuliah:** PJ065 – Cyber Security (Program Studi Magister Informatika PJJ)  
> **Dosen Pengampu:** Melwin Syafrizal, S.Kom., M.Eng., Ph.D.  
> **Tim Peneliti:**
> - Mohamad Arjun Rizqian (`25.55.1769`)
> - Moh. Zammil Rosi (`25.55.1781`)
> - Suharto (`25.55.1829`)
>
> **Video Demonstrasi Sistem (Unlisted YouTube):** `https://youtu.be/[ISI_LINK_VIDEO_DEMO_ANDA]`

---

## Arsitektur 5 Lapisan (*End-to-End Pipeline*)

```text
[Layer 1: Data Collection]
   Generator / Pemutar Aliran Telemetri Jaringan (12 Fitur Flow terkalibrasi CIC-IDS2017)
        |
        v
[Layer 2: Ingestion & Privacy Preprocessing]
   Redis Streams (raw-telemetry) + Pseudonimisasi HMAC-SHA256 (UU PDP No. 27/2022)
        |
        v
[Layer 3: AI Inference & Explainable AI Engine]
   FastAPI (X-API-Key) + ONNX Runtime (Random Forest) + Selective TreeSHAP (S >= 0.45)
        |
        v
[Layer 4: SIEM & Stateful Correlation]
   SQLite WAL Indexer + MITRE ATT&CK (T1110, T1046, T1498)
   + Redis Sliding-Window Correlation (>= 5 hits Tier 1 dalam 60 dtk -> Eskalasi HITL)
        |
        v
[Layer 5: Automated Response / SOAR]
   Declarative Playbook (playbooks/soar_policy.yaml) + FastAPI Webhook (X-API-Key)
   + Whitelist Guard + Graduated Response (Tier 1/2/3) + HITL Ber-PIN + Live TTL Auto-Rollback
```

### Keunggulan & Penguatan Keamanan (*Hardening* v2.0)
1. **Zero-PII Logging (UU PDP No. 27/2022):** Pemetaan alamat IP asli hanya disimpan sementara (*ephemeral*) di memori lapisan *enforcement* firewall dan **tidak pernah** tertulis pada log SIEM, respons SOAR, maupun JSON alert (`pii_ip_leak_detected: false`).
2. **Korelasi *Stateful* Anti *Slow-Rate Evasion*:** Menggunakan *Redis Sorted Set* dengan jendela geser 60 detik untuk menggabungkan akumulasi serangan laju lambat berulang ($\ge 5$ *hits* Tier 1 dari pseudonim sumber yang sama) menjadi eskalasi otomatis **`TIER_2_CORRELATED_HITL`**.
3. **Kebijakan Deklaratif YAML:** Seluruh ambang batas Tier 1–3, daftar *whitelist* infrastruktur, pemetaan MITRE ATT&CK, dan durasi TTL dikelola secara terpisah di `playbooks/soar_policy.yaml`.
4. **Live TTL Auto-Rollback & Sinkronisasi HITL:** *Background thread* nyata mencabut blokir saat masa berlaku habis dan mencatat audit *unblock*; tombol *Approve/Reject* pada konsol Streamlit dilindungi PIN analis dan langsung menyinkronkan status ke database SIEM.
5. **Autentikasi Antar-Layanan:** Seluruh endpoint API Layer 3 dan Layer 5 diproteksi autentikasi `X-API-Key` serta manajemen *secrets* berbasis `.env` (bebas *hardcoded credentials*).

---

## Struktur Repositori

```text
ai-soc-end-to-end/
├── playbooks/
│   └── soar_policy.yaml              # Playbook deklaratif SOAR, MITRE, & korelasi
├── src/
│   ├── __init__.py
│   ├── ai_service.py                 # Layer 3: FastAPI + ONNX Runtime + Selective TreeSHAP
│   ├── soar_service.py               # Layer 5: SOAR Webhook, Whitelist, HITL, Live TTL Rollback
│   ├── pipeline_worker.py            # Layer 2 & 4: Redis Streams, HMAC UU PDP, Stateful Correlation
│   └── siem_dashboard.py             # Konsol SIEM & HITL Approval (Streamlit, Light Theme)
├── scripts/
│   ├── train_and_benchmark.py        # Pelatihan model, ekspor ONNX, & studi ablasi latensi
│   └── run_redteam_eval.py           # Pengujian 4 tahap (Baseline, Red Teaming, Evasion, Rollback)
├── notebooks/
│   └── AI_SOC_End_to_End_Release.ipynb  # Opsi reproduksi 1-klik di Google Colab
├── docs/
│   ├── figures/                      # 4 grafik evaluasi standar IEEE (300 DPI)
│   ├── paper_metrics_summary.json    # Ringkasan metrik terverifikasi
│   └── sample_alert_uupdp.json       # Bukti JSON alert terstandar bebas PII
├── Dockerfile                        # Image terisolasi berbasis Python 3.11-slim
├── docker-compose.yml                # Orkestrasi penuh 6 container di jaringan lab terisolasi
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## Panduan Reproduksi (*Reproducibility Guide*)

### Opsi 1 — Menjalankan di Lingkungan Lab Terisolasi via Docker Compose (Direkomendasikan)

**Prasyarat:** Docker Engine $\ge 24.0$ dan Docker Compose v2.

```bash
# 1. Clone repositori
git clone https://github.com/mzammil-hash/ai-soc-end-to-end.git
cd ai-soc-end-to-end

# 2. Siapkan variabel lingkungan (secrets & PIN analis)
cp .env.example .env

# 3. Bangun image & jalankan seluruh 5 lapisan (otomatis melatih model ONNX terlebih dahulu)
docker compose up --build -d

# 4. Pastikan seluruh layanan berstatus healthy
docker compose ps

# 5. Jalankan skrip simulasi pengujian 4 tahap (Baseline, Red Teaming, Slow-Rate Evasion, Whitelist, TTL Rollback)
docker compose exec pipeline-worker python scripts/run_redteam_eval.py
```

Akses **Dasbor SIEM & Konsol HITL** melalui browser pada: **`http://localhost:8501`**  
Masukkan PIN Analis bawaan dari `.env` (`SOC2026`) pada *sidebar* untuk mengaktifkan tombol **Approve & Block IP** / **Reject (False Positive)**.

Untuk menghentikan dan membersihkan lingkungan lab:
```bash
docker compose down -v
```

---

### Opsi 2 — Reproduksi 1-Klik di Google Colab (Tanpa Instalasi Lokal)

1. Buka [Google Colab](https://colab.research.google.com/).
2. Unggah berkas **`notebooks/AI_SOC_End_to_End_Release.ipynb`**.
3. Klik **`Runtime` -> `Run all`**.
4. Tunggu 1–2 menit hingga seluruh pengujian 4 tahap, 4 grafik 300 DPI, arsip aset `.zip`, dan URL publik dasbor Streamlit (`trycloudflare.com`) selesai ditampilkan.

---

## Ringkasan Hasil Pengujian Empiris (v2.0 Clean Run)

### 1. Performa Klasifikasi & Kecepatan Operasional (200 Aliran Evaluasi + 2 Uji Kontrol Risiko)

| Ambang Batas | TP / FP / TN / FN | Precision | Recall | F1-Score | FPR | Incident MTTD (Mean / P95) | Incident MTTR (Mean / P95) | SOAR Overhead |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **$T = 0.50$** | 118 / 1 / 79 / 2 | **0.9916** | **0.9833** | **0.9874** | **0.0125** | 274.48 / 842.30 ms | 284.05 / 851.65 ms | **9.58 ms** |
| **$T = 0.65$** | 113 / 0 / 80 / 7 | **1.0000** | **0.9417** | **0.9700** | **0.0000** | 250.00 / 829.79 ms | 259.23 / 842.34 ms | **9.23 ms** |

- **ROC-AUC:** `0.9997` | **PR-AP:** `0.9998`
- **Slow-Rate Evasion (20 aliran):** Rentang skor `0.4356 – 0.9025` (Mean `0.7467`, SD `0.1596`); 12 aliran langsung ke `TIER_2_HITL_ESCALATION`, 4 aliran awal masuk `TIER_1_LOG_ENRICH`, dan **2 aliran skor rendah berhasil dieskalasi otomatis menjadi `TIER_2_CORRELATED_HITL`** oleh mesin korelasi *stateful* Layer 4.
- **Verifikasi Kontrol Risiko:** *Whitelist Guard* mencegah blokir pada gateway `192.168.10.1` (`BLOCK_PREVENTED_BY_WHITELIST`), *Live TTL Auto-Rollback* (3 detik) tereksekusi nyata (`AUTO_ROLLBACK_EXECUTED`), dan kebocoran IP asli pada SIEM/SOAR **0% (`pii_ip_leak_detected: false`)**.

### 2. Studi Ablasi Latensi Inferensi (500 Inferensi Tunggal)

| Konfigurasi Mesin Inferensi | Mean (ms) | P50 (ms) | P95 (ms) | P99 (ms) | Speedup vs Sklearn |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Scikit-Learn Native (Python) | 60.3326 | 57.0816 | 94.5653 | 114.9660 | 1.00x |
| **ONNX Runtime (Core)** | **0.2066** | **0.1743** | **0.2431** | **1.1202** | **292.06x** |
| ONNX Runtime + Selective TreeSHAP | 6.6088 | 5.6830 | 13.4902 | 18.2050 | 9.13x |

### 3. Visualisasi Evaluasi

| Confusion Matrix | ROC & Precision-Recall Curve |
| :---: | :---: |
| ![Confusion Matrix](docs/figures/fig_confusion_matrix.png) | ![ROC PR Curve](docs/figures/fig_roc_pr_curve.png) |

| Ablasi Latensi Inferensi | Distribusi MITRE ATT&CK & SOAR |
| :---: | :---: |
| ![Latency Ablation](docs/figures/fig_latency_benchmark.png) | ![SIEM SOAR Summary](docs/figures/fig_siem_soar_summary.png) |

---

## Lisensi

Proyek ini dirilis di bawah lisensi [MIT](LICENSE) untuk keperluan riset akademis dan pembelajaran keamanan siber di lingkungan lab terisolasi.
