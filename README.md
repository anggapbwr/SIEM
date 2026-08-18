# 🛡️ Executive SOC Command Cockpit — SIEM Tier 1 Triage Console

<div align="center">

[![FastAPI](https://img.shields.io/badge/FastAPI-005571?style=for-the-badge&logo=fastapi)](https://fastapi.tiangolo.com/)
[![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=Streamlit&logoColor=white)](https://streamlit.io/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Plotly](https://img.shields.io/badge/Plotly-3F4F75?style=for-the-badge&logo=plotly&logoColor=white)](https://plotly.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14-red?style=for-the-badge)](https://attack.mitre.org/)
[![NIST SP 800-61](https://img.shields.io/badge/NIST-SP%20800--61%20Rev.2-blue?style=for-the-badge)](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)

**Next-Generation Security Operations Center (SOC) Command Console & SIEM Telemetry Ingestion Platform**  
*Viewport-fitted Obsidian Cyber aesthetic (Zero-Scroll 1080p), Real-Time NIDS & Host Auth Ingestion, Automated MITRE ATT&CK® Enrichment, and Endsley Situation Awareness Decision Support.*

[Fitur Utama](#-fitur-utama) • [Arsitektur Sistem](#-arsitektur-sistem) • [Framework Keamanan](#-framework-keamanan) • [Panduan Instalasi](#-panduan-instalasi--menjalankan) • [Dokumentasi API](#-dokumentasi-api-backend) • [Struktur Proyek](#-struktur-proyek)

</div>

---

## 📖 Ringkasan Proyek (Overview)

**Executive SOC Command Cockpit** adalah platform SIEM (*Security Information and Event Management*) Tier 1 Triage berbasis AI & Telemetri Real-time. Aplikasi ini dirancang khusus untuk analis SOC (*Security Operations Center*) guna memproses, memvalidasi, dan mengevaluasi insiden keamanan siber dengan latensi rendah, visibilitas kontekstual mendalam, dan *workflow* eskalasi standar industri.

Sistem mengintegrasikan telemetri dari:
1. **Network IDS**: Format log Suricata EVE JSON.
2. **Host Authentication**: Log `/var/log/auth.log` Linux syslog (SSH brute-force, unauthorized sudo, privilege escalation).

---

## ✨ Fitur Utama

- 🖥️ **Obsidian Void Cyber Aesthetic (100vh Zero-Scroll)**: Antarmuka *viewport-locked* dengan rasio interaktif **58:42 Split Layout** (Grid Investigasi & Triage Panel) yang nyaman tanpa scrolling vertikal pada resolusi 1920x1080.
- ⚡ **Real-Time Ingestion Pipeline (FastAPI Backend)**: REST API berkinerja tinggi untuk parsing, normalisasi, dan pengayaan log jaringan dan host.
- 🧠 **Automated MITRE ATT&CK® Taxonomy Engine**: Pemetaan otomatis signature ancaman ke taktik (*Initial Access, Credential Access, Lateral Movement, dll.*) serta ID teknik (*T1190, T1110, T1071.004, dll.*).
- 🎯 **Endsley's Situation Awareness 3-Level Inspector**:
  - **Level 1 (Perception)**: IP sumber, IP tujuan, port, protokol, dan raw payload log.
  - **Level 2 (Comprehension)**: Klasifikasi MITRE ATT&CK, tingkatan aset (*Crown Jewel, High, Medium, Low*), dan tipe ancaman.
  - **Level 3 (Projection & Containment)**: Risiko pergerakan lateral (*lateral movement risk*) dan rekomendasi langkah kontainmen NIST.
- 📊 **Executive Glass KPI Strip**:
  - Total Telemetri Ter-ingest.
  - Antrean Insiden Kritis (*Critical Queue*).
  - Taktik MITRE Aktif.
  - Dynamic MTTD (*Mean Time to Detect*) vs SLA Benchmark Target.
- 🚀 **1-Click Analyst Action & Dispatch**:
  - **Escalate to Tier 2**: Otomatis membuat tiket investigasi mendalam (NIST SP 800-61) dan integrasi SOAR.
  - **Resolve False Positive**: Menandai alert aman (*benign*) dan membuat rekomendasi *suppression rule tuning*.
- 🧪 **Live Attack Simulation & Injector**: Fitur sidebar untuk menyimulasikan serangan real-time (Suricata Zero-Day RCE Probe & SSH Brute Force) ke dalam pipeline telemetri.
- 🛡️ **Hybrid Standalone Mode**: Tetap dapat beroperasi mulus dalam mode *mock sandbox* ketika server backend Ubuntu/FastAPI sedang offline.

---

## 🏗️ Arsitektur Sistem

```mermaid
flowchart TD
    subgraph Sources["📡 Telemetry Data Sources"]
        S1["Suricata NIDS<br/>(EVE JSON)"]
        S2["Linux Host Logs<br/>(/var/log/auth.log)"]
        S3["Live Attack Injector<br/>(Streamlit Sidebar)"]
    end

    subgraph Backend["⚡ FastAPI Ingestion Engine (Port 8000)"]
        P1["Parser & Normalizer<br/>(backend/parser.py)"]
        M1["MITRE ATT&CK Mapper<br/>(utils/mitre_mapper.py)"]
        DB[("In-Memory / Persistent<br/>Alert Store")]
        API["REST API Router<br/>(backend/main.py)"]
        
        P1 --> M1 --> DB --> API
    end

    subgraph Frontend["🖥️ Executive SOC Cockpit (Streamlit :8501)"]
        KPI["Glass KPI Strip<br/>(Total, Critical, MTTD)"]
        GRID["58:42 Interactive Grid<br/>(Plotly Charts + Table)"]
        SA["Endsley SA Inspector<br/>(Level 1-3 Deep Context)"]
        ACT["Dispatch Station<br/>(Escalate / Resolve FP)"]
    end

    S1 -->|POST /api/ingest/suricata| P1
    S2 -->|POST /api/ingest/authlog| P1
    S3 -->|HTTP Ingestion| API

    API -->|GET /api/alerts| Frontend
    ACT -->|POST /api/alerts/escalate| API
    ACT -->|POST /api/alerts/resolve| API
```

---

## 🛡️ Framework Keamanan

Aplikasi ini dibangun dengan kepatuhan penuh terhadap standar operasi keamanan siber global:

### 1. NIST SP 800-61 Rev. 2 (Incident Handling Lifecycle)
* **Preparation**: Konfigurasi batasan SLA dan klasifikasi kekritisan aset (*Asset Criticality Matrix*).
* **Detection & Analysis**: Normalisasi log otomatis, deteksi anomali, kalkulasi MTTD, dan pemetaan taktik.
* **Containment, Eradication & Recovery**: Rekomendasi aksi kontainmen instan per teknik penyerangan.
* **Post-Incident Activity**: Pelacakan tiket eskalasi dan dokumentasi *False Positive suppression*.

### 2. Endsley's Situation Awareness Model
| Level SA | Fokus Analisis | Implementasi di Dashboard |
| :--- | :--- | :--- |
| **Level 1: Perception** | Status & elemen saat ini | Vektor transmisi (`src_ip:port` $\rightarrow$ `dest_ip:port`), protokol, timestamp, raw payload snippet. |
| **Level 2: Comprehension** | Pemahaman makna situasi | ID Teknik & Taktik MITRE ATT&CK, Asset Criticality (*Crown Jewel*), True Positive categorization. |
| **Level 3: Projection** | Proyeksi dampak ke depan | Estimasi risiko *Lateral Spread*, target aset selanjutnya, SOP aksi kontainmen. |

---

## 🚀 Panduan Instalasi & Menjalankan

### Prasyarat
- Python 3.10 atau versi yang lebih baru.
- Git.

### 1. Kloning Repositori
```bash
git clone https://github.com/anggapbwr/SIEM.git
cd SIEM
```

### 2. Buat Virtual Environment & Install Dependensi
```bash
# Membuat virtual environment
python -m venv .venv

# Aktivasi virtual environment
# Di Windows:
.venv\Scripts\activate
# Di Linux/macOS:
source .venv/bin/activate

# Install dependensi
pip install -r requirements.txt
```

### 3. Menjalankan Aplikasi

Anda dapat menjalankan backend FastAPI dan antarmuka Streamlit secara bersamaan:

#### Terminal 1 — Menjalankan Backend Ingestion API (FastAPI)
```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
*API docs akan tersedia di: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)*

#### Terminal 2 — Menjalankan Executive SOC Cockpit (Streamlit)
```bash
streamlit run app.py
```
*Akses antarmuka SOC di browser: [http://localhost:8501](http://localhost:8501)*

> **Catatan:** Jika backend tidak dijalankan, antarmuka Streamlit akan otomatis beralih ke mode **Sandbox Mock Stream** sehingga seluruh fitur visualisasi dan triage tetap dapat diuji.

---

## 📡 Dokumentasi API Backend

FastAPI menyediakan endpoint OpenAPI / Swagger interaktif pada rute `/docs`.

| Method | Endpoint | Deskripsi |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Memeriksa status kesehatan pipeline telemetri SIEM. |
| `GET` | `/api/alerts` | Mengambil seluruh insiden yang telah dinormalisasi dan diperkaya (*enriched*). |
| `GET` | `/api/metrics/kpi` | Mendapatkan ringkasan metrik SOC (Total, Critical, Queue, MTTD). |
| `POST` | `/api/ingest/suricata` | Meng-ingest raw log NIDS Suricata (EVE JSON format). |
| `POST` | `/api/ingest/authlog` | Meng-ingest baris log autentikasi host Linux (`/var/log/auth.log`). |
| `POST` | `/api/alerts/escalate` | Melakukan eskalasi insiden Tier 1 $\rightarrow$ Tier 2 (NIST Ticket Generation). |
| `POST` | `/api/alerts/resolve` | Menyelesaikan alert sebagai False Positive & membuat aturan supresi. |
| `POST` | `/api/alerts/reset` | Mereset database telemetri ke sampel simulasi awal. |

### Contoh Pengujian Ingest via cURL

```bash
# Ingest Suricata NIDS Alert
curl -X POST "http://127.0.0.1:8000/api/ingest/suricata" \
     -H "Content-Type: application/json" \
     -d '{
       "timestamp": "2026-08-18T14:30:00Z",
       "event_type": "alert",
       "src_ip": "194.26.29.112",
       "src_port": 54123,
       "dest_ip": "srv-ecommerce-web01.corp",
       "dest_port": 443,
       "proto": "TCP",
       "alert": {
         "action": "allowed",
         "signature": "Web Shell Injection & Arbitrary Command Execution",
         "category": "Web Attack",
         "severity": 1
       }
     }'
```

---

## 📂 Struktur Proyek

```text
SIEM/
├── app.py                     # Entry point utama Streamlit SOC Cockpit
├── config.py                  # Konfigurasi SLA, endpoint, tema warna, dan konstanta
├── requirements.txt           # Daftar pustaka Python yang dibutuhkan
│
├── backend/                   # FastAPI Backend & Telemetry Ingestion Engine
│   ├── __init__.py
│   ├── main.py                # Router REST API, middleware, & handler endpoint
│   ├── models.py              # Schema Pydantic untuk telemetri & permintaan eskalasi
│   └── parser.py              # Parser log Suricata EVE JSON & Linux auth.log
│
├── components/                # Komponen Visual & UI Cockpit
│   ├── __init__.py
│   ├── alert_table.py         # 58:42 Layout Split: Charts, Grid Table, & SA Inspector
│   ├── charts.py              # Plotly Visual Threats & Severity Matrix
│   └── kpi_cards.py           # Headline KPI Glass Strip (MTTD, Critical, Active Tactics)
│
├── services/                  # Komunikasi Layanan & API Client
│   ├── __init__.py
│   └── api_client.py          # HTTP Client ke backend FastAPI & Fallback Mock Generator
│
├── utils/                     # Utility & Domain Knowledge Base
│   ├── __init__.py
│   ├── helpers.py             # Kalkulator MTTD, evaluasi SLA, format waktu, Obsidian badges
│   └── mitre_mapper.py        # Knowledge base taksonomi MITRE ATT&CK & Asset Criticality
│
└── scripts/                   # Utilitas operasional & otomasi Git
    ├── git_ops.py
    └── setup_git.py
```

---

## 🎨 Palet Warna & Desain UI

Aplikasi menerapkan sistem desain **Obsidian Cyber Slate**:
- **Background Utama**: `#0B0F17` (Deep Cyber Void)
- **Container Panel**: `#131B26` dengan subtle glass border `rgba(255, 255, 255, 0.08)`
- **Aksen Tingkat Keparahan (Severity Palette)**:
  - `CRITICAL`: `#EF4444` (Vibrant Crimson)
  - `HIGH`: `#F97316` (Amber Orange)
  - `MEDIUM`: `#FBBF24` (Cyber Yellow)
  - `LOW`: `#10B981` (Emerald Green)
  - `INFORMATIONAL`: `#38BDF8` (Electric Blue)

---

## 👨‍💻 Kontributor & Lisensi

Dikembangkan oleh **[Aswangga Prabaswara](https://github.com/anggapbwr)**  
Proyek ini dilisensikan di bawah [MIT License](LICENSE).
