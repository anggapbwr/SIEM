"""
app.py
Executive SOC Command Cockpit — Minimalist Cyber Aesthetic
Streamlit Main Application Entry Point
Implements NIST SP 800-61 Incident Handling Lifecycle and Endsley's Situation Awareness Model.
Viewport-Fitted 100vh (Zero Vertical Scrolling on 1920x1080) with 58:42 Interactive Operational Grid.
"""
from datetime import datetime, timezone
import streamlit as st
import pandas as pd

from config import (
    APP_TITLE,
    APP_SUBTITLE,
    SOC_OPERATOR_ROLE,
    DEFAULT_ANALYST_ID,
    UBUNTU_API_HOST,
    SLA_TRIAGE_MINUTES
)
from services.api_client import (
    get_security_alerts,
    check_pipeline_health,
    ingest_live_suricata_event,
    ingest_live_authlog_event
)
from components.kpi_cards import render_kpi_cards
from components.alert_table import render_live_triage_table


# ==============================================================================
# 1. STREAMLIT PAGE CONFIGURATION (WIDE + COLLAPSED SIDEBAR)
# ==============================================================================
st.set_page_config(
    page_title="Executive SOC Cockpit",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ==============================================================================
# 2. OBSIDIAN VOID CYBER COCKPIT STYLING (VIEWPORT LOCK 100vh / NO-SCROLL)
# ==============================================================================
st.markdown(
    """
    <style>
        /* Import Fonts */
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600;700&display=swap');
        
        /* Zero-Scroll Viewport Lock */
        html, body, [data-testid="stAppViewContainer"] {
            height: 100vh !important;
            max-height: 100vh !important;
            overflow: hidden !important;
            background-color: #0b0f17 !important;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "JetBrains Mono", sans-serif !important;
            color: #CBD5E1 !important;
        }

        /* Hide Default Streamlit Header/Footer */
        header[data-testid="stHeader"], footer, #MainMenu {
            display: none !important;
            visibility: hidden !important;
        }

        /* Viewport Fitting Container */
        .block-container {
            padding: 0.5rem 1.2rem 0rem 1.2rem !important;
            max-width: 100% !important;
            height: 100vh !important;
            display: flex !important;
            flex-direction: column !important;
        }

        /* Tight Margins */
        h1, h2, h3, h4, p {
            margin-top: 0 !important;
            margin-bottom: 0.15rem !important;
        }
        
        code, pre {
            font-family: 'JetBrains Mono', monospace !important;
        }

        /* Header Bar Styling */
        .soc-header-bar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 2px 0px 6px 0px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            margin-bottom: 6px;
        }
        
        .soc-brand {
            font-size: 1.25rem;
            font-weight: 800;
            color: #F8FAFC;
            letter-spacing: -0.02em;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .soc-badge-pill {
            background: rgba(99, 102, 241, 0.15);
            color: #818CF8;
            border: 1px solid rgba(99, 102, 241, 0.35);
            border-radius: 4px;
            padding: 1px 7px;
            font-size: 0.68rem;
            font-weight: 600;
        }

        /* Form Inputs Polish */
        div[data-testid="stSelectbox"], div[data-testid="stTextInput"] {
            margin-bottom: 2px;
        }

        div[data-testid="stSelectbox"] > div, div[data-testid="stTextInput"] > div {
            min-height: 28px !important;
            background-color: #131B26 !important;
            border-color: rgba(255, 255, 255, 0.08) !important;
            color: #F8FAFC !important;
        }

        /* Sidebar Styling */
        section[data-testid="stSidebar"] {
            background-color: #131B26;
            border-right: 1px solid rgba(255, 255, 255, 0.08);
        }

        /* Primary Action Buttons */
        .stButton>button {
            border-radius: 4px;
            font-weight: 600;
            font-size: 0.78rem;
            padding: 3px 10px;
            transition: all 0.15s ease-in-out;
        }
    </style>
    """,
    unsafe_allow_html=True
)

# ==============================================================================
# 3. SESSION STATE INITIALIZATION & DATA FETCHING
# ==============================================================================
if "alerts_df" not in st.session_state:
    fetched_df, is_online = get_security_alerts()
    st.session_state["alerts_df"] = fetched_df
    st.session_state["is_online"] = is_online
    st.session_state["last_sync_time"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")

if "is_online" not in st.session_state:
    online_status, _ = check_pipeline_health()
    st.session_state["is_online"] = online_status

# ==============================================================================
# 4. SIDEBAR CONTROLS (COLLAPSED BY DEFAULT FOR DEMO / INJECTION)
# ==============================================================================
with st.sidebar:
    st.markdown("### 🛡️ SOC Telemetry Controls")
    st.markdown(f"**Operator:** `{DEFAULT_ANALYST_ID}` | **Role:** `{SOC_OPERATOR_ROLE}`")
    
    is_live = st.session_state.get("is_online", False)
    if is_live:
        st.success(f"🟢 **FastAPI Pipeline: ONLINE**\n\n`{UBUNTU_API_HOST}`")
    else:
        st.warning(f"🟡 **Backend Offline / Sandbox Stream**\n\n`{UBUNTU_API_HOST}`")

    if st.button("🔄 Sync Telemetry Stream", use_container_width=True):
        new_df, new_online_state = get_security_alerts()
        st.session_state["alerts_df"] = new_df
        st.session_state["is_online"] = new_online_state
        st.session_state["last_sync_time"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
        st.toast("Feed synchronized!", icon="✅")
        st.rerun()

    st.markdown("---")
    st.markdown("#### ⚡ Live Attack Injectors")
    
    # 1. Suricata Injector
    if st.button("🌐 Inject Suricata NIDS Probe", use_container_width=True):
        now_ts = datetime.now(timezone.utc).isoformat()
        eve_payload = {
            "timestamp": now_ts,
            "event_type": "alert",
            "src_ip": "194.26.29.112",
            "src_port": 54123,
            "dest_ip": "srv-k8s-ingress.corp",
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "signature": "Zero-Day Remote Code Execution Probe (CVE-2026-X)",
                "category": "Web Attack",
                "severity": 1
            }
        }
        ingest_live_suricata_event(eve_payload)
        new_df, _ = get_security_alerts()
        st.session_state["alerts_df"] = new_df
        st.toast("Suricata NIDS alert injected!", icon="🚨")
        st.rerun()

    # 2. Host Auth Injector
    if st.button("🔑 Inject SSH Brute Force Event", use_container_width=True):
        now_ts = datetime.now(timezone.utc).isoformat()
        auth_entry = {
            "timestamp": now_ts,
            "hostname": "srv-bastion-gateway.corp",
            "service": "sshd",
            "raw_message": "Failed password for invalid user admin from 195.154.122.90 port 38921 ssh2",
            "src_ip": "195.154.122.90",
            "username": "admin"
        }
        ingest_live_authlog_event(auth_entry)
        new_df, _ = get_security_alerts()
        st.session_state["alerts_df"] = new_df
        st.toast("Host auth.log event injected!", icon="🔑")
        st.rerun()

# ==============================================================================
# 5. HEADER BAR (~50px)
# ==============================================================================
current_utc = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
host_display = UBUNTU_API_HOST.replace("http://", "").replace("https://", "")
is_online = st.session_state.get("is_online", False)

st.markdown(
    f"""
    <div class="soc-header-bar">
        <div class="soc-brand">
            <span>🛡️ SOC COCKPIT</span>
            <span class="soc-badge-pill">Tier 1 Console</span>
            <span style="font-size: 0.68rem; color: #94A3B8; font-weight: 500;">NIST SP 800-61 Rev. 2</span>
        </div>
        <div style="display: flex; align-items: center; gap: 12px;">
            <div style="font-size: 0.72rem; color: {'#34D399' if is_online else '#FBBF24'}; background: rgba(19, 27, 38, 0.8); border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 4px; padding: 2px 8px;">
                <b>Pipeline:</b> {'🟢 ONLINE' if is_online else '🟡 MOCK'} (<code>{host_display}</code>)
            </div>
            <div style="font-size: 0.72rem; color: #94A3B8; background: rgba(19, 27, 38, 0.8); border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 4px; padding: 2px 8px;">
                <b>SLA Target:</b> <code>⏱️ {SLA_TRIAGE_MINUTES}m</code>
            </div>
            <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.82rem; font-weight: 700; color: #38BDF8; background: #131B26; border: 1px solid rgba(255, 255, 255, 0.1); border-radius: 4px; padding: 2px 8px;">
                {current_utc}
            </div>
        </div>
    </div>
    """,
    unsafe_allow_html=True
)

# Active DataFrame
df = st.session_state["alerts_df"]

# ==============================================================================
# 6. COMPACT KPI GLASS STRIP (~60px)
# ==============================================================================
render_kpi_cards(df, is_pipeline_online=is_online)

st.markdown("<div style='margin-top: 4px;'></div>", unsafe_allow_html=True)

# ==============================================================================
# 7. MAIN OPERATIONAL 58:42 SPLIT LAYOUT
# ==============================================================================
render_live_triage_table(df)
