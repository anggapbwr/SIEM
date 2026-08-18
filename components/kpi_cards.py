"""
components/kpi_cards.py
Compact KPI strip for the SOC command cockpit.

Fixes applied in this rebuild:
- Colors now pulled from config.SEVERITY_COLORS instead of separate hardcoded
  hex values, so KPI cards, table rows, and charts all agree on what
  "critical" looks like.
- Critical Queue card gets a visually heavier accent since it's the number
  that should draw the analyst's eye first.
"""
import streamlit as st
import pandas as pd
from config import BENCHMARK_MTTD_MINUTES, SEVERITY_COLORS
from utils.helpers import calculate_mttd

_ACCENT_BLUE = "#378ADD"
_ACCENT_PURPLE = "#7F77DD"
_ACCENT_GREEN = "#63A05A"


def _kpi_card(label: str, sub: str, value: str, accent: str, value_color: str, emphasize: bool = False):
    border_width = "4px" if emphasize else "3px"
    st.markdown(
        f"""
        <div style="background: rgba(19, 27, 38, 0.9); border: 1px solid rgba(255, 255, 255, 0.08);
                    border-left: {border_width} solid {accent}; border-radius: 6px; padding: 6px 12px;
                    display: flex; justify-content: space-between; align-items: center; height: 50px;">
            <div>
                <div style="color: #94A3B8; font-size: 0.65rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em;">{label}</div>
                <div style="color: {accent}; font-size: 0.62rem; margin-top: 1px;">{sub}</div>
            </div>
            <div style="color: {value_color}; font-size: 1.35rem; font-weight: 700; font-family: 'JetBrains Mono', monospace;">{value}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_cards(df: pd.DataFrame, is_pipeline_online: bool = False):
    """Render the 4 headline KPI cards: total ingested, critical queue, MITRE tactics, MTTD."""
    total_alerts = len(df) if not df.empty else 0

    critical_count = 0
    if not df.empty and "severity" in df.columns:
        critical_count = int((df["severity"].astype(str).str.upper() == "CRITICAL").sum())

    distinct_tactics = 0
    if not df.empty and "mitre_tactic" in df.columns:
        distinct_tactics = int(df["mitre_tactic"].nunique())

    try:
        mttd_val = calculate_mttd(df) if not df.empty else BENCHMARK_MTTD_MINUTES
    except Exception:
        mttd_val = BENCHMARK_MTTD_MINUTES
    mttd_display = f"{mttd_val:.1f}m"

    col1, col2, col3, col4 = st.columns(4, gap="small")

    with col1:
        _kpi_card("Total ingested", "Suricata + auth.log", f"{total_alerts:,}", _ACCENT_BLUE, "#F8FAFC")

    with col2:
        _kpi_card(
            "Critical queue", "Immediate action", str(critical_count),
            SEVERITY_COLORS["CRITICAL"], SEVERITY_COLORS["CRITICAL"], emphasize=True,
        )

    with col3:
        _kpi_card("Active MITRE tactics", "Unique kill-chains", str(distinct_tactics), _ACCENT_PURPLE, _ACCENT_PURPLE)

    with col4:
        _kpi_card("MTTD benchmark", "SLA target < 5.0m", mttd_display, _ACCENT_GREEN, _ACCENT_GREEN)
