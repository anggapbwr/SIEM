"""
components/charts.py
Mini-Visuals Threat Charts for Executive SOC Command Cockpit.
Provides dual Plotly charts (MITRE Tactics Bar & Severity Donut) with transparent backgrounds and max height <= 125px.
"""
import streamlit as st
import pandas as pd
import plotly.express as px
from config import SEVERITY_COLORS


def render_threat_charts(df: pd.DataFrame):
    """
    Render ultra-compact dual threat charts:
    - Left: Top MITRE ATT&CK Tactics (Horizontal Bar, height ~125px)
    - Right: Severity Matrix (Donut Chart, height ~125px)
    """
    if df.empty:
        st.info("No telemetry available for visual distribution.")
        return

    c1, c2 = st.columns([1.3, 0.7], gap="small")
    
    # --------------------------------------------------------------------------
    # 1. MITRE ATT&CK Tactic Distribution (Horizontal Bar Chart)
    # --------------------------------------------------------------------------
    with c1:
        if "mitre_tactic" in df.columns:
            tactic_counts = (
                df["mitre_tactic"]
                .value_counts()
                .reset_index()
            )
            tactic_counts.columns = ["Tactic", "Count"]
            tactic_counts = tactic_counts.head(5).sort_values(by="Count", ascending=True)
            
            fig_tactic = px.bar(
                tactic_counts,
                x="Count",
                y="Tactic",
                orientation="h",
                text="Count",
                color="Count",
                color_continuous_scale=["#4338CA", "#6366F1", "#38BDF8"],
            )
            
            fig_tactic.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#94A3B8", size=9, family="-apple-system, sans-serif"),
                margin=dict(l=2, r=10, t=14, b=2),
                height=125,
                coloraxis_showscale=False,
                title=dict(
                    text="🎯 Top MITRE ATT&CK® Kill-Chains",
                    font=dict(size=10, color="#CBD5E1", family="-apple-system, sans-serif"),
                    x=0.01,
                    y=0.98
                ),
                xaxis=dict(
                    showgrid=True,
                    gridcolor="rgba(255, 255, 255, 0.05)",
                    zeroline=False,
                    showticklabels=False,
                    title=None
                ),
                yaxis=dict(
                    showgrid=False,
                    title=None,
                    categoryorder="total ascending",
                    tickfont=dict(size=8.5, color="#94A3B8")
                )
            )
            
            fig_tactic.update_traces(
                textposition="outside",
                textfont=dict(color="#F8FAFC", size=8.5, family="JetBrains Mono, monospace"),
                cliponaxis=False,
                marker=dict(line=dict(color="rgba(99, 102, 241, 0.6)", width=1))
            )
            
            st.plotly_chart(fig_tactic, use_container_width=True, config={"displayModeBar": False})

    # --------------------------------------------------------------------------
    # 2. Alert Severity Breakdown (Donut Chart)
    # --------------------------------------------------------------------------
    with c2:
        if "severity" in df.columns:
            severity_counts = (
                df["severity"]
                .str.upper()
                .value_counts()
                .reset_index()
            )
            severity_counts.columns = ["Severity", "Count"]
            
            fig_donut = px.pie(
                severity_counts,
                names="Severity",
                values="Count",
                hole=0.64,
                color="Severity",
                color_discrete_map=SEVERITY_COLORS
            )
            
            fig_donut.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#94A3B8", size=8, family="-apple-system, sans-serif"),
                margin=dict(l=2, r=2, t=14, b=2),
                height=125,
                title=dict(
                    text="⚡ Severity Matrix",
                    font=dict(size=10, color="#CBD5E1", family="-apple-system, sans-serif"),
                    x=0.01,
                    y=0.98
                ),
                showlegend=True,
                legend=dict(
                    orientation="v",
                    yanchor="middle",
                    y=0.5,
                    xanchor="left",
                    x=0.82,
                    font=dict(size=7.5)
                ),
                annotations=[
                    dict(
                        text=f"<b>{len(df)}</b>",
                        x=0.40,
                        y=0.5,
                        font_size=11,
                        font_color="#F8FAFC",
                        showarrow=False
                    )
                ]
            )
            
            fig_donut.update_traces(
                textposition="inside",
                textinfo="percent",
                insidetextfont=dict(color="#0B0F17", size=7.5, family="-apple-system, sans-serif"),
                marker=dict(line=dict(color="#0B0F17", width=1.5))
            )
            
            st.plotly_chart(fig_donut, use_container_width=True, config={"displayModeBar": False})
