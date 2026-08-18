"""
components/alert_table.py
58:42 Split Layout: Threat Vector Charts, Live Triage Table, and Endsley Situation Awareness Panel.
Includes column width config and row-level severity styling so Status is never clipped.
"""
import streamlit as st
import pandas as pd
import plotly.express as px

from config import SEVERITY_COLORS, STATUS_COLORS
from services.api_client import escalate_alert_to_tier2, resolve_alert_as_fp


def _style_severity_rows(row: pd.Series) -> list:
    """Row-level style: colored left border + faint tint, keyed off severity."""
    sev = str(row.get("Sev", "")).upper()
    color = SEVERITY_COLORS.get(sev, "#5F5E5A")
    return [f"border-left: 3px solid {color}; background-color: {color}14"] * len(row)


def render_live_triage_table(df: pd.DataFrame):
    if df.empty:
        st.info("No security alerts in active ingestion buffer.")
        return

    # Layout Split 58% : 42%
    col_left, col_right = st.columns([58, 42], gap="small")

    # ==========================================================================
    # 1. KOLOM KIRI (58%): VISUAL THREAT CHARTS + INTERACTIVE TABLE
    # ==========================================================================
    with col_left:
        # Mini Visual Charts Row (~130px height)
        c_chart1, c_chart2 = st.columns([60, 40], gap="small")

        with c_chart1:
            tactic_counts = df["mitre_tactic"].value_counts().reset_index()
            tactic_counts.columns = ["Tactic", "Count"]
            fig_tactic = px.bar(
                tactic_counts.head(5),
                x="Count",
                y="Tactic",
                orientation="h",
                color_discrete_sequence=["#378ADD"]
            )
            fig_tactic.update_layout(
                title=dict(text="MITRE ATT&CK® Vectors", font=dict(size=11, color="#94A3B8")),
                height=130,
                margin=dict(l=5, r=10, t=25, b=5),
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=False, showticklabels=False, title=""),
                yaxis=dict(showgrid=False, title="", tickfont=dict(size=9, color="#CBD5E1")),
            )
            st.plotly_chart(fig_tactic, use_container_width=True, config={"displayModeBar": False})

        with c_chart2:
            sev_counts = df["severity"].value_counts().reset_index()
            sev_counts.columns = ["Severity", "Count"]
            fig_sev = px.pie(
                sev_counts,
                names="Severity",
                values="Count",
                hole=0.6,
                color="Severity",
                color_discrete_map=SEVERITY_COLORS
            )
            fig_sev.update_layout(
                title=dict(text="Severity Matrix", font=dict(size=11, color="#94A3B8")),
                height=130,
                margin=dict(l=5, r=5, t=25, b=5),
                paper_bgcolor="rgba(0,0,0,0)",
                showlegend=True,
                legend=dict(font=dict(size=8, color="#94A3B8"), orientation="v", x=1.0, y=0.5)
            )
            st.plotly_chart(fig_sev, use_container_width=True, config={"displayModeBar": False})

        # Severity legend
        legend_html = " &nbsp; ".join(
            f'<span style="display:inline-flex;align-items:center;gap:4px;font-size:0.68rem;color:#94A3B8;">'
            f'<span style="width:8px;height:8px;background:{color};display:inline-block;border-radius:2px;"></span>{label.title()}</span>'
            for label, color in SEVERITY_COLORS.items() if label in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        )
        st.markdown(f"<div style='margin: 2px 0 4px 2px;'>{legend_html}</div>", unsafe_allow_html=True)

        # Compact Filter Bar
        f_col1, f_col2, f_col3 = st.columns([30, 45, 25], gap="small")
        with f_col1:
            sev_filter = st.selectbox("Severity", ["ALL"] + sorted(df["severity"].unique().tolist()), label_visibility="collapsed")
        with f_col2:
            search_query = st.text_input("Search", placeholder="Search IP, host, MITRE ID, rule...", label_visibility="collapsed")
        with f_col3:
            status_filter = st.selectbox("Status", ["ALL"] + sorted(df["status"].unique().tolist()), label_visibility="collapsed")

        # Filter Logic
        filtered_df = df.copy()
        if sev_filter != "ALL":
            filtered_df = filtered_df[filtered_df["severity"] == sev_filter]
        if status_filter != "ALL":
            filtered_df = filtered_df[filtered_df["status"] == status_filter]
        if search_query:
            q = search_query.lower()
            filtered_df = filtered_df[
                filtered_df["rule_name"].str.lower().str.contains(q, na=False) |
                filtered_df["src_ip"].str.lower().str.contains(q, na=False) |
                filtered_df["dest_host"].str.lower().str.contains(q, na=False) |
                filtered_df["mitre_technique_id"].str.lower().str.contains(q, na=False) |
                filtered_df["id"].str.lower().str.contains(q, na=False)
            ]

        if filtered_df.empty:
            st.warning("No alerts match the current filters.")
            filtered_df = df.copy()

        # Interactive Triage Table with Single Selection
        display_df = filtered_df[["id", "timestamp", "severity", "src_ip", "dest_host", "mitre_technique_id", "status"]].rename(
            columns={
                "id": "Alert ID",
                "timestamp": "Time (UTC)",
                "severity": "Sev",
                "src_ip": "Source IP",
                "dest_host": "Target Asset",
                "mitre_technique_id": "MITRE",
                "status": "Status"
            }
        )

        styled_df = display_df.style.apply(_style_severity_rows, axis=1)

        event = st.dataframe(
            styled_df,
            use_container_width=True,
            height=370,
            hide_index=True,
            selection_mode="single-row",
            on_select="rerun",
            column_config={
                "Status": st.column_config.TextColumn("Status", width="medium"),
                "Alert ID": st.column_config.TextColumn("Alert ID", width="medium"),
                "Time (UTC)": st.column_config.TextColumn("Time (UTC)", width="medium"),
            },
        )

    # ==========================================================================
    # 2. KOLOM KANAN (42%): ENDSLEY SA LEVEL 1-3 & DISPATCH ACTION
    # ==========================================================================
    with col_right:
        # Determine Selected Alert
        selected_idx = 0
        if event and event.selection and event.selection.rows:
            selected_idx = event.selection.rows[0]
        
        if len(filtered_df) > selected_idx:
            row = filtered_df.iloc[selected_idx]
        else:
            row = df.iloc[0]

        # Colors & Badges (Matching config.STATUS_COLORS: ESCALATED is #C0392B dark red)
        sev_color = SEVERITY_COLORS.get(str(row.get("severity", "MEDIUM")).upper(), "#FACC15")
        status_color = STATUS_COLORS.get(str(row.get("status", "OPEN")).upper(), "#E24B4A")
        source_feed = row.get("source_feed", "Suricata NIDS")
        feed_icon = "🌐" if "Suricata" in source_feed else "🔑"

        # HTML Component for Endsley SA 3-Level Deep Inspector
        html_sa_card = f"""<div style="background: #131B26; border: 1px solid rgba(255,255,255,0.08); border-radius: 6px; padding: 10px 12px; margin-bottom: 6px;">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
        <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.95rem; font-weight: 800; color: #F8FAFC;">
            {row.get('id', 'ALERT-001')}
            <span style="font-size: 0.72rem; background: rgba(255,255,255,0.06); color: #94A3B8; padding: 2px 6px; border-radius: 4px; margin-left: 6px;">
                {feed_icon} {source_feed}
            </span>
        </div>
        <div style="display: flex; gap: 6px;">
            <span style="font-size: 0.68rem; font-weight: 700; background: {sev_color}22; color: {sev_color}; border: 1px solid {sev_color}55; padding: 1px 6px; border-radius: 3px;">
                {row.get('severity', 'HIGH')}
            </span>
            <span style="font-size: 0.68rem; font-weight: 700; background: {status_color}22; color: {status_color}; border: 1px solid {status_color}55; padding: 1px 6px; border-radius: 3px;">
                {row.get('status', 'OPEN')}
            </span>
        </div>
    </div>
    <div style="color: #F8FAFC; font-weight: 600; font-size: 0.82rem; margin-bottom: 6px; line-height: 1.25;">
        {row.get('rule_name', 'Security Threat Event')}
    </div>
    <div style="background: #0B0F17; border: 1px solid #1E293B; border-left: 3px solid #378ADD; border-radius: 4px; padding: 5px 8px; margin-bottom: 5px;">
        <div style="color: #378ADD; font-size: 0.65rem; font-weight: 700; text-transform: uppercase;">
            Level 1 &middot; Perception (vector &amp; payload)
        </div>
        <div style="color: #CBD5E1; font-size: 0.73rem; margin-top: 2px; line-height: 1.35;">
            <b>Vector:</b> <code>{row.get('src_ip', '0.0.0.0')}:{row.get('src_port', 0)}</code> &rarr; <code>{row.get('dest_host', 'srv')}:{row.get('dest_port', 80)}</code> ({row.get('protocol', 'TCP')})<br>
            <b>Event time:</b> {str(row.get('timestamp', ''))[:19]} UTC
        </div>
        <div style="background: #161B26; border-radius: 3px; padding: 3px 6px; margin-top: 3px; font-family: 'JetBrains Mono', monospace; font-size: 0.68rem; color: #94A3B8; overflow-x: auto; white-space: nowrap;">
            {row.get('raw_payload', 'Payload logged by telemetry probe')}
        </div>
    </div>
    <div style="background: #0B0F17; border: 1px solid #1E293B; border-left: 3px solid #7F77DD; border-radius: 4px; padding: 5px 8px; margin-bottom: 5px;">
        <div style="color: #7F77DD; font-size: 0.65rem; font-weight: 700; text-transform: uppercase;">
            Level 2 &middot; Comprehension (MITRE &amp; asset)
        </div>
        <div style="color: #CBD5E1; font-size: 0.73rem; margin-top: 2px; line-height: 1.35;">
            <b>MITRE:</b> <code style="color: #EF9F27;">{row.get('mitre_technique_id', 'T1046')}</code> {row.get('mitre_technique_name', 'Technique')} (<span style="color: #AFA9EC;">{row.get('mitre_tactic', 'Discovery')}</span>)<br>
            <b>Target asset tier:</b> <span style="color: #EF9F27; font-weight: 600;">{row.get('asset_criticality', 'HIGH')}</span> | <b>Type:</b> <code>{row.get('classification', 'TRUE_POSITIVE_THREAT')}</code>
        </div>
    </div>
    <div style="background: #0B0F17; border: 1px solid #1E293B; border-left: 3px solid #E24B4A; border-radius: 4px; padding: 5px 8px; margin-bottom: 6px;">
        <div style="color: #E24B4A; font-size: 0.65rem; font-weight: 700; text-transform: uppercase;">
            Level 3 &middot; Projection &amp; containment
        </div>
        <div style="color: #CBD5E1; font-size: 0.73rem; margin-top: 2px; line-height: 1.35;">
            <b>Lateral spread risk:</b> {row.get('lateral_movement_risk', 'ELEVATED')}<br>
            <b>NIST action:</b> <span style="color: #97C459;">{row.get('containment_action', 'Apply perimeter containment and rotate tokens.')}</span>
        </div>
    </div>
</div>"""
        
        # Render HTML Card
        st.markdown(html_sa_card, unsafe_allow_html=True)

        # Analyst Input & Action Dispatch Station (NIST SP 800-61)
        justification = st.text_input(
            "Triage Justification",
            placeholder=f"Enter triage rationale for {row.get('id', 'Alert')}...",
            key=f"just_{row.get('id')}",
            label_visibility="collapsed"
        )

        btn_c1, btn_c2 = st.columns(2, gap="small")
        with btn_c1:
            if st.button("🚀 Escalate to Tier 2", type="primary", use_container_width=True):
                note = justification if justification else "Validated True Positive. Escalating per NIST SOP."
                success, inc_id = escalate_alert_to_tier2(row.get("id"), analyst_note=note)
                if success:
                    df.loc[df["id"] == row.get("id"), "status"] = "ESCALATED"
                    st.session_state["alerts_df"] = df
                    st.toast(f"Incident {inc_id} Escalated to Tier 2!", icon="🚀")
                    st.rerun()
                else:
                    st.error(f"Failed to dispatch escalation: {inc_id}")

        with btn_c2:
            if st.button("❌ Resolve False Positive", use_container_width=True):
                note = justification if justification else "Suppressed as benign internal activity."
                success = resolve_alert_as_fp(row.get("id"), reason=note)
                if success:
                    df.loc[df["id"] == row.get("id"), "status"] = "RESOLVED_FP"
                    st.session_state["alerts_df"] = df
                    st.toast(f"Alert {row.get('id')} suppressed (FP).", icon="✅")
                    st.rerun()
                else:
                    st.error("Failed to suppress alert.")
