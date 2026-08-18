"""
utils/helpers.py
Helper functions for Obsidian Slate / Minimalist Cyber palette, dynamic MTTD,
SLA triage evaluation, and HTML badge rendering.
"""
from datetime import datetime, timezone
from typing import Tuple, Union, Optional
import pandas as pd
from config import (
    SEVERITY_COLORS,
    STATUS_COLORS,
    CRITICALITY_COLORS,
    SLA_TRIAGE_MINUTES,
    BENCHMARK_MTTD_MINUTES
)

# Minimalist Cyber Obsidian Palette Glows
OBSIDIAN_SEVERITY_BADGES = {
    "CRITICAL": {"bg": "rgba(239, 68, 68, 0.15)", "text": "#FCA5A5", "border": "rgba(239, 68, 68, 0.4)"},
    "HIGH": {"bg": "rgba(249, 115, 22, 0.15)", "text": "#FDBA74", "border": "rgba(249, 115, 22, 0.4)"},
    "MEDIUM": {"bg": "rgba(251, 191, 36, 0.15)", "text": "#FDE68A", "border": "rgba(251, 191, 36, 0.4)"},
    "LOW": {"bg": "rgba(16, 185, 129, 0.15)", "text": "#6EE7B7", "border": "rgba(16, 185, 129, 0.4)"},
    "INFORMATIONAL": {"bg": "rgba(56, 189, 248, 0.15)", "text": "#7DD3FC", "border": "rgba(56, 189, 248, 0.4)"}
}

OBSIDIAN_STATUS_BADGES = {
    "OPEN": {"bg": "rgba(239, 68, 68, 0.15)", "text": "#FCA5A5", "border": "rgba(239, 68, 68, 0.35)"},
    "UNDER_INVESTIGATION": {"bg": "rgba(245, 158, 11, 0.15)", "text": "#FCD34D", "border": "rgba(245, 158, 11, 0.35)"},
    "ESCALATED": {"bg": "rgba(139, 92, 246, 0.2)", "text": "#C4B5FD", "border": "rgba(139, 92, 246, 0.4)"},
    "RESOLVED_FP": {"bg": "rgba(16, 185, 129, 0.15)", "text": "#6EE7B7", "border": "rgba(16, 185, 129, 0.35)"},
    "RESOLVED": {"bg": "rgba(148, 163, 184, 0.15)", "text": "#CBD5E1", "border": "rgba(148, 163, 184, 0.35)"}
}

OBSIDIAN_CRITICALITY_BADGES = {
    "CROWN_JEWEL": {"bg": "rgba(220, 38, 38, 0.2)", "text": "#FCA5A5", "border": "rgba(220, 38, 38, 0.5)"},
    "HIGH": {"bg": "rgba(234, 88, 12, 0.2)", "text": "#FDBA74", "border": "rgba(234, 88, 12, 0.5)"},
    "MEDIUM": {"bg": "rgba(217, 119, 6, 0.2)", "text": "#FDE68A", "border": "rgba(217, 119, 6, 0.5)"},
    "LOW": {"bg": "rgba(5, 150, 105, 0.2)", "text": "#6EE7B7", "border": "rgba(5, 150, 105, 0.5)"}
}


def get_severity_color(severity: str) -> str:
    normalized = str(severity).strip().upper()
    return SEVERITY_COLORS.get(normalized, "#9CA3AF")


def get_status_color(status: str) -> str:
    normalized = str(status).strip().upper()
    return STATUS_COLORS.get(normalized, "#6B7280")


def get_criticality_color(criticality: str) -> str:
    normalized = str(criticality).strip().upper()
    return CRITICALITY_COLORS.get(normalized, "#D97706")


def format_timestamp(ts: Union[str, datetime]) -> str:
    if not ts:
        return "-"
    if isinstance(ts, str):
        try:
            cleaned = ts.replace("Z", "+00:00")
            parsed = datetime.fromisoformat(cleaned)
            return parsed.strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            return ts
    elif isinstance(ts, datetime):
        return ts.strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(ts)


def calculate_time_elapsed(timestamp_str: str) -> float:
    if not timestamp_str:
        return 0.0
    try:
        cleaned = timestamp_str.replace("Z", "+00:00")
        ts = datetime.fromisoformat(cleaned)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        elapsed_seconds = (now - ts).total_seconds()
        return max(0.0, elapsed_seconds / 60.0)
    except Exception:
        return 0.0


def calculate_mttd(df: pd.DataFrame) -> float:
    if df.empty:
        return BENCHMARK_MTTD_MINUTES
    deltas = []
    for _, row in df.iterrows():
        try:
            t_event_str = str(row.get("timestamp", ""))
            t_ingest_str = str(row.get("ingestion_time", t_event_str))
            if t_event_str and t_ingest_str:
                t1 = datetime.fromisoformat(t_event_str.replace("Z", "+00:00"))
                t2 = datetime.fromisoformat(t_ingest_str.replace("Z", "+00:00"))
                diff_mins = abs((t2 - t1).total_seconds()) / 60.0
                deltas.append(max(0.1, diff_mins))
        except Exception:
            pass
    if deltas:
        return round(sum(deltas) / len(deltas), 2)
    return BENCHMARK_MTTD_MINUTES


def get_sla_status(timestamp_str: str, sla_limit_minutes: int = SLA_TRIAGE_MINUTES) -> Tuple[bool, str, float, float]:
    elapsed = calculate_time_elapsed(timestamp_str)
    if elapsed > sla_limit_minutes:
        overdue = elapsed - sla_limit_minutes
        return True, f"🚨 BREACHED (+{overdue:.1f}m)", elapsed, 0.0
    else:
        remaining = sla_limit_minutes - elapsed
        return False, f"⏱️ {remaining:.1f}m left", elapsed, remaining


def render_badge_html(text: str, badge_type: str = "SEVERITY", key_value: str = "MEDIUM") -> str:
    """
    Render sleek Obsidian pill badge with subtle glass border and neon text glow.
    """
    val = str(key_value).strip().upper()
    if badge_type == "SEVERITY":
        config = OBSIDIAN_SEVERITY_BADGES.get(val, OBSIDIAN_SEVERITY_BADGES["MEDIUM"])
    elif badge_type == "STATUS":
        config = OBSIDIAN_STATUS_BADGES.get(val, OBSIDIAN_STATUS_BADGES["OPEN"])
    elif badge_type == "CRITICALITY":
        config = OBSIDIAN_CRITICALITY_BADGES.get(val, OBSIDIAN_CRITICALITY_BADGES["MEDIUM"])
    else:
        config = {"bg": "rgba(99, 102, 241, 0.15)", "text": "#A5B4FC", "border": "rgba(99, 102, 241, 0.35)"}

    return (
        f'<span style="'
        f'background-color: {config["bg"]};'
        f'color: {config["text"]};'
        f'border: 1px solid {config["border"]};'
        f'padding: 2px 8px;'
        f'border-radius: 4px;'
        f'font-weight: 600;'
        f'font-size: 0.72rem;'
        f'letter-spacing: 0.03em;'
        f'display: inline-block;'
        f'line-height: 1.3;'
        f'">'
        f'{text}'
        f'</span>'
    )


def render_source_badge(source_type: str) -> str:
    if "SURICATA" in str(source_type).upper():
        return (
            '<span style="background: rgba(56, 189, 248, 0.15); color: #38BDF8; border: 1px solid rgba(56, 189, 248, 0.35); '
            'padding: 2px 8px; border-radius: 4px; font-weight: 600; font-size: 0.72rem;">🌐 Suricata NIDS</span>'
        )
    elif "AUTH" in str(source_type).upper():
        return (
            '<span style="background: rgba(249, 115, 22, 0.15); color: #FB923C; border: 1px solid rgba(249, 115, 22, 0.35); '
            'padding: 2px 8px; border-radius: 4px; font-weight: 600; font-size: 0.72rem;">🔑 Linux auth.log</span>'
        )
    return f'<span style="background: #1e293b; color: #94a3b8; padding: 2px 8px; border-radius: 4px; font-size: 0.72rem;">{source_type}</span>'
