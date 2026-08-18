"""
components/__init__.py
Dashboard visual components for Tier 1 SOC console.
"""
from .kpi_cards import render_kpi_cards
from .charts import render_threat_charts
from .alert_table import render_live_triage_table

__all__ = [
    "render_kpi_cards",
    "render_threat_charts",
    "render_live_triage_table"
]
