"""
utils/__init__.py
Utility exports for SOC SIEM Dashboard.
"""
from .helpers import (
    get_severity_color,
    get_status_color,
    get_criticality_color,
    format_timestamp,
    calculate_time_elapsed,
    calculate_mttd,
    get_sla_status,
    render_badge_html,
    render_source_badge
)
from .mitre_mapper import (
    map_signature_to_mitre,
    get_asset_criticality,
    get_endsley_situation_awareness_context,
    MITRE_ATTACK_DB
)

__all__ = [
    "get_severity_color",
    "get_status_color",
    "get_criticality_color",
    "format_timestamp",
    "calculate_time_elapsed",
    "calculate_mttd",
    "get_sla_status",
    "render_badge_html",
    "render_source_badge",
    "map_signature_to_mitre",
    "get_asset_criticality",
    "get_endsley_situation_awareness_context",
    "MITRE_ATTACK_DB"
]
