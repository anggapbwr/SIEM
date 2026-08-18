"""
services/__init__.py
Service layer exports for SIEM REST client and incident management.
"""
from .api_client import (
    get_security_alerts,
    escalate_incident,
    resolve_false_positive,
    check_pipeline_health,
    generate_mock_alerts,
    ingest_live_suricata_event,
    ingest_live_authlog_event
)

__all__ = [
    "get_security_alerts",
    "escalate_incident",
    "resolve_false_positive",
    "check_pipeline_health",
    "generate_mock_alerts",
    "ingest_live_suricata_event",
    "ingest_live_authlog_event"
]
