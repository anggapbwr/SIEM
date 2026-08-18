"""
backend/models.py
Pydantic Data Models for SIEM Telemetry Ingestion, MITRE ATT&CK Enrichment, and Incident Triage.
"""
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class SuricataEveAlert(BaseModel):
    """
    Standard Suricata EVE JSON alert log format schema.
    """
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    event_type: str = "alert"
    src_ip: str
    src_port: Optional[int] = None
    dest_ip: str
    dest_port: Optional[int] = None
    proto: Optional[str] = "TCP"
    alert: Dict[str, Any] = Field(default_factory=dict)
    payload_printable: Optional[str] = None
    raw_log: Optional[str] = None


class AuthLogEntry(BaseModel):
    """
    Linux /var/log/auth.log syslog format entry.
    """
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    hostname: str = "srv-bastion-gateway.corp"
    service: str = "sshd"
    raw_message: str
    src_ip: Optional[str] = None
    username: Optional[str] = None
    event_type: Optional[str] = "AUTH_FAILURE"


class EnrichedSecurityAlert(BaseModel):
    """
    Unified, MITRE ATT&CK enriched security alert schema for Tier 1 SOC triage.
    Fully contains Situation Awareness Level 1-3 fields.
    """
    id: str
    timestamp: str
    ingestion_time: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    source_type: str = "NIDS_SURICATA"  # 'NIDS_SURICATA' or 'HOST_AUTHLOG'
    source_feed: str = "Suricata NIDS"   # 'Suricata NIDS' or 'Linux auth.log'
    severity: str = "MEDIUM"            # CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL
    rule_name: str
    src_ip: str
    src_port: Optional[int] = None
    dest_host: str
    dest_port: Optional[int] = None
    proto: Optional[str] = "TCP"
    protocol: Optional[str] = "TCP"
    
    # MITRE ATT&CK Enrichment
    mitre_technique_id: str = "T1190"
    mitre_technique_name: str = "Exploit Public-Facing Application"
    mitre_tactic: str = "Initial Access"
    
    # Situation Awareness & NIST SP 800-61
    nist_phase: str = "Detection & Analysis"
    asset_criticality: str = "HIGH"    # CROWN_JEWEL, HIGH, MEDIUM, LOW
    status: str = "OPEN"               # OPEN, UNDER_INVESTIGATION, ESCALATED, RESOLVED_FP, RESOLVED
    details: str
    raw_payload: Optional[str] = None
    
    # Situation Awareness Deep Context
    classification: str = "TRUE_POSITIVE_THREAT"
    lateral_movement_risk: str = "MODERATE"
    containment_action: str = "Isolate host and investigate logs."


class EscalationRequest(BaseModel):
    """
    SOC Tier 1 -> Tier 2 Escalation Ticket Request (NIST SP 800-61 compliant).
    """
    ticket_id: str
    escalated_by: str = "SOC-T1-042"
    assignee_tier: str = "Tier 2 SOC Escalation Team"
    notes: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ResolutionRequest(BaseModel):
    """
    False Positive / Resolution Request with SIEM Suppression Tuning.
    """
    ticket_id: str
    resolved_by: str = "SOC-T1-042"
    resolution: str = "RESOLVED_FALSE_POSITIVE"
    justification: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class KPIMetricsResponse(BaseModel):
    """
    Operational SOC Metrics Response.
    """
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    unassigned_queue: int
    escalated_count: int
    resolved_fp_count: int
    mttd_minutes: float
    pipeline_online: bool
    last_updated: str
