"""
backend/main.py
FastAPI Ingestion and Triage REST API Backend for Enterprise SOC SIEM.
Ingests NIDS (Suricata EVE JSON) & Host Auth (auth.log), enriches via MITRE ATT&CK,
serves Tier 1 triage queries, and dispatches Tier 2 escalations.
"""
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone, timedelta
import time
from fastapi import FastAPI, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware

from backend.models import (
    EnrichedSecurityAlert,
    SuricataEveAlert,
    AuthLogEntry,
    EscalationRequest,
    ResolutionRequest,
    KPIMetricsResponse
)
from backend.parser import parse_suricata_eve_log, parse_auth_log_line
from utils.mitre_mapper import map_signature_to_mitre, get_asset_criticality, enrich_alert_dict

app = FastAPI(
    title="Enterprise SOC SIEM Ingestion API",
    description="FastAPI Backend for NIDS (Suricata) & Host Auth Log Ingestion, MITRE ATT&CK Enrichment, and Incident Triage",
    version="2.0.0"
)

# Enable CORS for Streamlit and external web clients
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-Memory Alert Store initialized with high-fidelity realistic SOC events
ALERTS_DB: List[Dict[str, Any]] = []


def initialize_default_alerts():
    global ALERTS_DB
    now = datetime.now(timezone.utc)
    
    raw_samples = [
        {
            "id": "ALT-2026-8801",
            "timestamp": (now - timedelta(minutes=4)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=3, seconds=50)).isoformat(),
            "source_type": "NIDS_SURICATA",
            "source_feed": "Suricata NIDS",
            "severity": "CRITICAL",
            "rule_name": "Web Shell Injection & Arbitrary Command Execution",
            "src_ip": "45.154.255.89",
            "src_port": 51234,
            "dest_host": "srv-ecommerce-web01.corp",
            "dest_port": 443,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1190",
            "mitre_technique_name": "Exploit Public-Facing Application",
            "mitre_tactic": "Initial Access",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "HIGH",
            "status": "OPEN",
            "details": "POST /uploads/shell.php detected with base64 encoded eval() payload.",
            "raw_payload": "POST /uploads/shell.php detected with base64 encoded eval() payload."
        },
        {
            "id": "ALT-2026-8802",
            "timestamp": (now - timedelta(minutes=9)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=8, seconds=45)).isoformat(),
            "source_type": "HOST_AUTHLOG",
            "source_feed": "Linux auth.log",
            "severity": "HIGH",
            "rule_name": "SSH Multiple Failed Authentication Attempts (Brute Force)",
            "src_ip": "185.220.101.5",
            "src_port": 42100,
            "dest_host": "srv-bastion-gateway.corp",
            "dest_port": 22,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1110.001",
            "mitre_technique_name": "Password Guessing (SSH / Auth)",
            "mitre_tactic": "Credential Access",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "HIGH",
            "status": "OPEN",
            "details": "Over 450 failed SSH authentication attempts within 60 seconds from external IP.",
            "raw_payload": "Failed password for invalid user admin from 185.220.101.5 port 42100 ssh2"
        },
        {
            "id": "ALT-2026-8803",
            "timestamp": (now - timedelta(minutes=13)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=12, seconds=30)).isoformat(),
            "source_type": "NIDS_SURICATA",
            "source_feed": "Suricata NIDS",
            "severity": "HIGH",
            "rule_name": "Excessive High-Entropy DNS TXT Queries (DNS Tunneling)",
            "src_ip": "10.0.4.52",
            "src_port": 53531,
            "dest_host": "srv-core-dns01.corp",
            "dest_port": 53,
            "proto": "UDP",
            "protocol": "UDP",
            "mitre_technique_id": "T1071.004",
            "mitre_technique_name": "Application Layer Protocol: DNS Beaconing",
            "mitre_tactic": "Command and Control",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "HIGH",
            "status": "OPEN",
            "details": "Suspicious base32 query patterns detected matching Cobalt Strike DNS beaconing.",
            "raw_payload": "Query: aXRhbGljLmNvbXBhbnkuY29ycA== IN TXT -> Suspicious base32 pattern."
        },
        {
            "id": "ALT-2026-8804",
            "timestamp": (now - timedelta(minutes=22)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=21, seconds=10)).isoformat(),
            "source_type": "NIDS_SURICATA",
            "source_feed": "Suricata NIDS",
            "severity": "MEDIUM",
            "rule_name": "TCP SYN Reconnaissance Port Sweep (Nmap Scanner)",
            "src_ip": "192.168.1.145",
            "src_port": 61200,
            "dest_host": "srv-dmz-router.corp",
            "dest_port": 80,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1046",
            "mitre_technique_name": "Network Service Scanning",
            "mitre_tactic": "Discovery",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "MEDIUM",
            "status": "UNDER_INVESTIGATION",
            "details": "Sequential SYN probe against ports 21-8080 identified from local subnet.",
            "raw_payload": "TCP SYN packets across ports 21-8080 detected within 2.5s window."
        },
        {
            "id": "ALT-2026-8805",
            "timestamp": (now - timedelta(minutes=2)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=1, seconds=50)).isoformat(),
            "source_type": "NIDS_SURICATA",
            "source_feed": "Suricata NIDS",
            "severity": "CRITICAL",
            "rule_name": "High-Frequency Mass File Encryption (Ransomware Canary Triggered)",
            "src_ip": "10.0.8.21",
            "src_port": 49182,
            "dest_host": "srv-nas-finance01.corp",
            "dest_port": 445,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1486",
            "mitre_technique_name": "Data Encrypted for Impact (Ransomware)",
            "mitre_tactic": "Impact",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "CROWN_JEWEL",
            "status": "OPEN",
            "details": "Tripwire canary file modified and encrypted across shared SMB repository.",
            "raw_payload": "Canary file /shares/finance/budget2026.xlsx renamed to budget2026.xlsx.locked."
        },
        {
            "id": "ALT-2026-8806",
            "timestamp": (now - timedelta(minutes=18)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=17, seconds=20)).isoformat(),
            "source_type": "NIDS_SURICATA",
            "source_feed": "Suricata NIDS",
            "severity": "CRITICAL",
            "rule_name": "SQL Injection Signature in HTTP POST /api/v1/auth",
            "src_ip": "103.208.220.12",
            "src_port": 39120,
            "dest_host": "srv-app-gateway.corp",
            "dest_port": 443,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1190",
            "mitre_technique_name": "Exploit Public-Facing Application",
            "mitre_tactic": "Initial Access",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "HIGH",
            "status": "OPEN",
            "details": "Payload `' UNION SELECT null, username, password_hash FROM users--` detected.",
            "raw_payload": "POST body: {'user': \"' UNION SELECT null, username, password_hash FROM users--\"}"
        },
        {
            "id": "ALT-2026-8807",
            "timestamp": (now - timedelta(minutes=30)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=29, seconds=0)).isoformat(),
            "source_type": "NIDS_SURICATA",
            "source_feed": "Suricata NIDS",
            "severity": "HIGH",
            "rule_name": "Pass-the-Hash Kerberos TGS Ticket Anomaly (Mimikatz)",
            "src_ip": "10.0.12.88",
            "src_port": 50123,
            "dest_host": "dc-primary.corp.local",
            "dest_port": 88,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1550",
            "mitre_technique_name": "Use Alternate Authentication Material (Pass-the-Hash / Kerberos)",
            "mitre_tactic": "Lateral Movement",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "CROWN_JEWEL",
            "status": "ESCALATED",
            "details": "Unusual RC4 encryption used for Kerberos ticket request against Domain Controller.",
            "raw_payload": "RC4 Kerberos TGS request from non-domain joined client 10.0.12.88."
        },
        {
            "id": "ALT-2026-8808",
            "timestamp": (now - timedelta(minutes=45)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=44, seconds=10)).isoformat(),
            "source_type": "HOST_AUTHLOG",
            "source_feed": "Linux auth.log",
            "severity": "HIGH",
            "rule_name": "Unauthorized Modification to /etc/sudoers via CVE-2021-3156",
            "src_ip": "10.0.4.19",
            "src_port": 22,
            "dest_host": "srv-db-cluster01.corp",
            "dest_port": 22,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1548",
            "mitre_technique_name": "Abuse Elevation Control Mechanism",
            "mitre_tactic": "Privilege Escalation",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "HIGH",
            "status": "UNDER_INVESTIGATION",
            "details": "Process spawned with UID 0 without proper sudo session audit log.",
            "raw_payload": "sudo: pam_unix(sudo:auth): session opened for user root by developer(uid=1001)"
        },
        {
            "id": "ALT-2026-8809",
            "timestamp": (now - timedelta(minutes=6)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=5, seconds=35)).isoformat(),
            "source_type": "HOST_AUTHLOG",
            "source_feed": "Linux auth.log",
            "severity": "MEDIUM",
            "rule_name": "Base64 Encoded PowerShell Process with Execution Bypass",
            "src_ip": "10.0.3.110",
            "src_port": 5985,
            "dest_host": "ws-finance-09.corp.local",
            "dest_port": 5985,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1059",
            "mitre_technique_name": "Command and Scripting Interpreter",
            "mitre_tactic": "Execution",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "MEDIUM",
            "status": "OPEN",
            "details": "powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA... executed.",
            "raw_payload": "powershell.exe -nop -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA... executed."
        },
        {
            "id": "ALT-2026-8810",
            "timestamp": (now - timedelta(minutes=55)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=54, seconds=0)).isoformat(),
            "source_type": "HOST_AUTHLOG",
            "source_feed": "Linux auth.log",
            "severity": "LOW",
            "rule_name": "AWS IAM Policy AttachAdminRole to Unauthorized Service Account",
            "src_ip": "198.51.100.24",
            "src_port": 443,
            "dest_host": "cloud-iam-gateway.aws",
            "dest_port": 443,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1078",
            "mitre_technique_name": "Valid Accounts (Unauthorized IAM Policy)",
            "mitre_tactic": "Defense Evasion",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "MEDIUM",
            "status": "OPEN",
            "details": "Policy AdministratorAccess attached by developer API key outside business hours.",
            "raw_payload": "AttachRolePolicy: AdministratorAccess attached to svc-account-dev01."
        },
        {
            "id": "ALT-2026-8811",
            "timestamp": (now - timedelta(minutes=11)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=10, seconds=20)).isoformat(),
            "source_type": "NIDS_SURICATA",
            "source_feed": "Suricata NIDS",
            "severity": "HIGH",
            "rule_name": "Large Outbound Data Spike to Unclassified External IP",
            "src_ip": "10.0.15.77",
            "src_port": 48123,
            "dest_host": "ext-storage-s3.amazonaws.com",
            "dest_port": 443,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1567",
            "mitre_technique_name": "Exfiltration Over Web Service / Cloud Storage",
            "mitre_tactic": "Exfiltration",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "MEDIUM",
            "status": "OPEN",
            "details": "4.8 GB outbound traffic transmitted in a 5-minute window.",
            "raw_payload": "TCP flow 4.8 GB transferred to external S3 bucket within 5 mins."
        },
        {
            "id": "ALT-2026-8812",
            "timestamp": (now - timedelta(minutes=120)).isoformat(),
            "ingestion_time": (now - timedelta(minutes=119, seconds=0)).isoformat(),
            "source_type": "HOST_AUTHLOG",
            "source_feed": "Linux auth.log",
            "severity": "LOW",
            "rule_name": "Windows Task Scheduler Anomaly / Hidden Task Persistence",
            "src_ip": "10.0.2.14",
            "src_port": 135,
            "dest_host": "ws-hr-desktop03.corp.local",
            "dest_port": 135,
            "proto": "TCP",
            "protocol": "TCP",
            "mitre_technique_id": "T1053",
            "mitre_technique_name": "Scheduled Task / Job Persistence",
            "mitre_tactic": "Persistence",
            "nist_phase": "Detection & Analysis",
            "asset_criticality": "LOW",
            "status": "RESOLVED_FP",
            "details": "IT automated maintenance script verified by systems engineering team.",
            "raw_payload": "schtasks.exe /create /tn 'IT_Maintenance' /tr 'powershell -file maint.ps1'."
        }
    ]
    
    # Fully enrich every sample alert
    ALERTS_DB = [enrich_alert_dict(dict(s)) for s in raw_samples]


# Initialize database on startup
initialize_default_alerts()


@app.get("/")
def root():
    return {
        "service": "Enterprise SOC SIEM Ingestion Engine",
        "status": "ONLINE",
        "nist_framework": "NIST SP 800-61 Rev. 2",
        "situation_awareness_model": "Endsley Level 1-3",
        "endpoints": [
            "/api/health",
            "/api/alerts",
            "/api/ingest/suricata",
            "/api/ingest/authlog",
            "/api/alerts/escalate",
            "/api/alerts/resolve",
            "/api/metrics/kpi"
        ]
    }


@app.get("/api/health")
def check_health():
    """
    Health check endpoint for SIEM telemetry ingestion pipeline.
    """
    return {
        "status": "ONLINE",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_active_alerts": len(ALERTS_DB),
        "suricata_ingestion_ready": True,
        "authlog_ingestion_ready": True,
        "mitre_mapper_ready": True
    }


@app.get("/api/alerts", response_model=List[Dict[str, Any]])
def get_alerts():
    """
    Retrieve all normalized and MITRE ATT&CK enriched security alerts with full SA Level 1-3 fields.
    """
    return [enrich_alert_dict(dict(a)) for a in ALERTS_DB]


@app.post("/api/ingest/suricata", response_model=Dict[str, Any])
def ingest_suricata(eve_alert: Dict[str, Any] = Body(...)):
    """
    Ingest a raw Suricata EVE JSON log entry, normalize, and enrich with MITRE ATT&CK.
    """
    enriched = parse_suricata_eve_log(eve_alert)
    alert_dict = enriched.model_dump()
    ALERTS_DB.insert(0, alert_dict)
    return {
        "status": "SUCCESS",
        "message": f"Suricata NIDS alert {enriched.id} ingested & enriched.",
        "alert": alert_dict
    }


@app.post("/api/ingest/authlog", response_model=Dict[str, Any])
def ingest_authlog(entry: AuthLogEntry):
    """
    Ingest a Linux /var/log/auth.log syslog line, normalize, and enrich with MITRE ATT&CK.
    """
    enriched = parse_auth_log_line(entry.raw_message, hostname=entry.hostname)
    alert_dict = enriched.model_dump()
    ALERTS_DB.insert(0, alert_dict)
    return {
        "status": "SUCCESS",
        "message": f"Host Auth alert {enriched.id} ingested & enriched.",
        "alert": alert_dict
    }


@app.post("/api/alerts/escalate")
def escalate_alert(request: EscalationRequest):
    """
    Formal Tier 1 -> Tier 2 Escalation (Ticket Generation according to NIST SP 800-61).
    """
    target_alert = None
    for alert in ALERTS_DB:
        if alert["id"] == request.ticket_id:
            alert["status"] = "ESCALATED"
            alert["escalated_by"] = request.escalated_by
            alert["escalation_notes"] = request.notes
            target_alert = alert
            break
            
    if not target_alert:
        raise HTTPException(status_code=404, detail=f"Alert ID {request.ticket_id} not found.")
        
    ticket_payload = {
        "status": "SUCCESS",
        "action": "ESCALATED_TO_TIER_2",
        "ticket_id": request.ticket_id,
        "escalation_reference": f"INC-SOC2-{request.ticket_id.split('-')[-1]}",
        "escalated_by": request.escalated_by,
        "assigned_to": request.assignee_tier,
        "timestamp": request.timestamp,
        "nist_lifecycle_phase": "Containment, Eradication & Recovery",
        "mitre_technique": f"{target_alert.get('mitre_technique_id')} ({target_alert.get('mitre_technique_name')})",
        "mitre_tactic": target_alert.get("mitre_tactic"),
        "severity": target_alert.get("severity"),
        "target_asset": target_alert.get("dest_host"),
        "asset_criticality": target_alert.get("asset_criticality"),
        "analyst_notes": request.notes.strip() or "Validated True Positive threat by Tier 1. Requires Tier 2 deep analysis.",
        "sla_target_minutes": 30,
        "soar_automation_status": "DISPATCHED_TO_JIRA_SOAR"
    }
    return ticket_payload


@app.post("/api/alerts/resolve")
def resolve_alert(request: ResolutionRequest):
    """
    Mark an alert as False Positive with suppression rule tuning.
    """
    target_alert = None
    for alert in ALERTS_DB:
        if alert["id"] == request.ticket_id:
            alert["status"] = "RESOLVED_FP"
            alert["resolved_by"] = request.resolved_by
            alert["resolution_justification"] = request.justification
            target_alert = alert
            break
            
    if not target_alert:
        raise HTTPException(status_code=404, detail=f"Alert ID {request.ticket_id} not found.")
        
    return {
        "status": "SUCCESS",
        "action": "RESOLVED_FALSE_POSITIVE",
        "ticket_id": request.ticket_id,
        "resolved_by": request.resolved_by,
        "timestamp": request.timestamp,
        "justification": request.justification.strip() or "Verified benign network activity or authorized administrative test.",
        "suppression_rule_applied": True,
        "suppression_pattern": f"RULE_SUPPRESS_{target_alert.get('src_ip')}_{target_alert.get('dest_port')}"
    }


@app.get("/api/metrics/kpi", response_model=KPIMetricsResponse)
def get_kpi_metrics():
    """
    Calculate live operational SOC KPIs: Total Alerts, Critical Count, Unassigned Queue, and dynamic MTTD.
    """
    total = len(ALERTS_DB)
    crit = sum(1 for a in ALERTS_DB if str(a.get("severity", "")).upper() == "CRITICAL")
    high = sum(1 for a in ALERTS_DB if str(a.get("severity", "")).upper() == "HIGH")
    unassigned = sum(1 for a in ALERTS_DB if str(a.get("status", "")).upper() == "OPEN")
    escalated = sum(1 for a in ALERTS_DB if str(a.get("status", "")).upper() == "ESCALATED")
    resolved_fp = sum(1 for a in ALERTS_DB if str(a.get("status", "")).upper() == "RESOLVED_FP")
    
    # Calculate Mean Time to Detect (MTTD) in minutes
    mttd_list = []
    for a in ALERTS_DB:
        try:
            t_event = datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00"))
            t_ingest = datetime.fromisoformat(a.get("ingestion_time", a["timestamp"]).replace("Z", "+00:00"))
            delta_mins = max(0.1, (t_ingest - t_event).total_seconds() / 60.0)
            mttd_list.append(delta_mins)
        except Exception:
            pass
            
    mttd_avg = sum(mttd_list) / len(mttd_list) if mttd_list else 3.2
    
    return KPIMetricsResponse(
        total_alerts=total,
        critical_alerts=crit,
        high_alerts=high,
        unassigned_queue=unassigned,
        escalated_count=escalated,
        resolved_fp_count=resolved_fp,
        mttd_minutes=round(mttd_avg, 2),
        pipeline_online=True,
        last_updated=datetime.now(timezone.utc).isoformat()
    )


@app.post("/api/alerts/reset")
def reset_alerts():
    """Reset alert database to initial demo state."""
    initialize_default_alerts()
    return {"status": "SUCCESS", "message": "Alert store reset to default."}
