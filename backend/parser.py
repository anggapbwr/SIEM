"""
backend/parser.py
Log Normalization and Ingestion Parser for Suricata NIDS (EVE JSON) and Linux Host Auth (/var/log/auth.log).
"""
from datetime import datetime, timezone
from typing import Dict, Any, Optional
import json
import re

from backend.models import EnrichedSecurityAlert, SuricataEveAlert, AuthLogEntry
from utils.mitre_mapper import map_signature_to_mitre, get_asset_criticality, enrich_alert_dict


def parse_suricata_eve_log(eve_data: Dict[str, Any], alert_id: Optional[str] = None) -> EnrichedSecurityAlert:
    """
    Parse a raw Suricata EVE JSON dictionary into an enriched SOC security alert.
    """
    now = datetime.now(timezone.utc)
    ts = eve_data.get("timestamp", now.isoformat())
    
    alert_info = eve_data.get("alert", {})
    signature = alert_info.get("signature", "Suricata Network Anomaly Detected")
    category = alert_info.get("category", "Potentially Bad Traffic")
    suricata_sev = alert_info.get("severity", 2)
    
    # Map Suricata severity (1=High/Crit, 2=Med/High, 3=Low)
    if suricata_sev == 1:
        severity = "CRITICAL"
    elif suricata_sev == 2:
        severity = "HIGH"
    elif suricata_sev == 3:
        severity = "MEDIUM"
    else:
        severity = "LOW"
        
    src_ip = eve_data.get("src_ip", "192.168.1.100")
    src_port = eve_data.get("src_port", 0)
    dest_ip = eve_data.get("dest_ip", "srv-app-gateway.corp")
    dest_port = eve_data.get("dest_port", 80)
    proto = eve_data.get("proto", "TCP")
    
    # Map to MITRE
    mitre_data = map_signature_to_mitre(signature + " " + category)
    
    # Use mitre severity if higher
    if mitre_data.get("default_severity") == "CRITICAL":
        severity = "CRITICAL"
        
    if not alert_id:
        alert_id = f"NIDS-{int(now.timestamp() * 1000) % 1000000:06d}"
        
    details = f"[Suricata NIDS] {category} - {signature} (SID: {alert_info.get('signature_id', 'N/A')})"
    if eve_data.get("payload_printable"):
        details += f" Payload: {eve_data['payload_printable'][:100]}"
        
    crit = get_asset_criticality(dest_ip)
    
    alert_dict = {
        "id": alert_id,
        "timestamp": ts,
        "ingestion_time": now.isoformat(),
        "source_type": "NIDS_SURICATA",
        "source_feed": "Suricata NIDS",
        "severity": severity,
        "rule_name": signature,
        "src_ip": src_ip,
        "src_port": src_port,
        "dest_host": dest_ip,
        "dest_port": dest_port,
        "proto": proto,
        "protocol": proto,
        "mitre_technique_id": mitre_data.get("technique_id", "T1190"),
        "mitre_technique_name": mitre_data.get("technique_name", "Exploit Public-Facing Application"),
        "mitre_tactic": mitre_data.get("tactic", "Initial Access"),
        "nist_phase": "Detection & Analysis",
        "asset_criticality": crit,
        "status": "OPEN",
        "details": details,
        "raw_payload": json.dumps(eve_data)
    }
    
    # Enrich with classification, lateral risk, containment
    enriched_dict = enrich_alert_dict(alert_dict)
    return EnrichedSecurityAlert(**enriched_dict)


def parse_auth_log_line(raw_line: str, hostname: str = "srv-bastion-gateway.corp", alert_id: Optional[str] = None) -> EnrichedSecurityAlert:
    """
    Parse a Linux /var/log/auth.log syslog text line into an enriched SOC security alert.
    """
    now = datetime.now(timezone.utc)
    ts = now.isoformat()
    
    # Extract IP if present
    ip_match = re.search(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", raw_line)
    src_ip = ip_match.group(0) if ip_match else "10.0.4.19"
    
    # Extract port
    port_match = re.search(r"port\s+(\d+)", raw_line)
    src_port = int(port_match.group(1)) if port_match else 22
    
    # Extract username
    user_match = re.search(r"(?:for invalid user|for user|for)\s+([a-zA-Z0-9_\-\.]+)", raw_line)
    username = user_match.group(1) if user_match else "root"
    
    if "sudo" in raw_line.lower() or "uid=0" in raw_line.lower() or "sudoers" in raw_line.lower():
        rule_name = "Privilege Escalation / Unauthorized Sudo Invocation"
        severity = "HIGH"
        dest_port = 22
    elif "failed password" in raw_line.lower() or "authentication failure" in raw_line.lower():
        rule_name = f"SSH Multiple Failed Authentication Attempts ({username})"
        severity = "HIGH"
        dest_port = 22
    elif "accepted password" in raw_line.lower() or "session opened" in raw_line.lower():
        rule_name = f"SSH Successful Login from Unrecognized Subnet ({username})"
        severity = "MEDIUM"
        dest_port = 22
    else:
        rule_name = "Host PAM/Auth Security Anomaly"
        severity = "MEDIUM"
        dest_port = 22
        
    mitre_data = map_signature_to_mitre(rule_name + " " + raw_line)
    
    if not alert_id:
        alert_id = f"HOST-{int(now.timestamp() * 1000) % 1000000:06d}"
        
    crit = get_asset_criticality(hostname)
    
    alert_dict = {
        "id": alert_id,
        "timestamp": ts,
        "ingestion_time": now.isoformat(),
        "source_type": "HOST_AUTHLOG",
        "source_feed": "Linux auth.log",
        "severity": severity,
        "rule_name": rule_name,
        "src_ip": src_ip,
        "src_port": src_port,
        "dest_host": hostname,
        "dest_port": dest_port,
        "proto": "TCP",
        "protocol": "TCP",
        "mitre_technique_id": mitre_data.get("technique_id", "T1110.001"),
        "mitre_technique_name": mitre_data.get("technique_name", "Password Guessing (SSH / Auth)"),
        "mitre_tactic": mitre_data.get("tactic", "Credential Access"),
        "nist_phase": "Detection & Analysis",
        "asset_criticality": crit,
        "status": "OPEN",
        "details": f"[Host auth.log] {raw_line.strip()}",
        "raw_payload": raw_line
    }
    
    enriched_dict = enrich_alert_dict(alert_dict)
    return EnrichedSecurityAlert(**enriched_dict)
