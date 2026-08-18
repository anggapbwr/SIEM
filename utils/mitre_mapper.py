"""
utils/mitre_mapper.py
MITRE ATT&CK Taxonomy Mapping and Enrichment Engine for SOC Tier 1 Triage.
Implements NIST SP 800-61 taxonomy and Endsley's Situation Awareness knowledge base.
"""
from typing import Dict, Any, Tuple, Optional
import re

# Comprehensive MITRE ATT&CK Knowledge Base
MITRE_ATTACK_DB: Dict[str, Dict[str, Any]] = {
    "T1110": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to attempt access to accounts when passwords are unknown or when password hashes are obtained.",
        "nist_phase": "Detection & Analysis",
        "default_severity": "HIGH",
        "default_containment": "Apply immediate IP block at edge firewall, lock target local user account, and enforce MFA."
    },
    "T1110.001": {
        "technique_id": "T1110.001",
        "technique_name": "Password Guessing (SSH / Auth)",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to authenticate by guessing passwords against network services like SSH or RDP.",
        "nist_phase": "Detection & Analysis",
        "default_severity": "HIGH",
        "default_containment": "Block source IP on SSH bastion/PAM, terminate active suspicious sessions, and verify sudo audit logs."
    },
    "T1190": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "Adversaries may attempt to exploit a weakness in an Internet-facing computer or program using software, system, or service bugs (e.g. Web Shell, SQLi, RCE).",
        "nist_phase": "Detection & Analysis",
        "default_severity": "CRITICAL",
        "default_containment": "Isolate DMZ container/VM from internal VPC, capture forensic memory dump, patch vulnerability, and inspect web server access logs."
    },
    "T1046": {
        "technique_id": "T1046",
        "technique_name": "Network Service Scanning",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to get a listing of services running on remote hosts to determine vulnerabilities (e.g., Nmap SYN port sweep).",
        "nist_phase": "Detection & Analysis",
        "default_severity": "MEDIUM",
        "default_containment": "Rate-limit source IP at firewall/WAF, audit exposed ports, verify perimeter ACLs."
    },
    "T1059": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries may abuse command and script interpreters (PowerShell, Bash, Python) to execute commands, scripts, or binaries.",
        "nist_phase": "Detection & Analysis",
        "default_severity": "MEDIUM",
        "default_containment": "Terminate parent PID on endpoint via EDR, isolate host from subnet, and collect script block logs."
    },
    "T1071.004": {
        "technique_id": "T1071.004",
        "technique_name": "Application Layer Protocol: DNS Beaconing",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols associated with network traffic (e.g. high-entropy DNS TXT queries for C2).",
        "nist_phase": "Detection & Analysis",
        "default_severity": "HIGH",
        "default_containment": "Sinkhole malicious domain at internal recursive DNS resolver, block egress port 53 to unauthorized servers, and isolate infected workstation."
    },
    "T1486": {
        "technique_id": "T1486",
        "technique_name": "Data Encrypted for Impact (Ransomware)",
        "tactic": "Impact",
        "description": "Adversaries may encrypt data on target systems or network repositories to interrupt availability and extort ransom.",
        "nist_phase": "Detection & Analysis",
        "default_severity": "CRITICAL",
        "default_containment": "IMMEDIATELY isolate storage array and affected host from network, disable SMB/NFS file shares, and verify immutable offline backups."
    },
    "T1548": {
        "technique_id": "T1548",
        "technique_name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "description": "Adversaries may circumvent mechanisms designed to control elevate privileges to gain higher-level permissions (e.g., sudoers exploit, CVE-2021-3156).",
        "nist_phase": "Detection & Analysis",
        "default_severity": "HIGH",
        "default_containment": "Revoke compromised user credentials, restore original /etc/sudoers from version control, and restart auth daemon."
    },
    "T1550": {
        "technique_id": "T1550",
        "technique_name": "Use Alternate Authentication Material (Pass-the-Hash / Kerberos)",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use alternate authentication material, such as Kerberos tickets or NTLM password hashes, to move laterally.",
        "nist_phase": "Detection & Analysis",
        "default_severity": "HIGH",
        "default_containment": "Purge Kerberos ticket cache (klist purge), reset KRBTGT service account password twice, and isolate target server."
    },
    "T1567": {
        "technique_id": "T1567",
        "technique_name": "Exfiltration Over Web Service / Cloud Storage",
        "tactic": "Exfiltration",
        "description": "Adversaries may exfiltrate data to cloud storage services or external web APIs.",
        "nist_phase": "Detection & Analysis",
        "default_severity": "HIGH",
        "default_containment": "Revoke cloud IAM tokens, block outbound HTTP/S session to destination IP, and notify Data Loss Prevention (DLP) team."
    },
    "T1078": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts (Unauthorized IAM Policy)",
        "tactic": "Defense Evasion",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, or Privilege Escalation.",
        "nist_phase": "Detection & Analysis",
        "default_severity": "LOW",
        "default_containment": "Revoke newly attached IAM administrator policies, rotate access keys, and enforce conditional access policies."
    },
    "T1053": {
        "technique_id": "T1053",
        "technique_name": "Scheduled Task / Job Persistence",
        "tactic": "Persistence",
        "description": "Adversaries may abuse task scheduling functionality to facilitate one-time or recurring execution of malicious code.",
        "nist_phase": "Detection & Analysis",
        "default_severity": "LOW",
        "default_containment": "Inspect Windows Task Scheduler or Linux crontab, remove malicious jobs, and verify binary hash against baseline."
    }
}

# Mapping Signatures/Keywords to MITRE Techniques
SIGNATURE_MAPPING_RULES = [
    (r"(?i)(web\s*shell|eval\(|base64_decode|sql\s*injection|rce|remote\s*code|cve-2026)", "T1190"),
    (r"(?i)(ssh|failed\s*password|brute\s*force|invalid\s*user|pam_unix.*failure)", "T1110.001"),
    (r"(?i)(nmap|syn\s*probe|port\s*sweep|reconnaissance|port\s*scan)", "T1046"),
    (r"(?i)(powershell|cmd\.exe|bash\s*-i|hidden\s*-enc)", "T1059"),
    (r"(?i)(dns\s*tunnel|txt\s*query|beacon|cobalt\s*strike)", "T1071.004"),
    (r"(?i)(ransomware|encrypt|canary\s*file|tripwire)", "T1486"),
    (r"(?i)(sudoers|privilege\s*escalation|cve-2021-3156|uid\s*0)", "T1548"),
    (r"(?i)(pass-the-hash|kerberos|mimikatz|rc4.*ticket)", "T1550"),
    (r"(?i)(exfiltration|outbound\s*data\s*spike|s3\.amazonaws)", "T1567"),
    (r"(?i)(iam\s*policy|adminrole|valid\s*account)", "T1078"),
    (r"(?i)(task\s*scheduler|cron|persistence)", "T1053")
]

# Asset Criticality Definitions
ASSET_CRITICALITY_MAP: Dict[str, str] = {
    "dc-primary.corp.local": "CROWN_JEWEL",
    "srv-nas-finance01.corp": "CROWN_JEWEL",
    "srv-ecommerce-web01.corp": "HIGH",
    "srv-app-gateway.corp": "HIGH",
    "srv-db-cluster01.corp": "HIGH",
    "srv-bastion-gateway.corp": "HIGH",
    "srv-core-dns01.corp": "HIGH",
    "srv-k8s-ingress.corp": "HIGH",
    "srv-dmz-router.corp": "MEDIUM",
    "cloud-iam-gateway.aws": "MEDIUM",
    "ws-finance-09.corp.local": "MEDIUM",
    "ws-hr-desktop03.corp.local": "LOW"
}


def map_signature_to_mitre(signature_or_text: str) -> Dict[str, Any]:
    """
    Map an alert detection rule name, signature, or raw text to a MITRE ATT&CK technique.
    """
    for pattern, tech_id in SIGNATURE_MAPPING_RULES:
        if re.search(pattern, signature_or_text):
            return MITRE_ATTACK_DB.get(tech_id, {
                "technique_id": tech_id,
                "technique_name": "Unknown Technique",
                "tactic": "Initial Access",
                "nist_phase": "Detection & Analysis",
                "default_severity": "MEDIUM",
                "default_containment": "Isolate host and investigate logs."
            })
            
    # Default fallback
    return {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "nist_phase": "Detection & Analysis",
        "default_severity": "MEDIUM",
        "default_containment": "Perform host and network forensic investigation."
    }


def get_asset_criticality(host: str) -> str:
    """
    Resolve asset criticality level for situation awareness comprehension.
    """
    return ASSET_CRITICALITY_MAP.get(str(host).strip(), "MEDIUM")


def enrich_alert_dict(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Enrich an alert dictionary with classification, lateral_movement_risk, containment_action,
    and MITRE context if missing or UNKNOWN.
    Used by the FastAPI backend to guarantee all fields are populated before serving to frontend.
    """
    rule_text = str(alert.get("rule_name", "")) + " " + str(alert.get("details", "")) + " " + str(alert.get("raw_payload", ""))
    mitre_info = map_signature_to_mitre(rule_text)
    
    # Fill MITRE if not set
    if not alert.get("mitre_technique_id") or alert.get("mitre_technique_id") == "UNKNOWN":
        alert["mitre_technique_id"] = mitre_info.get("technique_id", "T1190")
        alert["mitre_technique_name"] = mitre_info.get("technique_name", "Exploit Public-Facing Application")
        alert["mitre_tactic"] = mitre_info.get("tactic", "Initial Access")
        
    sev = str(alert.get("severity", mitre_info.get("default_severity", "MEDIUM"))).upper()
    crit = alert.get("asset_criticality") or get_asset_criticality(alert.get("dest_host", ""))
    alert["asset_criticality"] = crit
    
    # 1. Classification
    status = str(alert.get("status", "OPEN")).upper()
    if not alert.get("classification") or alert.get("classification") == "UNKNOWN":
        if status == "RESOLVED_FP":
            alert["classification"] = "FALSE_POSITIVE_NOISE"
        elif sev in ("CRITICAL", "HIGH"):
            alert["classification"] = "TRUE_POSITIVE_THREAT"
        else:
            alert["classification"] = "SUSPICIOUS_ANOMALY"
            
    # 2. Lateral Movement Risk
    if not alert.get("lateral_movement_risk") or alert.get("lateral_movement_risk") == "UNKNOWN":
        if crit == "CROWN_JEWEL" or sev == "CRITICAL":
            alert["lateral_movement_risk"] = "CRITICAL (Immediate lateral spread risk to Active Directory / Tier 0 domain)"
        elif sev == "HIGH":
            alert["lateral_movement_risk"] = "HIGH (Attacker foothold established; secondary privilege escalation likely)"
        elif sev == "MEDIUM":
            alert["lateral_movement_risk"] = "MODERATE (Contained host probe or script execution attempt)"
        else:
            alert["lateral_movement_risk"] = "LOW (Isolated scan or noise filterable)"
            
    # 3. Containment Action
    if not alert.get("containment_action") or alert.get("containment_action") == "UNKNOWN":
        alert["containment_action"] = mitre_info.get("default_containment", "Isolate host and investigate logs.")
        
    # Source feed
    if not alert.get("source_feed") or alert.get("source_feed") == "UNKNOWN":
        stype = str(alert.get("source_type", "")).upper()
        alert["source_feed"] = "Suricata NIDS" if "SURICATA" in stype else "Linux auth.log"
        
    if not alert.get("protocol") or alert.get("protocol") == "UNKNOWN":
        alert["protocol"] = alert.get("proto", "TCP")
        
    if not alert.get("raw_payload") or alert.get("raw_payload") == "UNKNOWN":
        alert["raw_payload"] = alert.get("details", "Payload logged by telemetry probe")
        
    return alert


def get_endsley_situation_awareness_context(alert_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build Endsley's 3-Level Situation Awareness assessment structure for an alert.
    
    - Level 1 (Perception): Raw observables, 5-tuple network coordinates, payload.
    - Level 2 (Comprehension): MITRE ATT&CK mapping, tactic, asset criticality, attack vector.
    - Level 3 (Projection): Blast radius, lateral movement risk, containment strategy (NIST SP 800-61).
    """
    enriched = enrich_alert_dict(dict(alert_data))
    mitre_info = map_signature_to_mitre(enriched.get("rule_name", "") + " " + enriched.get("details", ""))
    crit = enriched.get("asset_criticality", "MEDIUM")
    sev = enriched.get("severity", "MEDIUM").upper()
    
    return {
        "level_1_perception": {
            "source_ip": enriched.get("src_ip", "0.0.0.0"),
            "source_port": enriched.get("src_port", "Dynamic"),
            "dest_host": enriched.get("dest_host", "Unknown Host"),
            "dest_port": enriched.get("dest_port", 0),
            "protocol": enriched.get("proto", "TCP"),
            "timestamp": enriched.get("timestamp", "-"),
            "raw_details": enriched.get("details", "")
        },
        "level_2_comprehension": {
            "technique_id": enriched.get("mitre_technique_id", mitre_info.get("technique_id")),
            "technique_name": enriched.get("mitre_technique_name", mitre_info.get("technique_name")),
            "tactic": enriched.get("mitre_tactic", mitre_info.get("tactic")),
            "asset_criticality": crit,
            "severity": sev,
            "tactic_description": mitre_info.get("description"),
            "threat_classification": enriched.get("classification", "TRUE_POSITIVE_THREAT")
        },
        "level_3_projection": {
            "lateral_movement_risk": enriched.get("lateral_movement_risk", "MODERATE"),
            "estimated_blast_radius": "HIGH (Enterprise disruption)" if sev in ("CRITICAL", "HIGH") else "LOW (Isolated endpoint)",
            "containment_recommendation": enriched.get("containment_action", mitre_info.get("default_containment")),
            "nist_lifecycle_phase": "Containment, Eradication & Recovery (NIST SP 800-61)"
        }
    }
