"""
config.py
Configuration and environment settings for Enterprise SOC SIEM Tier 1 Console.
Implements NIST SP 800-61 parameters and Endsley's Situation Awareness settings.
"""
import os

# ==============================================================================
# BACKEND & NETWORK CONFIGURATION
# ==============================================================================
# Target Ubuntu SIEM Ingestion Server (or local FastAPI dev server)
# Defaults to local 8000; override with environment variable UBUNTU_API_HOST
UBUNTU_API_HOST = os.getenv("UBUNTU_API_HOST", "http://127.0.0.1:8000")

# REST API Endpoints
ALERTS_ENDPOINT = f"{UBUNTU_API_HOST}/api/alerts"
ESCALATE_ENDPOINT = f"{UBUNTU_API_HOST}/api/alerts/escalate"
RESOLVE_ENDPOINT = f"{UBUNTU_API_HOST}/api/alerts/resolve"
HEALTH_ENDPOINT = f"{UBUNTU_API_HOST}/api/health"
METRICS_ENDPOINT = f"{UBUNTU_API_HOST}/api/metrics/kpi"
INGEST_SURICATA_ENDPOINT = f"{UBUNTU_API_HOST}/api/ingest/suricata"
INGEST_AUTHLOG_ENDPOINT = f"{UBUNTU_API_HOST}/api/ingest/authlog"

# Network Timeout Settings (Seconds)
API_TIMEOUT_SECONDS = 3

# ==============================================================================
# SOC OPERATIONAL & SLA PARAMETERS (NIST SP 800-61)
# ==============================================================================
# Tier 1 Triage SLA Target Window in Minutes
SLA_TRIAGE_MINUTES = 15

# Live Polling Stream Interval in Seconds
POLLING_INTERVAL_SECONDS = 5

# Benchmark Mean Time to Detect (MTTD) in Minutes
BENCHMARK_MTTD_MINUTES = 3.2

# Target Mean Time to Remediate/Escalate (MTTR) in Minutes
TARGET_MTTR_MINUTES = 30.0

# ==============================================================================
# SEVERITY COLOR PALETTE (SOC COMPLIANT HEX CODES)
# ==============================================================================
SEVERITY_COLORS = {
    "CRITICAL": "#EF4444",      # High-intensity Red
    "HIGH": "#F97316",          # Bright Orange
    "MEDIUM": "#FBBF24",        # Amber / Warning Yellow
    "LOW": "#10B981",           # Emerald / Cyan-Green
    "INFORMATIONAL": "#3B82F6"  # Electric Cyber Blue
}

# ==============================================================================
# INCIDENT LIFECYCLE STATUS COLORS (NIST SP 800-61)
# ==============================================================================
STATUS_COLORS = {
    "OPEN": "#EF4444",                  # Unassigned / In Need of Triage
    "UNDER_INVESTIGATION": "#F59E0B",   # Analyst Actively Triaging
    "ESCALATED": "#8B5CF6",             # Dispatched to Tier 2 SOC
    "RESOLVED_FP": "#10B981",          # Suppressed / False Positive
    "RESOLVED": "#6B7280"               # Closed True Positive
}

# ==============================================================================
# ASSET CRITICALITY BADGES
# ==============================================================================
CRITICALITY_COLORS = {
    "CROWN_JEWEL": "#DC2626",   # Ruby Red
    "HIGH": "#EA580C",          # Dark Orange
    "MEDIUM": "#D97706",        # Golden
    "LOW": "#059669"            # Teal Green
}

# ==============================================================================
# APPLICATION METADATA & SOC PROFILES
# ==============================================================================
APP_TITLE = "🛡️ Enterprise SOC SIEM — Tier 1 Triage Console"
APP_SUBTITLE = "NIST SP 800-61 Incident Handling & Endsley Situation Awareness Operations"
SOC_OPERATOR_ROLE = "Tier 1 SOC Analyst"
DEFAULT_ANALYST_ID = "SOC-T1-042"
