"""
===============================================================================
Host-Based Intrusion Detection System (HIDS) - Configuration Module
===============================================================================
Description:
    Centralized configuration file storing all system thresholds, monitoring
    paths, detection rules, alert severity definitions, MITRE ATT&CK mappings,
    Indicators of Compromise (IOCs), and external notification settings.
    Supports dynamic loading/saving of user-defined rules via JSON.
===============================================================================
"""

import os
import json
import logging
from pathlib import Path

# Base Project Directories
BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
LOGS_DIR = BASE_DIR / "logs"
REPORTS_DIR = BASE_DIR / "reports"
RULES_DIR = BASE_DIR / "rules"

# Ensure essential directories exist
for directory in [DATABASE_DIR, LOGS_DIR, REPORTS_DIR, RULES_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Database & Logging Files
DB_PATH = DATABASE_DIR / "database.db"
SYSTEM_LOG_PATH = LOGS_DIR / "ids_system.log"
CONFIG_JSON_PATH = BASE_DIR / "config.json"

# =============================================================================
# THRESHOLDS & MONITORING INTERVALS
# =============================================================================
MONITORING_INTERVALS = {
    "process_poll_sec": 2.0,      # Polling interval for process scanning
    "network_poll_sec": 3.0,      # Polling interval for active connections
    "login_poll_sec": 5.0,        # Polling interval for Windows event logs
    "usb_poll_sec": 3.0,          # Polling interval for USB drive detection
    "integrity_check_sec": 60.0,  # Scheduled interval for baseline file checks
}

DETECTION_THRESHOLDS = {
    # File Monitoring Rule Thresholds
    "rapid_file_creation_count": 15,    # Files created within window
    "rapid_file_creation_window": 5.0,  # Seconds window
    "rapid_file_deletion_count": 15,    # Files deleted within window
    "rapid_file_deletion_window": 5.0,  # Seconds window
    
    # Network Monitoring Rule Thresholds
    "conn_burst_count": 25,             # Connections initiated within window
    "conn_burst_window": 5.0,           # Seconds window
    "excessive_conns_per_ip": 30,       # Simultaneous active connections to 1 IP
    "port_scan_distinct_ports": 15,     # Distinct ports contacted within window
    "port_scan_window": 10.0,           # Seconds window
    
    # Login Monitoring Rule Thresholds
    "excessive_failed_logins": 4,       # Failed logins within window
    "failed_login_window": 60.0,        # Seconds window
    
    # Process & Resource Anomalies
    "high_cpu_threshold_percent": 85.0, # Sustained CPU usage anomaly
    "high_mem_threshold_percent": 85.0, # Sustained Memory usage anomaly
}

# =============================================================================
# MONITORED TARGETS & BASELINES
# =============================================================================
# Folders monitored continuously by FileMonitor
MONITORED_FOLDERS = [
    str(BASE_DIR), # Monitor project directory by default
    # Users can add paths e.g. "C:\\Users\\Public"
]

# Files for System Integrity Monitoring (Baseline Hashes)
INTEGRITY_TARGET_FILES = [
    str(BASE_DIR / "config.py"),
    str(BASE_DIR / "main.py"),
]

# Suspicious Process Names & Executables
SUSPICIOUS_PROCESS_NAMES = {
    "mimikatz.exe", "nc.exe", "netcat.exe", "psexec.exe", "procdump.exe",
    "cobaltstrike.exe", "meterpreter.exe", "wireshark.exe", "nmap.exe",
    "masscan.exe", "john.exe", "hashcat.exe", "bloodhound.exe"
}

# Suspicious Command-Line Arguments (PowerShell & cmd.exe)
SUSPICIOUS_CMD_PATTERNS = [
    "-enc ", "-encodedcommand ", "hidden", "bypass", "downloadstring",
    "invoke-expression", "iex(", "bitstransfer", "net user", "net localgroup",
    "whoami /priv", "vssadmin delete shadows", "wbadmin delete", "bcdedit /set"
]

# Known Malicious Indicators of Compromise (IOCs - Hashes & IPs)
KNOWN_MALICIOUS_HASHES = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "Empty File Benchmark Malicious Hash (Simulated IOC)",
    "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8": "Simulated Ransomware Payload IOC",
}

KNOWN_MALICIOUS_IPS = {
    "185.220.101.1": "Tor Exit Node",
    "192.0.2.133": "Simulated Malicious C2 Server",
    "198.51.100.42": "Simulated Exfiltration Endpoint",
}

# =============================================================================
# ALERT SEVERITY LEVELS & RISK SCORES
# =============================================================================
SEVERITY_LOW = "Low"
SEVERITY_MEDIUM = "Medium"
SEVERITY_HIGH = "High"
SEVERITY_CRITICAL = "Critical"

SEVERITY_RISK_WEIGHTS = {
    SEVERITY_LOW: 10,
    SEVERITY_MEDIUM: 30,
    SEVERITY_HIGH: 65,
    SEVERITY_CRITICAL: 100
}

# =============================================================================
# MITRE ATT&CK MAPPINGS
# =============================================================================
MITRE_MAPPINGS = {
    "Rapid File Creation": {"tactic": "Impact", "technique_id": "T1486", "name": "Data Encrypted for Impact"},
    "Rapid File Deletion": {"tactic": "Impact", "technique_id": "T1485", "name": "Data Destruction"},
    "Unauthorized File Modification": {"tactic": "Persistence", "technique_id": "T1546", "name": "Event Triggered Execution"},
    "Unknown Executable Launch": {"tactic": "Execution", "technique_id": "T1204", "name": "User Execution"},
    "Suspicious Process Spawn": {"tactic": "Execution", "technique_id": "T1059", "name": "Command and Scripting Interpreter"},
    "Suspicious PowerShell Activity": {"tactic": "Execution", "technique_id": "T1059.001", "name": "PowerShell"},
    "Suspicious Command Prompt Activity": {"tactic": "Execution", "technique_id": "T1059.003", "name": "Windows Command Shell"},
    "Excessive Connection Attempts": {"tactic": "Command and Control", "technique_id": "T1571", "name": "Non-Standard Port"},
    "Connection Burst": {"tactic": "Exfiltration", "technique_id": "T1048", "name": "Exfiltration Over Alternative Protocol"},
    "Port Scan Indicators": {"tactic": "Discovery", "technique_id": "T1046", "name": "Network Service Discovery"},
    "Excessive Failed Logins": {"tactic": "Credential Access", "technique_id": "T1110", "name": "Brute Force"},
    "USB Device Insertion": {"tactic": "Initial Access", "technique_id": "T1200", "name": "Hardware Additions"},
    "System Integrity Violation": {"tactic": "Defense Evasion", "technique_id": "T1036", "name": "Masquerading"},
    "High Resource Usage Anomaly": {"tactic": "Impact", "technique_id": "T1496", "name": "Resource Hijacking"},
    "Malicious IOC Detected": {"tactic": "Command and Control", "technique_id": "T1071", "name": "Application Layer Protocol"},
    "Machine Learning Anomaly": {"tactic": "Execution", "technique_id": "T1036", "name": "Behavioral Anomaly"}
}

# =============================================================================
# EXTERNAL NOTIFICATION CONFIGURATION
# =============================================================================
NOTIFICATION_CONFIG = {
    "desktop_notifications": True,
    "console_alerts": True,
    "log_alerts": True,
    
    # Email Alerts via SMTP
    "email_alerts_enabled": False,
    "smtp_server": "smtp.gmail.com",
    "smtp_port": 587,
    "smtp_sender": "ids.alert.sender@example.com",
    "smtp_password": "your-app-password",
    "smtp_recipient": "security.admin@example.com",
    
    # Telegram Bot Alerts
    "telegram_alerts_enabled": False,
    "telegram_bot_token": "YOUR_BOT_TOKEN_HERE",
    "telegram_chat_id": "YOUR_CHAT_ID_HERE"
}

# =============================================================================
# DYNAMIC CONFIGURATION LOADER
# =============================================================================
def load_user_config():
    """Loads override settings from config.json if present."""
    if CONFIG_JSON_PATH.exists():
        try:
            with open(CONFIG_JSON_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if "thresholds" in data:
                    DETECTION_THRESHOLDS.update(data["thresholds"])
                if "monitored_folders" in data:
                    MONITORED_FOLDERS.extend(data["monitored_folders"])
                if "notifications" in data:
                    NOTIFICATION_CONFIG.update(data["notifications"])
        except Exception as e:
            logging.error(f"Failed to load config.json override: {e}")

def save_user_config(overrides: dict):
    """Saves custom user rule overrides to config.json."""
    try:
        with open(CONFIG_JSON_PATH, "w", encoding="utf-8") as f:
            json.dump(overrides, f, indent=4)
    except Exception as e:
        logging.error(f"Failed to save config.json override: {e}")

# Load overrides on startup
load_user_config()

#testing tamoer alert
