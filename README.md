# 🛡️ Windows Host-Based Intrusion Detection System (HIDS) v2.0

> **A Complete Production-Style Defensive Cybersecurity Monitoring, Logging, Reporting, and Alerting Engine for Windows OS built with Python 3.12+.**

---

## 📋 Table of Contents

1. [Project Overview & Defensive Philosophy](#-project-overview--defensive-philosophy)
2. [Technology Stack](#-technology-stack)
3. [Architecture Diagram & Threat Detection Flowchart](#-architecture-diagram--threat-detection-flowchart)
4. [Project Structure](#-project-structure)
5. [Core Features & Cybersecurity Enhancements](#-core-features--cybersecurity-enhancements)
6. [SQLite Database Schema](#-sqlite-database-schema)
7. [Detection Rules & MITRE ATT&CK Mapping](#-detection-rules--mitre-attck-mapping)
8. [Machine Learning Behavioral Engine](#-machine-learning-behavioral-engine)
9. [Safe IDS Testing Framework (Tests 1 - 10)](#-safe-ids-testing-framework-tests-1---10)
10. [Dashboard Layout & UI Mockups](#-dashboard-layout--ui-mockups)
11. [Installation Guide (Windows OS)](#-installation-guide-windows-os)
12. [User Manual & Operations Guide](#-user-manual--operations-guide)
13. [Troubleshooting Guide](#-troubleshooting-guide)

---

## 🎯 Project Overview & Defensive Philosophy

The **Windows Host-Based Intrusion Detection System (HIDS)** is a dedicated defensive cybersecurity platform designed to protect endpoints from ransomware, unauthorized file modifications, stealthy rootkits, brute-force authentication attacks, removable media exfiltration, and anomalous network activity.

Unlike offensive penetration testing tools, this system focuses **entirely on defensive operations**:
* **Continuous Surveillance**: Real-time monitoring across filesystem directories, running process tables, active TCP/UDP sockets, Windows Security event logs, and removable hardware volumes.
* **Cryptographic Baselines**: File Integrity Monitoring (FIM) calculating SHA-256 digests to flag unauthorized tampering.
* **Multi-Channel Alert Engine**: Dispatches instant desktop popups, formatted terminal banners, persistent audit logs, SMTP urgent emails, and Telegram Bot webhooks.
* **Incident Response Playbooks**: Provides actionable remediation steps mapped directly to **MITRE ATT&CK** Tactics and Techniques.

---

## 💻 Technology Stack

* **Core Runtime**: Python 3.12+
* **System Telemetry & Hardware**: `psutil` (Processes, CPU/RAM, Mounted Volumes, Sockets)
* **Filesystem Surveillance**: `watchdog` (Asynchronous Kernel/API Observers)
* **Packet & Network Analysis**: `scapy` (Socket inspection & Traffic heuristics)
* **Forensic Storage**: `sqlite3` (Thread-safe embedded database transactions)
* **Graphical User Interface**: `customtkinter` (Modern Dark/Light mode desktop console)
* **Data Visualization & Analytics**: `matplotlib` & `pandas` (Live visual charts & Data export)
* **Cryptographic FIM**: `hashlib` (SHA-256 digest calculations)
* **Machine Learning Engine**: `scikit-learn` (`IsolationForest` & `OneClassSVM`)
* **Executive Document Reporting**: `fpdf2` & `reportlab` (Structured PDF generation)
* **Threat Intel & IOCs**: `yara-python` (Signature scanning engine)

---

## 📐 Architecture Diagram & Threat Detection Flowchart

### 🏗️ System Architecture Diagram

```
+-----------------------------------------------------------------------------------+
|                        WINDOWS HOST OS & HARDWARE TELEMETRY                       |
|   [Filesystem API]    [Process Table]    [Socket Bindings]    [Win Event Logs]    |
+----------+-------------------+-------------------+-------------------+------------+
           |                   |                   |                   |
           v                   v                   v                   v
+-----------------------------------------------------------------------------------+
|                            HIDS CORE SURVEILLANCE DAEMONS                         |
|  +--------------+  +----------------+  +-----------------+  +------------------+  |
|  | FileMonitor  |  | ProcessMonitor |  | NetworkMonitor  |  |   LoginMonitor   |  |
|  |  (Watchdog)  |  |    (psutil)    |  | (psutil/scapy)  |  |  (win32evtlog)   |  |
|  +--------------+  +----------------+  +-----------------+  +------------------+  |
|  +--------------------+   +---------------------+   +--------------------------+  |
|  |  IntegrityMonitor  |   |     USBMonitor      |   |       ThreatIntel        |  |
|  |   (SHA-256 FIM)    |   |  (Disk Partitions)  |   |   (YARA / IOC Feeds)     |  |
|  +--------------------+   +---------------------+   +--------------------------+  |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                           SLIDING-WINDOW ANOMALY EVALUATORS                       |
|        [Ransomware Burst Window]    [Port Scan Window]    [Brute Force Window]    |
+-----------------------------------------+-----------------------------------------+
                                          |
                        +-----------------+-----------------+
                        |                                   |
                        v                                   v
        +-------------------------------+   +-------------------------------+
        |       RULE DETECTION ENGINE   |   |   MACHINE LEARNING MODULE     |
        |  (Thresholds & IOC Matching)  |   | (IsoForest & One-Class SVM)   |
        +---------------+---------------+   +---------------+---------------+
                        |                                   |
                        +-----------------+-----------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                             MULTI-CHANNEL ALERT ENGINE                            |
|       [MITRE ATT&CK Mapping]   [Risk Score Calcs]   [IR Remediation Playbook]     |
+----+-------------------+-------------------+------------------+--------------+----+
     |                   |                   |                  |              |
     v                   v                   v                  v              v
+---------+        +-----------+       +-----------+     +-------------+ +----------+
| SQLite  |        | CustomTk  |       |  Desktop  |     | SMTP Email  | | Telegram |
| Storage |        | Dashboard |       | Balloons  |     | Alert Push  | | Webhook  |
+---------+        +-----------+       +-----------+     +-------------+ +----------+
```

### 🔄 Threat Detection Flowchart

```
 [ Telemetry Captured ]
           │
           ▼
   〈 Is File Change? 〉──Yes──► Inspect Extension (.encrypted / .locked)
           │                        │
           No                       ├─► [Match Bad IOC] ────────┐
           │                        ▼                           │
           ▼               Evaluate Sliding Window              │
  〈 Is Process Spawn? 〉      (15 writes in 5s?)               │
           │                        │                           │
           No                       ├─► [Ransomware Burst!] ────┼─► TRIGGER ALERT
           │                        ▼                           │   (Assign Severity)
           ▼               Inspect Command Line                 │          │
 〈 Is Active Socket? 〉   (-enc / hidden / bypass)             │          ▼
           │                        │                           │   Record SQLite Db
           No                       ├─► [Suspicious Script!] ───┤          │
           │                        ▼                           │          ▼
           ▼               Check Port Hit History               │   Notify Live GUI
 〈 Is Win Auth Event? 〉  (15 ports in 10s?)                   │          │
           │                        │                           │          ▼
           ▼                        ├─► [Port Scan Indicator!] ─┘   Push Email / Telegram
  Check Consecutive Fail            ▼                                      │
  (4 fails in 60s?) ────────► [Brute Force Attack!]                        ▼
                                                                    Display Playbook
```

---

## 📂 Project Structure

```text
IDS_Project/
├── config.py                  # Central configuration, thresholds, IOCs, & MITRE mappings
├── main.py                    # Master CLI/GUI launcher and daemon orchestration
├── dashboard.py               # Modern CustomTkinter interactive GUI console
├── requirements.txt           # Python dependency specification
├── README.md                  # Comprehensive documentation and user manual
├── config.json                # User override settings for custom rules & folders
├── database/                  # SQLite storage and baselines
│   ├── database.db            # Persistent forensic storage (7 core tables)
│   └── baseline_hashes.json   # Verified SHA-256 cryptographic FIM baselines
├── logs/                      # Audit trails
│   └── ids_system.log         # System operational and incident log
├── reports/                   # Exported forensic datasets and PDF documents
│   ├── daily_threat_report_*.pdf
│   └── *_export_*.csv
├── rules/                     # Signature files
│   └── default_signatures.yar # Compiled YARA signature rules
├── modules/                   # Core detection & alerting modules
│   ├── __init__.py
│   ├── alert_engine.py        # Multi-channel notification dispatch
│   ├── database_manager.py    # Thread-safe SQLite persistence management
│   ├── file_monitor.py        # Watchdog filesystem surveillance
│   ├── process_monitor.py     # psutil process scanning & resource anomaly tracking
│   ├── network_monitor.py     # Socket burst & port scanning detection
│   ├── login_monitor.py       # Windows Security Log authentication surveillance
│   ├── usb_monitor.py         # Removable hardware drive detection
│   ├── integrity_monitor.py   # Cryptographic SHA-256 FIM scanner
│   ├── ml_engine.py           # Isolation Forest & One-Class SVM anomaly module
│   ├── threat_intel.py        # YARA scanner & Threat Intel IOC verification
│   ├── reporter.py            # FPDF2 executive summary generator & CSV/JSON export
│   └── utils.py               # Posture scoring, IR playbooks, & Windows auto-start
└── tests/                     # Safe local validation framework
    ├── __init__.py
    └── test_framework.py      # Automated safe local test suite (Tests 1 - 10)
```

---

## 🛠️ Core Features & Cybersecurity Enhancements

1. **Real-Time File Monitoring**: Tracks file creation, modification, and deletion. Uses rolling asynchronous deques to detect rapid ransomware mass encryptions and unauthorized file wipes.
2. **Process Surveillance**: Inspects process spawn trees, command-line obfuscation (`-enc`, `hidden`, `bypass`), executable paths, and flags sustained high CPU/RAM resource hijacking.
3. **Network Socket Analysis**: Monitors TCP/UDP connections. Identifies connection bursts (data exfiltration staging), local/remote port scans, and matches endpoints against Threat Intel blacklists.
4. **Authentication & Logon Security**: Intercepts Windows Event IDs `4624` (Success) and `4625` (Failure). Detects password guessing and brute-force campaigns.
5. **Removable Hardware USB Tracking**: Polls mounted storage partitions. Identifies unauthorized removable media insertions (Initial Access vectors).
6. **File Integrity Monitoring (FIM)**: Generates cryptographic SHA-256 digests for sensitive system files and compares current hashes against trusted baselines.
7. **SIEM Dashboard**: Displays live threat counters, dynamic posture gauges, searchable log tables, and embedded Matplotlib risk charts.
8. **MITRE ATT&CK Enrichment**: Automatically maps incident rules to ATT&CK Tactic and Technique IDs (e.g., `T1059.001 PowerShell`, `T1046 Network Service Scanning`).
9. **Actionable IR Playbooks**: Provides immediate incident remediation guidance for any detected violation.

---

## 🗄️ SQLite Database Schema

The forensic persistence layer stores all telemetry and audit trails inside `database/database.db` across **7 relational tables**:

### 1. `Events` (General Telemetry Audit Trail)
| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | INTEGER | PRIMARY KEY AUTOINCREMENT | Unique event identifier |
| `timestamp` | TEXT | NOT NULL | ISO 8601 creation timestamp |
| `event_type` | TEXT | NOT NULL | Telemetry category (`ALERT_HIGH`, `Logon`) |
| `source_module` | TEXT | NOT NULL | Generating module (`FileMonitor`, `ProcessMonitor`) |
| `details` | TEXT | NULL | Detailed string payload |
| `risk_score` | INTEGER | DEFAULT 0 | Numeric risk weight (0 - 100) |

### 2. `Alerts` (Security Violation Notifications)
| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | INTEGER | PRIMARY KEY AUTOINCREMENT | Unique alert identifier |
| `timestamp` | TEXT | NOT NULL | Incident trigger timestamp |
| `rule_name` | TEXT | NOT NULL | Detection rule violated (`Connection Burst`) |
| `severity` | TEXT | NOT NULL | Priority (`Low`, `Medium`, `High`, `Critical`) |
| `details` | TEXT | NULL | Forensic violation details |
| `mitre_tactic` | TEXT | NULL | ATT&CK Tactic (`Impact`, `Discovery`) |
| `mitre_technique` | TEXT | NULL | ATT&CK Technique ID (`T1486 Data Encrypted`) |
| `risk_score` | INTEGER | DEFAULT 0 | Calculated threat weight |
| `status` | TEXT | DEFAULT 'New' | Triage status (`New`, `Investigating`, `Resolved`) |

### 3. `Processes` (Execution History)
| Column | Type | Description |
| :--- | :--- | :--- |
| `id`, `timestamp`, `pid` | INT/TEXT | Process ID and timestamp |
| `name`, `exe_path`, `cmdline` | TEXT | Executable name, full path, and arguments |
| `cpu_percent`, `mem_percent` | REAL | Resource utilization percentage |
| `status` | TEXT | Execution lifecycle (`Spawned`, `Running`) |

### 4. `Connections` (Network Telemetry)
| Column | Type | Description |
| :--- | :--- | :--- |
| `id`, `timestamp`, `pid`, `process_name` | INT/TEXT | Owner process metadata |
| `local_ip`, `local_port` | TEXT/INT | Local socket binding |
| `remote_ip`, `remote_port` | TEXT/INT | Remote destination address and port |
| `status` | TEXT | Socket state (`ESTABLISHED`, `SYN_SENT`, `LISTEN`) |

### 5. `FileChanges` (Filesystem Surveillance)
| Column | Type | Description |
| :--- | :--- | :--- |
| `id`, `timestamp`, `action` | INT/TEXT | Action (`Created`, `Modified`, `Deleted`, `Tampered`) |
| `file_path` | TEXT | Full absolute filesystem path |
| `is_suspicious` | INTEGER | Boolean flag (1 = Threat, 0 = Normal) |

### 6. `USBEvents` (Hardware Logs)
| Column | Type | Description |
| :--- | :--- | :--- |
| `id`, `timestamp`, `action` | INT/TEXT | Action (`Inserted`, `Removed`) |
| `device_name`, `drive_letter` | TEXT | Volume label and filesystem mountpoint (`E:\`) |

### 7. `LoginEvents` (Authentication Logs)
| Column | Type | Description |
| :--- | :--- | :--- |
| `id`, `timestamp`, `username` | INT/TEXT | Target user account string |
| `event_type`, `status`, `ip_address` | TEXT | Event category (`Logon`), status (`Success`/`Failed`), source IP |

---

## 🚨 Detection Rules & MITRE ATT&CK Mapping

| Detection Rule | Threshold / Condition | Severity | MITRE ATT&CK Tactic | Technique ID & Name |
| :--- | :--- | :--- | :--- | :--- |
| **Rapid File Creation** | ≥ 15 files created in 5 seconds | **High** | Impact | T1486 (Data Encrypted for Impact) |
| **Rapid File Deletion** | ≥ 15 files deleted in 5 seconds | **Critical** | Impact | T1485 (Data Destruction) |
| **Unauthorized File Modification** | Sensitive file modified or bad extension | **Critical** | Persistence | T1546 (Event Triggered Execution) |
| **Unknown Executable Launch** | Executable run from `%TEMP%`/`Downloads` | **Medium** | Execution | T1204 (User Execution) |
| **Suspicious Process Spawn** | Known bad tool (`mimikatz`, `psexec`) | **Critical** | Execution | T1059 (Scripting Interpreter) |
| **Suspicious PowerShell Activity** | `-enc`, `hidden`, `bypass` patterns | **High** | Execution | T1059.001 (PowerShell) |
| **Suspicious cmd.exe Activity** | Shadow deletion (`vssadmin delete`) | **High** | Execution | T1059.003 (Windows Cmd Shell) |
| **Excessive Connection Attempts** | ≥ 30 simultaneous sockets to 1 IP | **High** | Command & Control | T1571 (Non-Standard Port) |
| **Connection Burst** | ≥ 25 connections initiated in 5 seconds | **High** | Exfiltration | T1048 (Exfiltration Over Alt Protocol) |
| **Port Scan Indicators** | ≥ 15 distinct ports contacted in 10s | **Critical** | Discovery | T1046 (Network Service Discovery) |
| **Excessive Failed Logins** | ≥ 4 failed auth attempts in 60 seconds | **High** | Credential Access | T1110 (Brute Force) |
| **USB Device Insertion** | New removable flash drive mounted | **Medium** | Initial Access | T1200 (Hardware Additions) |
| **System Integrity Violation** | SHA-256 digest mismatch on FIM target | **Critical** | Defense Evasion | T1036 (Masquerading) |
| **High Resource Usage Anomaly** | CPU or RAM utilization exceeds 85% | **Medium** | Impact | T1496 (Resource Hijacking) |
| **Malicious IOC Detected** | IP / Hash match on Threat Intel list | **Critical** | Command & Control | T1071 (Application Layer Protocol) |
| **Machine Learning Anomaly** | Behavioral deviation score ≥ 70/100 | **High** | Execution | T1036 (Behavioral Anomaly) |

---

## 🤖 Machine Learning Behavioral Engine

The ML engine (`modules/ml_engine.py`) implements dual unsupervised machine learning algorithms via **Scikit-Learn**:
* **`IsolationForest`**: Evaluates system feature vectors `[cpu_percent, memory_percent, active_connections, thread_count]` against normal synthetic baselines. Isolates anomalies using recursive hyperplanes.
* **`OneClassSVM`**: Maps system metrics into high-dimensional kernel space (`RBF` kernel) to draw a strict boundary around standard operating behavior.

When live system telemetry falls outside the decision boundary of both models, the engine calculates a **Normalized Anomaly Score (0 to 100)**. Scores $\ge 70$ trigger immediate High-priority security alerts.

---

## 🧪 Safe IDS Testing Framework (Tests 1 - 10)

The built-in validation suite (`tests/test_framework.py`) guarantees that security engineers can safely verify all detection rules **strictly on the local machine** without external risks:

* **Test 1: Mass File Creation**: Creates 17 sandbox text files in rapid succession inside `reports/safe_simulation_sandbox/`.
* **Test 2: Mass File Deletion**: Rapidly unlinks the 17 dummy files created in Test 1.
* **Test 3: Unauthorized Modification**: Drops a mock `.encrypted` ransomware file and modifies a baseline `.ini` file.
* **Test 4: Suspicious PowerShell**: Injects a benign base64-encoded `-WindowStyle Hidden` execution struct into process analysis.
* **Test 5: Suspicious Command Prompt**: Injects a simulated `vssadmin delete shadows` command struct.
* **Test 6: Localhost Port Scan**: Initiates non-blocking socket connections against 16 distinct closed ports on `127.0.0.1`.
* **Test 7: Multiple Failed Logins**: Dispatches 5 consecutive failed logon events for account `administrator`.
* **Test 8: Removable USB Media**: Simulates mounting and ejecting an external storage drive (`E:\`).
* **Test 9: Abnormal Hacker Tool**: Simulates launching `mimikatz.exe` requesting debug privileges.
* **Test 10: Network Connection Burst**: Establishes 29 rapid local socket connections within 1 second.

### Running the Test Suite via CLI
```bash
python main.py --test --cli
```

---

## 🖥️ Dashboard Layout & UI Mockups

The modern desktop GUI (`dashboard.py`) utilizes `CustomTkinter` to provide a dark-mode responsive workspace:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│  🛡️ WINDOWS HIDS         │ [Total Alerts: 14]  [Critical: 6]  [High: 5]  [Telemetry Events: 42]        │
│  ● ACTIVE DEFENSE        │                                                                        │
│                          │ ┌────────────────────────────────────────────────────────────────────┐ │
│  ┌────────────────────┐  │ │ LIVE MATPLOTLIB BAR CHART: Threat Severity & Audit Volume          │ │
│  │ Security Posture   │  │ │                                                                    │ │
│  │     100 / 100      │  │ │   [Critical]   [High]   [Total Events]   [Suspicious Files]        │ │
│  │  Optimal Posture   │  │ └────────────────────────────────────────────────────────────────────┘ │
│  └────────────────────┘  │                                                                        │
│                          │ ┌────────────────────────────────────────────────────────────────────┐ │
│  QUICK COMMANDS          │ │ FORENSIC EVENT LOG VIEWER (Search & Filter)                        │ │
│  [🔍 Run FIM Scan   ]    │ │ Search: [ powershell         ] Filter: [Critical ▼] [Apply Filter] │ │
│  [📄 Daily PDF Report]   │ │                                                                    │ │
│  [💾 Export CSV/JSON]    │ │ ID   Timestamp            Rule / Threat        Severity   Details  │ │
│                          │ │ ────────────────────────────────────────────────────────────────── │ │
│  Theme Appearance:       │ │ #14  2026-06-24 08:56:37  Port Scan Indicator  Critical   15 ports │ │
│  [Dark ▼            ]    │ │ #13  2026-06-24 08:56:36  Rapid File Deletion  Critical   15 files │ │
└──────────────────────────┴─┴────────────────────────────────────────────────────────────────────┴─┘
```

---

## 📦 Installation Guide (Windows OS)

### Prerequisites
1. **Windows 10 / Windows 11 / Windows Server** (64-bit).
2. **Python 3.12 or higher** installed and added to system `PATH`.
3. *(Optional)* **Administrator Privileges** required for native Windows Event Log polling (`win32evtlog`).

### Step-by-Step Installation

1. **Clone or Download Project Repository**
   Extract the project files to a local folder, e.g., `C:\Security\IDS_Project`.

2. **Open Command Prompt / PowerShell as Administrator**
   Navigate to the project directory:
   ```cmd
   cd C:\Security\IDS_Project
   ```

3. **Install Required Dependencies**
   Run the following pip command:
   ```cmd
   pip install -r requirements.txt
   ```
   *(Note: If `yara-python` fails to compile due to missing C++ build tools, the IDS will gracefully fall back to built-in Python regex signature matching).*

4. **Launch the HIDS Console**
   ```cmd
   python main.py
   ```

---

## 📖 User Manual & Operations Guide

### 1. Operating Modes
* **Interactive Desktop GUI** *(Default)*: Launch simply by running `python main.py`. Provides full access to live graphs, log viewers, test triggers, and IR playbooks.
* **Headless Background CLI Daemon**: For servers or restricted sessions without a GUI display:
  ```cmd
  python main.py --cli
  ```
* **Verification Simulation Mode**: Executes all 10 local tests and outputs alerts:
  ```cmd
  python main.py --test
  ```

### 2. Configuring Thresholds & Alerting
Open `config.py` or edit `config.json` to customize thresholds:
* **SMTP Email Alerts**: Set `"email_alerts_enabled": True`, and input your SMTP host, sender email, app password, and recipient email.
* **Telegram Bot Push Alerts**: Set `"telegram_alerts_enabled": True`, insert your Bot Token from `@BotFather`, and provide your Target Chat ID.

### 3. File Integrity Monitoring (FIM)
When initialized, `IntegrityMonitor` records SHA-256 baselines inside `database/baseline_hashes.json`. To manually trigger an instant cryptographic audit against baseline files, click **`🔍 Run FIM Scan`** in the GUI sidebar.

### 4. Generating Reports & Data Exports
* **PDF Reports**: Click **`📄 Daily PDF Report`** in the GUI. A formatted multi-page report detailing security scores and recent critical incidents will be exported to the `reports/` folder.
* **CSV / JSON Exports**: Click **`💾 Export CSV/JSON`** to dump all 7 database tables into structured spreadsheet files for SIEM ingestion.

---

## 🔧 Troubleshooting Guide

| Symptom / Error | Root Cause | Recommended Resolution |
| :--- | :--- | :--- |
| **`PermissionDenied` reading Windows Security Event Log** | Polling Event IDs `4624`/`4625` requires local admin permissions on Windows. | Right-click Command Prompt / PowerShell and select **Run as Administrator**. If run as standard user, the IDS gracefully defaults to simulated authentication tracking. |
| **GUI fails to launch / `TclError: no display name`** | Running in a headless Linux container, SSH session, or server without an X11 window server. | Run the application with the headless flag: `python main.py --cli`. |
| **`scapy` warning regarding Npcap / WinPcap** | Raw packet sniffing on Windows requires Npcap driver installed. | Install Npcap (with WinPcap API compatibility) from `npcap.com`. If uninstalled, `NetworkMonitor` seamlessly falls back to `psutil` socket state analysis. |
| **High CPU usage warnings during mass file operations** | Continuous watchdog filesystem event bursts can momentarily spike processor usage. | Increase the polling interval in `config.py` (`MONITORING_INTERVALS["process_poll_sec"] = 4.0`). |
| **Baseline FIM hash mismatch alerts on startup** | Monitored target scripts (`config.py`, `main.py`) were edited after initial baseline creation. | Delete `database/baseline_hashes.json` and restart `main.py` to regenerate fresh cryptographic digests. |

---
*Defensive Cybersecurity IDS Project - Engineered for Robust Windows Endpoint Protection.*
