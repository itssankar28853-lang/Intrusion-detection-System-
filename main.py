"""
===============================================================================
Host-Based Intrusion Detection System (HIDS) - Main Application Entry Point
===============================================================================
Description:
    Master orchestration script for the production Windows HIDS. Initializes
    the SQLite storage architecture, launches background real-time surveillance
    daemons (Filesystem, Processes, Sockets, Authentication, Removable Media,
    and File Integrity), handles CLI flags (--cli, --test, --autostart), and
    spawns the CustomTkinter interactive defensive cyber dashboard.
===============================================================================
"""

import os
import sys
import time
import argparse
import logging
import signal
from pathlib import Path

# Add project root to Python module path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import SYSTEM_LOG_PATH
from modules.database_manager import db_manager
from modules.file_monitor import file_monitor
from modules.process_monitor import process_monitor
from modules.network_monitor import network_monitor
from modules.login_monitor import login_monitor
from modules.usb_monitor import usb_monitor
from modules.integrity_monitor import integrity_monitor
from modules.threat_intel import threat_intel
from modules.ml_engine import ml_engine
from modules.utils import setup_windows_autostart
from tests.test_framework import SafeIDSTestingFramework

# Configure Root Logger
logging.basicConfig(
    filename=SYSTEM_LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s"
)

# Also add console handler for CLI output
console_handler = logging.StreamHandler()
console_handler.setLevel(logging.INFO)
formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
console_handler.setFormatter(formatter)
logging.getLogger("").addHandler(console_handler)


def start_monitoring_daemons():
    """Initializes and activates all real-time HIDS surveillance modules."""
    logging.info("Initializing HIDS Real-Time Surveillance Architecture...")
    
    # 1. File Integrity Monitoring baseline verify
    integrity_monitor.start()
    
    # 2. Real-time Filesystem Watchdog surveillance
    file_monitor.start()
    
    # 3. Process & Resource monitoring
    process_monitor.start()
    
    # 4. Active Socket & Network connection monitoring
    network_monitor.start()
    
    # 5. Authentication & Brute Force monitoring
    login_monitor.start()
    
    # 6. Hardware Removable USB media monitoring
    usb_monitor.start()
    
    logging.info("All 6 core HIDS surveillance daemons are running actively.")


def stop_monitoring_daemons():
    """Gracefully halts all real-time surveillance observers and daemons."""
    logging.info("Shutting down HIDS surveillance daemons...")
    file_monitor.stop()
    process_monitor.stop()
    network_monitor.stop()
    login_monitor.stop()
    usb_monitor.stop()
    integrity_monitor.stop()
    logging.info("HIDS shutdown complete.")


def handle_shutdown_signal(sig, frame):
    """Intercepts SIGINT/SIGTERM for clean shutdown."""
    print("\n[!] Shutdown signal received. Halting HIDS...")
    stop_monitoring_daemons()
    sys.exit(0)


def main():
    """Command-line parser and application startup orchestrator."""
    parser = argparse.ArgumentParser(description="Windows Host-Based Intrusion Detection System (HIDS)")
    parser.add_argument("--cli", "--headless", action="store_true", help="Run HIDS in background CLI mode without launching GUI.")
    parser.add_argument("--test", "--run-tests", action="store_true", help="Execute the 10 Safe Simulation verification tests sequentially.")
    parser.add_argument("--autostart", action="store_true", help="Register HIDS to start automatically on Windows boot.")
    parser.add_argument("--no-autostart", action="store_true", help="Remove HIDS from Windows auto-start registry.")
    
    args = parser.parse_args()

    # Handle Auto-Start configuration flags
    if args.autostart:
        setup_windows_autostart(enable=True)
    elif args.no_autostart:
        setup_windows_autostart(enable=False)

    # Register OS signal handlers
    signal.signal(signal.SIGINT, handle_shutdown_signal)
    signal.signal(signal.SIGTERM, handle_shutdown_signal)

    print("\n" + "=" * 70)
    print(" 🛡️  WINDOWS HOST-BASED INTRUSION DETECTION SYSTEM (HIDS) v2.0")
    print("     Production Defensive Cyber Monitoring & Alerting Engine")
    print("=" * 70 + "\n")

    # Start continuous background surveillance
    start_monitoring_daemons()

    test_framework = SafeIDSTestingFramework()

    # Handle Verification Test mode
    if args.test:
        print("[*] Verification mode enabled via --test flag.")
        time.sleep(1.0)
        test_framework.run_all_tests()
        if args.cli:
            stop_monitoring_daemons()
            return

    # Handle Headless CLI mode
    if args.cli:
        print("[+] Running in Headless CLI mode. Press Ctrl+C to terminate surveillance.")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            handle_shutdown_signal(None, None)

    # Default Mode: Launch Interactive CustomTkinter GUI Dashboard
    print("[+] Launching CustomTkinter Defensive Cyber Dashboard...")
    try:
        from dashboard import IDSDashboard
        app = IDSDashboard(testing_framework_ref=test_framework)
        app.start()
    except Exception as e:
        logging.error(f"GUI launch failed (Likely headless environment): {e}")
        print(f"\n[!] GUI could not be initialized: {e}")
        print("[*] Falling back to continuous background CLI surveillance mode. Press Ctrl+C to exit.")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            handle_shutdown_signal(None, None)

    stop_monitoring_daemons()


if __name__ == "__main__":
    main()
