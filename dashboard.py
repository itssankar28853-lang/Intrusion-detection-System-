"""
===============================================================================
Host-Based Intrusion Detection System (HIDS) - GUI Dashboard Module
===============================================================================
Description:
    Modern desktop GUI constructed with CustomTkinter and Matplotlib. Provides
    real-time threat surveillance screens, interactive security posture meters,
    live telemetry counters, embedded visual risk timeline charts, search/filtering
    for forensic audit logs, and one-click execution of the Safe Testing Framework.
===============================================================================
"""

import sys
import time
import logging
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime

try:
    import customtkinter as ctk
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    GUI_AVAILABLE = True
except ImportError:
    GUI_AVAILABLE = False

from modules.database_manager import db_manager
from modules.alert_engine import alert_engine
from modules.utils import calculate_security_score, get_incident_recommendations, setup_windows_autostart
from modules.reporter import reporter
from modules.integrity_monitor import integrity_monitor

# Set CustomTkinter Appearance
if GUI_AVAILABLE:
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")


class IDSDashboard:
    """Production-style interactive CustomTkinter dashboard."""
    
    def __init__(self, testing_framework_ref=None):
        if not GUI_AVAILABLE:
            raise ImportError("CustomTkinter or Matplotlib not installed. GUI cannot be launched.")
            
        self.test_framework = testing_framework_ref
        self.root = ctk.CTk()
        self.root.title("Windows Host-Based Intrusion Detection System (HIDS) - Defensive Cyber Console")
        self.root.geometry("1300x850")
        self.root.minsize(1100, 700)
        
        self.is_running = True
        self.alert_feed = [] # live incoming alerts
        
        # Subscribe to live alert callbacks
        alert_engine.subscribe_listener(self._on_live_alert_received)
        
        self._build_layout()
        self._start_ui_refresh_daemon()

    def _build_layout(self):
        """Constructs main sidebar and multi-tab workspace layout."""
        # Main Container
        self.main_container = ctk.CTkFrame(self.root, corner_radius=0)
        self.main_container.pack(fill=tk.BOTH, expand=True)

        # Left Sidebar Navigation & Health Panel
        self.sidebar = ctk.CTkFrame(self.main_container, width=260, corner_radius=0)
        self.sidebar.pack(side=tk.LEFT, fill=tk.Y)

        self.logo_label = ctk.CTkLabel(self.sidebar, text="🛡️ WINDOWS HIDS", font=ctk.CTkFont(size=22, weight="bold"))
        self.logo_label.pack(pady=20, padx=20)

        self.status_label = ctk.CTkLabel(self.sidebar, text="● ACTIVE DEFENSE", text_color="#2ecc71", font=ctk.CTkFont(size=14, weight="bold"))
        self.status_label.pack(pady=5)

        # System Health & Posture Box
        self.health_frame = ctk.CTkFrame(self.sidebar, corner_radius=10)
        self.health_frame.pack(pady=15, padx=15, fill=tk.X)
        
        ctk.CTkLabel(self.health_frame, text="Security Posture Meter", font=ctk.CTkFont(size=13, weight="bold")).pack(pady=5)
        self.score_label = ctk.CTkLabel(self.health_frame, text="100 / 100", font=ctk.CTkFont(size=24, weight="bold"), text_color="#2ecc71")
        self.score_label.pack(pady=5)
        self.score_status = ctk.CTkLabel(self.health_frame, text="Optimal Posture", font=ctk.CTkFont(size=11, slant="italic"))
        self.score_status.pack(pady=5)

        # Quick Actions Sidebar
        ctk.CTkLabel(self.sidebar, text="QUICK COMMANDS", font=ctk.CTkFont(size=12, weight="bold", underline=True)).pack(pady=10)
        
        ctk.CTkButton(self.sidebar, text="🔍 Run FIM Scan", command=self._trigger_fim_scan).pack(pady=6, padx=20, fill=tk.X)
        ctk.CTkButton(self.sidebar, text="📄 Daily PDF Report", command=self._generate_pdf_report).pack(pady=6, padx=20, fill=tk.X)
        ctk.CTkButton(self.sidebar, text="💾 Export CSV/JSON", command=self._export_data).pack(pady=6, padx=20, fill=tk.X)
        
        # Dark/Light Mode Toggle
        self.appearance_mode_menu = ctk.CTkOptionMenu(self.sidebar, values=["Dark", "Light"], command=self._change_appearance_mode)
        self.appearance_mode_menu.pack(side=tk.BOTTOM, pady=20, padx=20, fill=tk.X)
        ctk.CTkLabel(self.sidebar, text="Theme Appearance:").pack(side=tk.BOTTOM, pady=2)

        # Right Content Tab View
        self.tab_view = ctk.CTkTabview(self.main_container)
        self.tab_view.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=15, pady=15)

        self.tab_monitor = self.tab_view.add("📊 Real-Time Surveillance")
        self.tab_logs = self.tab_view.add("📜 Forensic Event Logs")
        self.tab_tests = self.tab_view.add("🧪 Safe IDS Test Suite")
        self.tab_remediation = self.tab_view.add("🛠️ Incident Response")

        self._populate_monitor_tab()
        self._populate_logs_tab()
        self._populate_tests_tab()
        self._populate_remediation_tab()

    # =========================================================================
    # TAB 1: REAL-TIME SURVEILLANCE & GRAPHS
    # =========================================================================
    def _populate_monitor_tab(self):
        """Builds threat counter cards and embedded Matplotlib live charts."""
        # Top Counter Cards Frame
        counter_frame = ctk.CTkFrame(self.tab_monitor, fg_color="transparent")
        counter_frame.pack(fill=tk.X, pady=10)

        self.card_total = self._create_counter_card(counter_frame, "Total Security Alerts", "0", "#3498db")
        self.card_crit = self._create_counter_card(counter_frame, "Critical Threats", "0", "#e74c3c")
        self.card_high = self._create_counter_card(counter_frame, "High Severity", "0", "#e67e22")
        self.card_events = self._create_counter_card(counter_frame, "Telemetry Events", "0", "#9b59b6")

        # Live Matplotlib Chart Canvas
        chart_frame = ctk.CTkFrame(self.tab_monitor, corner_radius=10)
        chart_frame.pack(fill=tk.BOTH, expand=True, pady=10)

        self.figure = Figure(figsize=(8, 4), dpi=100, facecolor="#2b2b2b")
        self.ax = self.figure.add_subplot(111)
        self.ax.set_facecolor="#2b2b2b"
        self._style_chart_axes()

        self.canvas = FigureCanvasTkAgg(self.figure, master=chart_frame)
        self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    def _create_counter_card(self, parent, title, val, color):
        """Creates a modern styled metric card widget."""
        card = ctk.CTkFrame(parent, corner_radius=10, border_width=2, border_color=color)
        card.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8)
        
        ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=12, weight="bold")).pack(pady=(10, 2))
        val_label = ctk.CTkLabel(card, text=val, font=ctk.CTkFont(size=26, weight="bold"), text_color=color)
        val_label.pack(pady=(0, 10))
        return val_label

    def _style_chart_axes(self):
        """Applies dark theme styling to Matplotlib chart plot area."""
        self.ax.clear()
        self.ax.set_title("Threat Severity Distribution & Risk Volume", color="white", fontsize=12)
        self.ax.tick_params(colors="white")
        for spine in self.ax.spines.values():
            spine.set_color("#555555")

    # =========================================================================
    # TAB 2: FORENSIC EVENT LOG VIEWER
    # =========================================================================
    def _populate_logs_tab(self):
        """Builds searchable and filterable alert / event table grid."""
        filter_frame = ctk.CTkFrame(self.tab_logs, fg_color="transparent")
        filter_frame.pack(fill=tk.X, pady=10)

        ctk.CTkLabel(filter_frame, text="Search Keyword:").pack(side=tk.LEFT, padx=(0, 5))
        self.search_entry = ctk.CTkEntry(filter_frame, width=250, placeholder_text="e.g. powershell, ransomware...")
        self.search_entry.pack(side=tk.LEFT, padx=5)

        ctk.CTkLabel(filter_frame, text="Filter Severity:").pack(side=tk.LEFT, padx=(15, 5))
        self.sev_filter = ctk.CTkOptionMenu(filter_frame, values=["All", "Critical", "High", "Medium", "Low"])
        self.sev_filter.pack(side=tk.LEFT, padx=5)

        ctk.CTkButton(filter_frame, text="Apply Filter", width=120, command=self._refresh_log_table).pack(side=tk.LEFT, padx=15)

        # Treeview Grid
        grid_frame = ctk.CTkFrame(self.tab_logs)
        grid_frame.pack(fill=tk.BOTH, expand=True, pady=10)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="#2b2b2b", foreground="white", fieldbackground="#2b2b2b", rowheight=28)
        style.configure("Treeview.Heading", background="#3a3d45", foreground="white", font=("Helvetica", 10, "bold"))
        style.map("Treeview", background=[("selected", "#1f538d")])

        cols = ("ID", "Timestamp", "Rule / Event", "Severity", "Details", "MITRE Tactic")
        self.tree = ttk.Treeview(grid_frame, columns=cols, show="headings")
        
        col_widths = [50, 150, 180, 90, 400, 150]
        for c, w in zip(cols, col_widths):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor=tk.W)

        yscroll = ttk.Scrollbar(grid_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.tree.bind("<<TreeviewSelect>>", self._on_log_row_selected)

    # =========================================================================
    # TAB 3: SAFE IDS TESTING FRAMEWORK
    # =========================================================================
    def _populate_tests_tab(self):
        """Builds interactive simulation triggers for Tests 1 to 10."""
        desc = ctk.CTkLabel(
            self.tab_tests,
            text="⚠️ Local Safe IDS Verification Suite: Executes controlled simulated attacks solely against localhost to validate detection rules.",
            text_color="#e67e22",
            font=ctk.CTkFont(size=13, weight="bold")
        )
        desc.pack(pady=10)

        grid = ctk.CTkFrame(self.tab_tests, fg_color="transparent")
        grid.pack(fill=tk.BOTH, expand=True, pady=10)

        tests = [
            ("Test 1: Mass File Creation (Ransomware Burst)", "mass_file_creation"),
            ("Test 2: Mass File Deletion (Data Destruction)", "mass_file_deletion"),
            ("Test 3: Unauthorized File Modification (FIM Tamper)", "unauthorized_file_mod"),
            ("Test 4: Suspicious PowerShell Command Launch", "suspicious_powershell"),
            ("Test 5: Suspicious Command Prompt Execution", "suspicious_cmd"),
            ("Test 6: Port Scan Indicator (localhost 127.0.0.1)", "port_scan_simulation"),
            ("Test 7: Multiple Failed Login Simulation (Brute Force)", "failed_login_simulation"),
            ("Test 8: Removable USB Insertion & Removal", "usb_simulation"),
            ("Test 9: Abnormal Hacker Tool Process Spawning", "abnormal_process_spawn"),
            ("Test 10: High Network Connection Burst", "network_burst_simulation")
        ]

        for idx, (label_text, method_name) in enumerate(tests):
            r = idx // 2
            c = idx % 2
            
            box = ctk.CTkFrame(grid, corner_radius=8, border_width=1, border_color="#555555")
            box.grid(row=r, column=c, padx=10, pady=10, sticky="nsew")
            grid.grid_columnconfigure(c, weight=1)
            
            ctk.CTkLabel(box, text=label_text, font=ctk.CTkFont(size=12, weight="bold")).pack(side=tk.LEFT, padx=15, pady=12)
            ctk.CTkButton(
                box,
                text="🚀 Fire Test",
                width=100,
                fg_color="#d35400",
                hover_color="#e67e22",
                command=lambda m=method_name: self._run_test_case(m)
            ).pack(side=tk.RIGHT, padx=15, pady=12)

        # Run All Button
        ctk.CTkButton(self.tab_tests, text="⚡ EXECUTE ALL 10 SAFE SIMULATIONS", height=45, font=ctk.CTkFont(size=14, weight="bold"), fg_color="#c0392b", hover_color="#e74c3c", command=self._run_all_tests).pack(fill=tk.X, pady=20, padx=20)

    # =========================================================================
    # TAB 4: INCIDENT RESPONSE RECOMMENDATIONS
    # =========================================================================
    def _populate_remediation_tab(self):
        """Displays actionable guidance playbook for selected threats."""
        header = ctk.CTkLabel(self.tab_remediation, text="Actionable Incident Response (IR) Playbooks", font=ctk.CTkFont(size=16, weight="bold"))
        header.pack(pady=10)

        sel_frame = ctk.CTkFrame(self.tab_remediation, fg_color="transparent")
        sel_frame.pack(fill=tk.X, pady=5)
        
        ctk.CTkLabel(sel_frame, text="Select Detected Threat Rule:").pack(side=tk.LEFT, padx=10)
        
        rules = ["Rapid File Creation", "Rapid File Deletion", "Unauthorized File Modification", "Suspicious PowerShell Activity", "Excessive Failed Logins", "Port Scan Indicators", "System Integrity Violation"]
        self.playbook_selector = ctk.CTkOptionMenu(sel_frame, values=rules, command=self._display_playbook)
        self.playbook_selector.pack(side=tk.LEFT, padx=10)

        self.playbook_textbox = ctk.CTkTextbox(self.tab_remediation, font=ctk.CTkFont(size=13))
        self.playbook_textbox.pack(fill=tk.BOTH, expand=True, padx=10, pady=15)
        self._display_playbook("Rapid File Creation")

    def _display_playbook(self, rule_name):
        """Loads playbook text into IR textbox."""
        steps = get_incident_recommendations(rule_name)
        self.playbook_textbox.delete("1.0", tk.END)
        self.playbook_textbox.insert(tk.END, f"=== Remediation Playbook: {rule_name} ===\n\n")
        for s in steps:
            self.playbook_textbox.insert(tk.END, f"{s}\n\n")

    # =========================================================================
    # EVENT HANDLERS & REFRESH DAEMONS
    # =========================================================================
    def _on_live_alert_received(self, alert: dict):
        """Callback invoked when AlertEngine fires an alert."""
        self.alert_feed.append(alert)
        # Schedule GUI update on main thread
        self.root.after(10, self._refresh_log_table)
        self.root.after(10, self._refresh_metrics_and_charts)

    def _start_ui_refresh_daemon(self):
        """Starts periodic GUI polling loop."""
        def loop():
            while self.is_running:
                try:
                    self.root.after(0, self._refresh_metrics_and_charts)
                except Exception:
                    break
                time.sleep(3.0)
        threading.Thread(target=loop, daemon=True).start()

    def _refresh_metrics_and_charts(self):
        """Updates counter labels, security posture meter, and Matplotlib bar plot."""
        stats = db_manager.get_stats()
        posture = calculate_security_score()

        self.card_total.configure(text=str(stats.get("total_alerts", 0)))
        self.card_crit.configure(text=str(stats.get("critical_alerts", 0)))
        self.card_high.configure(text=str(stats.get("high_alerts", 0)))
        self.card_events.configure(text=str(stats.get("total_events", 0)))

        self.score_label.configure(text=f"{posture['score']} / 100", text_color=posture["color"])
        self.score_status.configure(text=posture["status"])

        # Update Matplotlib Bar Plot
        self._style_chart_axes()
        categories = ["Critical", "High", "Total Events", "Suspicious Files"]
        values = [stats.get("critical_alerts", 0), stats.get("high_alerts", 0), stats.get("total_events", 0), stats.get("suspicious_file_changes", 0)]
        colors = ["#e74c3c", "#e67e22", "#3498db", "#9b59b6"]

        self.ax.bar(categories, values, color=colors, width=0.5)
        self.canvas.draw()

    def _refresh_log_table(self):
        """Reloads treeview rows matching current search/filter selection."""
        for r in self.tree.get_children():
            self.tree.delete(r)

        kw = self.search_entry.get().strip()
        sev = self.sev_filter.get()

        if kw:
            rows = db_manager.search_events(kw)
            for r in rows:
                self.tree.insert("", tk.END, values=(r[0], r[1][:19].replace("T", " "), r[2], "Event", r[4], "N/A"))
        else:
            alerts = db_manager.get_alerts(limit=100, severity_filter=sev)
            for a in alerts:
                self.tree.insert("", tk.END, values=(a[0], a[1][:19].replace("T", " "), a[2], a[3], a[4], a[5]))

    def _on_log_row_selected(self, event):
        """Displays full alert details in messagebox when row is clicked."""
        sel = self.tree.selection()
        if sel:
            item = self.tree.item(sel[0])
            vals = item["values"]
            messagebox.showinfo(f"Incident Record #{vals[0]}", f"Timestamp: {vals[1]}\nThreat Rule: {vals[2]}\nSeverity: {vals[3]}\nMITRE Tactic: {vals[5]}\n\nFull Details:\n{vals[4]}")

    # =========================================================================
    # COMMAND BUTTON HANDLERS
    # =========================================================================
    def _trigger_fim_scan(self):
        """Manually triggers background File Integrity scan."""
        threading.Thread(target=integrity_monitor.verify_all_targets, daemon=True).start()
        messagebox.showinfo("FIM Scan", "File Integrity verification scan initiated in background.")

    def _generate_pdf_report(self):
        """Generates executive PDF report."""
        p = reporter.generate_summary_pdf("Daily")
        if p:
            messagebox.showinfo("Report Generated", f"Executive PDF report saved successfully to:\n{p}")

    def _export_data(self):
        """Exports datasets to CSV."""
        files = reporter.export_all_data("CSV")
        messagebox.showinfo("Data Exported", f"Successfully exported {len(files)} CSV spreadsheet datasets to reports folder.")

    def _change_appearance_mode(self, new_mode: str):
        ctk.set_appearance_mode(new_mode.lower())

    def _run_test_case(self, method_name: str):
        """Triggers a single safe simulation test."""
        if self.test_framework and hasattr(self.test_framework, method_name):
            threading.Thread(target=getattr(self.test_framework, method_name), daemon=True).start()
            messagebox.showinfo("Simulation Fired", f"Executed safe simulation: {method_name}")

    def _run_all_tests(self):
        """Triggers all 10 safe simulation tests sequentially."""
        if self.test_framework:
            threading.Thread(target=self.test_framework.run_all_tests, daemon=True).start()
            messagebox.showinfo("Test Suite Fired", "Executing all 10 safe simulation tests in background.")

    def start(self):
        """Starts CustomTkinter GUI mainloop."""
        self._refresh_log_table()
        self._refresh_metrics_and_charts()
        self.root.mainloop()

    def close(self):
        self.is_running = False
        self.root.quit()
