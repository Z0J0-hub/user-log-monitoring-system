import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path
from datetime import datetime

from app.parser import load_user_logs, get_log_summary
from app.analyzer import analyze_user_logs, build_alert_summary


DEFAULT_LOG_FILE = "data/sample_user_logs.csv"
AUTO_REFRESH_INTERVAL_MS = 3000
CLOCK_REFRESH_INTERVAL_MS = 1000


class UserLogDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("User Log Monitoring Dashboard")

        self.root.geometry("1350x760")
        self.root.minsize(1100, 650)
        self.root.resizable(True, True)

        self.alerts = []
	self.last_file_signature = None

        self.setup_layout()
        self.update_clock()
        self.load_dashboard_data(force=True)
        self.start_auto_refresh()

    def setup_layout(self):
        main_container = tk.Frame(self.root)
        main_container.pack(fill="both", expand=True)

        title = tk.Label(
            main_container,
            text="User Log Monitoring System",
            font=("Arial", 22, "bold")
        )
        title.pack(pady=(12, 5))

        self.clock_label = tk.Label(
            main_container,
            text="Device Time: -",
            font=("Arial", 12, "bold"),
            fg="#333333"
        )
        self.clock_label.pack(pady=(0, 8))

        self.status_label = tk.Label(
            main_container,
            text="STATUS: LOADING",
            font=("Arial", 16, "bold"),
            bg="#333333",
            fg="white",
            padx=20,
            pady=10
        )
        self.status_label.pack(fill="x", padx=20, pady=5)

        summary_frame = tk.Frame(main_container)
        summary_frame.pack(fill="x", padx=20, pady=10)

        self.total_logs_label = self.create_summary_card(summary_frame, "Total Logs", "0", 0)
        self.users_label = self.create_summary_card(summary_frame, "Unique Users", "0", 1)
        self.warning_label = self.create_summary_card(summary_frame, "Warning", "0", 2)
        self.critical_label = self.create_summary_card(summary_frame, "Critical", "0", 3)

        self.last_refresh_label = tk.Label(
            main_container,
            text="Last Refresh: -",
            font=("Arial", 10),
            fg="gray"
        )
        self.last_refresh_label.pack(anchor="w", padx=25)

        table_container = tk.Frame(main_container)
        table_container.pack(fill="both", expand=True, padx=20, pady=10)

        columns = (
            "severity",
            "rule",
            "timestamp",
            "username",
            "ip_address",
            "device",
            "action",
            "module",
            "message"
        )

        self.alert_table = ttk.Treeview(
            table_container,
            columns=columns,
            show="headings",
            height=18
        )

        self.alert_table.heading("severity", text="Severity")
        self.alert_table.heading("rule", text="Rule")
        self.alert_table.heading("timestamp", text="Timestamp")
        self.alert_table.heading("username", text="Username")
        self.alert_table.heading("ip_address", text="IP Address")
        self.alert_table.heading("device", text="Device")
        self.alert_table.heading("action", text="Action")
        self.alert_table.heading("module", text="Module")
        self.alert_table.heading("message", text="Message")

        self.alert_table.column("severity", width=100, minwidth=90, anchor="center", stretch=False)
        self.alert_table.column("rule", width=230, minwidth=180, anchor="w", stretch=False)
        self.alert_table.column("timestamp", width=170, minwidth=160, anchor="w", stretch=False)
        self.alert_table.column("username", width=130, minwidth=100, anchor="w", stretch=False)
        self.alert_table.column("ip_address", width=140, minwidth=120, anchor="w", stretch=False)
        self.alert_table.column("device", width=160, minwidth=130, anchor="w", stretch=False)
        self.alert_table.column("action", width=170, minwidth=140, anchor="w", stretch=False)
        self.alert_table.column("module", width=170, minwidth=140, anchor="w", stretch=False)
        self.alert_table.column("message", width=520, minwidth=400, anchor="w", stretch=True)

        y_scrollbar = ttk.Scrollbar(
            table_container,
            orient="vertical",
            command=self.alert_table.yview
        )

        x_scrollbar = ttk.Scrollbar(
            table_container,
            orient="horizontal",
            command=self.alert_table.xview
        )

        self.alert_table.configure(
            yscrollcommand=y_scrollbar.set,
            xscrollcommand=x_scrollbar.set
        )

        self.alert_table.grid(row=0, column=0, sticky="nsew")
        y_scrollbar.grid(row=0, column=1, sticky="ns")
        x_scrollbar.grid(row=1, column=0, sticky="ew")

        table_container.rowconfigure(0, weight=1)
        table_container.columnconfigure(0, weight=1)

        self.alert_table.bind("<Double-1>", self.show_alert_detail)

        button_frame = tk.Frame(main_container)
        button_frame.pack(fill="x", padx=20, pady=8)

        refresh_button = tk.Button(
            button_frame,
            text="Manual Refresh",
            command=self.load_dashboard_data,
            font=("Arial", 11, "bold")
        )
        refresh_button.pack(side="left")

        detail_label = tk.Label(
            button_frame,
            text="Auto-refresh aktif setiap 3 detik. Double click baris alert untuk melihat detail.",
            font=("Arial", 10),
            fg="gray"
        )
        detail_label.pack(side="left", padx=15)

        footer = tk.Label(
            main_container,
            text="Real-time dashboard membaca data CSV log user dan menampilkan alert WARNING / CRITICAL.",
            font=("Arial", 9),
            fg="gray"
        )
        footer.pack(pady=5)

    def create_summary_card(self, parent, title, value, column):
        frame = tk.Frame(parent, relief="ridge", borderwidth=2, padx=15, pady=10)
        frame.grid(row=0, column=column, padx=8, sticky="nsew")

        parent.columnconfigure(column, weight=1)

        title_label = tk.Label(frame, text=title, font=("Arial", 11))
        title_label.pack()

        value_label = tk.Label(frame, text=value, font=("Arial", 20, "bold"))
        value_label.pack()

        return value_label

    def update_clock(self):
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        self.clock_label.config(
            text=f"Device Time: {current_time}"
        )

        self.root.after(CLOCK_REFRESH_INTERVAL_MS, self.update_clock)

    def start_auto_refresh(self):
        self.load_dashboard_data(force=False)
        self.root.after(AUTO_REFRESH_INTERVAL_MS = 5000, self.start_auto_refresh)

    def load_dashboard_data(self, force=False):
    try:
        log_path = Path(DEFAULT_LOG_FILE)

        if not log_path.exists():
            self.status_label.config(
                text="STATUS: LOG FILE NOT FOUND",
                bg="#ff6d00",
                fg="white"
            )
            self.last_refresh_label.config(
                text=f"Last Check: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | File log tidak ditemukan"
            )
            return

        file_stat = log_path.stat()
        current_file_signature = (
            file_stat.st_mtime_ns,
            file_stat.st_size
        )

        if not force and self.last_file_signature == current_file_signature:
            self.last_refresh_label.config(
                text=f"Last Check: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Tidak ada perubahan log"
            )
            return

        self.last_file_signature = current_file_signature

        df = load_user_logs(DEFAULT_LOG_FILE)
        log_summary = get_log_summary(df)
        self.alerts = analyze_user_logs(df)
        alert_summary = build_alert_summary(self.alerts)

        self.total_logs_label.config(text=str(log_summary["total_logs"]))
        self.users_label.config(text=str(log_summary["unique_users"]))
        self.warning_label.config(text=str(alert_summary["warning_count"]))
        self.critical_label.config(text=str(alert_summary["critical_count"]))

        current_refresh_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.last_refresh_label.config(
            text=f"Last Auto Refresh: {current_refresh_time} | Log file updated"
        )

        overall_status = alert_summary["overall_status"]

        if overall_status == "CRITICAL":
            self.status_label.config(
                text="STATUS: CRITICAL",
                bg="#b00020",
                fg="white"
            )
        elif overall_status == "WARNING":
            self.status_label.config(
                text="STATUS: WARNING",
                bg="#ff9800",
                fg="black"
            )
        else:
            self.status_label.config(
                text="STATUS: NORMAL",
                bg="#00a152",
                fg="white"
            )

        for item in self.alert_table.get_children():
            self.alert_table.delete(item)

        for index, alert in enumerate(self.alerts):
            self.alert_table.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    alert.get("severity", ""),
                    alert.get("rule", ""),
                    alert.get("timestamp", ""),
                    alert.get("username", ""),
                    alert.get("ip_address", ""),
                    alert.get("device", ""),
                    alert.get("action", ""),
                    alert.get("module", ""),
                    alert.get("message", ""),
                )
            )

    except Exception as error:
        self.status_label.config(
            text="STATUS: ERROR",
            bg="#ff6d00",
            fg="white"
        )
        self.last_refresh_label.config(
            text=f"Last Error: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | {error}"
        )

    def show_alert_detail(self, event):
        selected_item = self.alert_table.focus()

        if selected_item == "":
            return

        try:
            alert = self.alerts[int(selected_item)]
        except (ValueError, IndexError):
            return

        detail_message = (
            f"Severity : {alert.get('severity', '')}\n"
            f"Rule     : {alert.get('rule', '')}\n"
            f"Time     : {alert.get('timestamp', '')}\n"
            f"User     : {alert.get('username', '')}\n"
            f"IP       : {alert.get('ip_address', '')}\n"
            f"Device   : {alert.get('device', '')}\n"
            f"Action   : {alert.get('action', '')}\n"
            f"Module   : {alert.get('module', '')}\n"
            f"Total    : {alert.get('total_event', '')}\n\n"
            f"Message:\n{alert.get('message', '')}"
        )

        messagebox.showinfo("Alert Detail", detail_message)


def main():
    root = tk.Tk()
    UserLogDashboard(root)
    root.mainloop()


if __name__ == "__main__":
    main()
