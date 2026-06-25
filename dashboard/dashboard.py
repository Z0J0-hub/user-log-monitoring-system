import tkinter as tk
from tkinter import ttk, messagebox
from pathlib import Path
from datetime import datetime

from app.parser import load_user_logs, get_log_summary
from app.analyzer import analyze_user_logs, build_alert_summary
from app.system_monitor import read_system_metrics, analyze_system_metrics


DEFAULT_LOG_FILE = "data/sample_user_logs.csv"

AUTO_REFRESH_INTERVAL_MS = 5000
CLOCK_REFRESH_INTERVAL_MS = 1000


class UserLogDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("User Log and Device Monitoring Dashboard")

        self.root.geometry("1500x900")
        self.root.minsize(1200, 750)
        self.root.resizable(True, True)

        self.alerts = []
        self.displayed_alerts = []
        self.last_file_signature = None

        self.search_username_var = tk.StringVar()
        self.severity_var = tk.StringVar(value="All")
        self.category_var = tk.StringVar(value="All")
        self.action_var = tk.StringVar()
        self.ip_var = tk.StringVar()
        self.start_date_var = tk.StringVar()
        self.end_date_var = tk.StringVar()
        self.limit_var = tk.StringVar(value="100")

        self.setup_layout()
        self.bind_filter_events()
        self.update_clock()
        self.load_dashboard_data(force=True)
        self.auto_refresh_dashboard()

    def setup_layout(self):
        main_container = tk.Frame(self.root)
        main_container.pack(fill="both", expand=True)

        title = tk.Label(
            main_container,
            text="User Log and Device Monitoring System",
            font=("Arial", 22, "bold")
        )
        title.pack(pady=(10, 4))

        self.clock_label = tk.Label(
            main_container,
            text="Device Time: -",
            font=("Arial", 12, "bold"),
            fg="#333333"
        )
        self.clock_label.pack(pady=(0, 6))

        self.status_label = tk.Label(
            main_container,
            text="STATUS: LOADING",
            font=("Arial", 16, "bold"),
            bg="#333333",
            fg="white",
            padx=20,
            pady=8
        )
        self.status_label.pack(fill="x", padx=20, pady=4)

        device_frame = tk.LabelFrame(
            main_container,
            text="User Device Monitoring",
            font=("Arial", 10, "bold"),
            padx=10,
            pady=8
        )
        device_frame.pack(fill="x", padx=20, pady=8)

        self.hostname_label = tk.Label(
            device_frame,
            text="Device: -",
            font=("Arial", 10, "bold")
        )
        self.hostname_label.grid(row=0, column=0, columnspan=4, sticky="w", padx=5, pady=(0, 5))

        self.cpu_card = self.create_metric_card(device_frame, "CPU Usage", "0%", 1, 0)
        self.ram_card = self.create_metric_card(device_frame, "RAM Usage", "0%", 1, 1)
        self.partition_card = self.create_metric_card(device_frame, "User Partition", "0%", 1, 2)

        self.device_warning_label = tk.Label(
            device_frame,
            text="Device Status: -",
            font=("Arial", 10),
            fg="gray",
            justify="left"
        )
        self.device_warning_label.grid(row=1, column=3, sticky="nsew", padx=10)

        for column in range(4):
            device_frame.columnconfigure(column, weight=1)

        summary_frame = tk.Frame(main_container)
        summary_frame.pack(fill="x", padx=20, pady=6)

        self.total_logs_label = self.create_summary_card(summary_frame, "Total Logs", "0", 0)
        self.users_label = self.create_summary_card(summary_frame, "Unique Users", "0", 1)
        self.warning_label = self.create_summary_card(summary_frame, "Log Warning", "0", 2)
        self.critical_label = self.create_summary_card(summary_frame, "Log Critical", "0", 3)
        self.displayed_label = self.create_summary_card(summary_frame, "Displayed", "0", 4)

        self.last_refresh_label = tk.Label(
            main_container,
            text="Last Auto Refresh: -",
            font=("Arial", 10),
            fg="gray"
        )
        self.last_refresh_label.pack(anchor="w", padx=25)

        filter_frame = tk.LabelFrame(
            main_container,
            text="Filter Alert",
            font=("Arial", 10, "bold"),
            padx=10,
            pady=8
        )
        filter_frame.pack(fill="x", padx=20, pady=(8, 5))

        tk.Label(filter_frame, text="Username").grid(row=0, column=0, sticky="w", padx=5)
        tk.Entry(filter_frame, textvariable=self.search_username_var, width=18).grid(row=1, column=0, padx=5, pady=3)

        tk.Label(filter_frame, text="Severity").grid(row=0, column=1, sticky="w", padx=5)
        ttk.Combobox(
            filter_frame,
            textvariable=self.severity_var,
            values=["All", "WARNING", "CRITICAL"],
            width=14,
            state="readonly"
        ).grid(row=1, column=1, padx=5, pady=3)

        tk.Label(filter_frame, text="Category").grid(row=0, column=2, sticky="w", padx=5)
        ttk.Combobox(
            filter_frame,
            textvariable=self.category_var,
            values=[
                "All",
                "Failed Login",
                "External IP",
                "Sensitive Action",
                "After Work Hour"
            ],
            width=20,
            state="readonly"
        ).grid(row=1, column=2, padx=5, pady=3)

        tk.Label(filter_frame, text="Action").grid(row=0, column=3, sticky="w", padx=5)
        tk.Entry(filter_frame, textvariable=self.action_var, width=18).grid(row=1, column=3, padx=5, pady=3)

        tk.Label(filter_frame, text="IP Address").grid(row=0, column=4, sticky="w", padx=5)
        tk.Entry(filter_frame, textvariable=self.ip_var, width=18).grid(row=1, column=4, padx=5, pady=3)

        tk.Label(filter_frame, text="Start Date").grid(row=0, column=5, sticky="w", padx=5)
        tk.Entry(filter_frame, textvariable=self.start_date_var, width=14).grid(row=1, column=5, padx=5, pady=3)

        tk.Label(filter_frame, text="End Date").grid(row=0, column=6, sticky="w", padx=5)
        tk.Entry(filter_frame, textvariable=self.end_date_var, width=14).grid(row=1, column=6, padx=5, pady=3)

        tk.Label(filter_frame, text="Limit").grid(row=0, column=7, sticky="w", padx=5)
        ttk.Combobox(
            filter_frame,
            textvariable=self.limit_var,
            values=["50", "100", "200", "500", "All"],
            width=10,
            state="readonly"
        ).grid(row=1, column=7, padx=5, pady=3)

        clear_button = tk.Button(
            filter_frame,
            text="Clear Filter",
            command=self.clear_filters,
            font=("Arial", 9, "bold")
        )
        clear_button.grid(row=1, column=8, padx=10, pady=3)

        date_hint = tk.Label(
            filter_frame,
            text="Format tanggal: YYYY-MM-DD",
            font=("Arial", 8),
            fg="gray"
        )
        date_hint.grid(row=2, column=0, columnspan=4, sticky="w", padx=5, pady=(3, 0))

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

        for column in columns:
            self.alert_table.heading(column, text=column.replace("_", " ").title())

        self.alert_table.column("severity", width=100, minwidth=90, anchor="center", stretch=False)
        self.alert_table.column("rule", width=230, minwidth=180, anchor="w", stretch=False)
        self.alert_table.column("timestamp", width=170, minwidth=160, anchor="w", stretch=False)
        self.alert_table.column("username", width=130, minwidth=100, anchor="w", stretch=False)
        self.alert_table.column("ip_address", width=140, minwidth=120, anchor="w", stretch=False)
        self.alert_table.column("device", width=160, minwidth=130, anchor="w", stretch=False)
        self.alert_table.column("action", width=170, minwidth=140, anchor="w", stretch=False)
        self.alert_table.column("module", width=170, minwidth=140, anchor="w", stretch=False)
        self.alert_table.column("message", width=560, minwidth=420, anchor="w", stretch=True)

        self.alert_table.tag_configure("critical", background="#ffcccc")
        self.alert_table.tag_configure("warning", background="#fff3cd")

        y_scrollbar = ttk.Scrollbar(table_container, orient="vertical", command=self.alert_table.yview)
        x_scrollbar = ttk.Scrollbar(table_container, orient="horizontal", command=self.alert_table.xview)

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

        footer = tk.Label(
            main_container,
            text="Auto-refresh aktif setiap 5 detik. Log CSV hanya reload jika file berubah. Device monitoring membaca CPU, RAM, dan partisi user.",
            font=("Arial", 9),
            fg="gray"
        )
        footer.pack(pady=5)

    def create_metric_card(self, parent, title, value, row, column):
        frame = tk.Frame(parent, relief="ridge", borderwidth=2, padx=12, pady=8)
        frame.grid(row=row, column=column, padx=8, sticky="nsew")

        title_label = tk.Label(frame, text=title, font=("Arial", 10, "bold"))
        title_label.pack()

        value_label = tk.Label(frame, text=value, font=("Arial", 18, "bold"))
        value_label.pack(pady=5)

        progress = ttk.Progressbar(
            frame,
            orient="horizontal",
            mode="determinate",
            maximum=100,
            length=220
        )
        progress.pack(fill="x")

        return {
            "frame": frame,
            "value": value_label,
            "progress": progress
        }

    def create_summary_card(self, parent, title, value, column):
        frame = tk.Frame(parent, relief="ridge", borderwidth=2, padx=15, pady=10)
        frame.grid(row=0, column=column, padx=8, sticky="nsew")

        parent.columnconfigure(column, weight=1)

        tk.Label(frame, text=title, font=("Arial", 11)).pack()
        value_label = tk.Label(frame, text=value, font=("Arial", 20, "bold"))
        value_label.pack()

        return value_label

    def bind_filter_events(self):
        filter_variables = [
            self.search_username_var,
            self.severity_var,
            self.category_var,
            self.action_var,
            self.ip_var,
            self.start_date_var,
            self.end_date_var,
            self.limit_var,
        ]

        for variable in filter_variables:
            variable.trace_add("write", self.on_filter_change)

    def on_filter_change(self, *args):
        self.apply_filters_to_table()

    def clear_filters(self):
        self.search_username_var.set("")
        self.severity_var.set("All")
        self.category_var.set("All")
        self.action_var.set("")
        self.ip_var.set("")
        self.start_date_var.set("")
        self.end_date_var.set("")
        self.limit_var.set("100")

    def update_clock(self):
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.clock_label.config(text=f"Device Time: {current_time}")
        self.root.after(CLOCK_REFRESH_INTERVAL_MS, self.update_clock)

    def auto_refresh_dashboard(self):
        self.update_device_metrics()
        self.load_dashboard_data(force=False)
        self.root.after(AUTO_REFRESH_INTERVAL_MS, self.auto_refresh_dashboard)

    def update_device_metrics(self):
        try:
            metrics = read_system_metrics()
            result = analyze_system_metrics(metrics)

            self.hostname_label.config(
                text=(
                    f"Device: {metrics['hostname']} | OS: {metrics['platform']} | "
                    f"Partition: {metrics['partition_path']}"
                )
            )

            self.update_metric_card(self.cpu_card, metrics["cpu_percent"], 85.0)
            self.update_metric_card(self.ram_card, metrics["ram_percent"], 85.0)
            self.update_metric_card(self.partition_card, metrics["partition_percent"], 90.0)

            if result["status"] == "WARNING":
                messages = [alert["message"] for alert in result["alerts"]]
                self.device_warning_label.config(
                    text="Device Status: WARNING\n" + "\n".join(messages),
                    fg="#b00020"
                )
            else:
                self.device_warning_label.config(
                    text="Device Status: NORMAL\nCPU, RAM, dan partisi masih dalam batas aman.",
                    fg="#00a152"
                )

        except Exception as error:
            self.device_warning_label.config(
                text=f"Device Status: ERROR\n{error}",
                fg="#ff6d00"
            )

    def update_metric_card(self, card, value, threshold):
        card["value"].config(text=f"{value}%")
        card["progress"]["value"] = value

        if value >= threshold:
            card["value"].config(fg="#b00020")
        else:
            card["value"].config(fg="#00a152")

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
                    text="LOG STATUS: CRITICAL",
                    bg="#b00020",
                    fg="white"
                )
            elif overall_status == "WARNING":
                self.status_label.config(
                    text="LOG STATUS: WARNING",
                    bg="#ff9800",
                    fg="black"
                )
            else:
                self.status_label.config(
                    text="LOG STATUS: NORMAL",
                    bg="#00a152",
                    fg="white"
                )

            self.apply_filters_to_table()

        except Exception as error:
            self.status_label.config(
                text="STATUS: ERROR",
                bg="#ff6d00",
                fg="white"
            )
            self.last_refresh_label.config(
                text=f"Last Error: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | {error}"
            )

    def parse_alert_datetime(self, alert):
        try:
            return datetime.fromisoformat(str(alert.get("timestamp", "")))
        except ValueError:
            return datetime.min

    def parse_filter_date(self, date_text):
        date_text = date_text.strip()

        if date_text == "":
            return None

        try:
            return datetime.strptime(date_text, "%Y-%m-%d").date()
        except ValueError:
            raise ValueError("Format tanggal harus YYYY-MM-DD")

    def match_category(self, alert, category):
        rule = alert.get("rule", "")

        if category == "All":
            return True

        if category == "Failed Login":
            return rule in ["FAILED_LOGIN_BY_USER", "FAILED_LOGIN_BY_IP"]

        if category == "External IP":
            return rule == "EXTERNAL_IP_ACTIVITY"

        if category == "Sensitive Action":
            return rule in ["SENSITIVE_ACTION", "CRITICAL_ACTION"]

        if category == "After Work Hour":
            return rule == "AFTER_WORK_HOUR_ACTIVITY"

        return True

    def get_filtered_alerts(self):
        username_keyword = self.search_username_var.get().strip().lower()
        severity_filter = self.severity_var.get()
        category_filter = self.category_var.get()
        action_keyword = self.action_var.get().strip().lower()
        ip_keyword = self.ip_var.get().strip().lower()

        start_date = self.parse_filter_date(self.start_date_var.get())
        end_date = self.parse_filter_date(self.end_date_var.get())

        filtered_alerts = []

        for alert in self.alerts:
            username = str(alert.get("username", "")).lower()
            severity = str(alert.get("severity", ""))
            action = str(alert.get("action", "")).lower()
            ip_address = str(alert.get("ip_address", "")).lower()

            alert_datetime = self.parse_alert_datetime(alert)
            alert_date = alert_datetime.date()

            if username_keyword and username_keyword not in username:
                continue

            if severity_filter != "All" and severity != severity_filter:
                continue

            if not self.match_category(alert, category_filter):
                continue

            if action_keyword and action_keyword not in action:
                continue

            if ip_keyword and ip_keyword not in ip_address:
                continue

            if start_date and alert_date < start_date:
                continue

            if end_date and alert_date > end_date:
                continue

            filtered_alerts.append(alert)

        filtered_alerts = sorted(
            filtered_alerts,
            key=self.parse_alert_datetime,
            reverse=True
        )

        limit_value = self.limit_var.get()

        if limit_value != "All":
            try:
                limit = int(limit_value)
                filtered_alerts = filtered_alerts[:limit]
            except ValueError:
                filtered_alerts = filtered_alerts[:100]

        return filtered_alerts

    def apply_filters_to_table(self):
        try:
            self.displayed_alerts = self.get_filtered_alerts()
        except ValueError as error:
            self.last_refresh_label.config(text=f"Filter Error: {error}")
            return

        for item in self.alert_table.get_children():
            self.alert_table.delete(item)

        for index, alert in enumerate(self.displayed_alerts):
            severity = alert.get("severity", "")
            tag = ""

            if severity == "CRITICAL":
                tag = "critical"
            elif severity == "WARNING":
                tag = "warning"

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
                ),
                tags=(tag,)
            )

        self.displayed_label.config(text=str(len(self.displayed_alerts)))

    def show_alert_detail(self, event):
        selected_item = self.alert_table.focus()

        if selected_item == "":
            return

        try:
            alert = self.displayed_alerts[int(selected_item)]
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
