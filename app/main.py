import argparse
from pathlib import Path

import pandas as pd

from app.parser import load_user_logs, get_log_summary
from app.analyzer import analyze_user_logs, build_alert_summary


def print_log_summary(summary):
    print("=" * 70)
    print("USER LOG MONITORING SYSTEM")
    print("=" * 70)
    print(f"Total Logs          : {summary['total_logs']}")
    print(f"Unique Users        : {summary['unique_users']}")
    print(f"Unique IP Addresses : {summary['unique_ip_addresses']}")
    print(f"Success Logs        : {summary['success_logs']}")
    print(f"Failed Logs         : {summary['failed_logs']}")
    print(f"First Event         : {summary['first_event']}")
    print(f"Last Event          : {summary['last_event']}")
    print("=" * 70)


def print_alert_summary(summary):
    print("ALERT SUMMARY")
    print("-" * 70)
    print(f"Overall Status : {summary['overall_status']}")
    print(f"Total Alerts   : {summary['total_alerts']}")
    print(f"Warning        : {summary['warning_count']}")
    print(f"Critical       : {summary['critical_count']}")
    print("=" * 70)


def print_alerts(alerts, limit):
    print("RECENT ALERTS")
    print("-" * 70)

    if not alerts:
        print("Tidak ada alert. Semua aktivitas dalam kondisi normal.")
        return

    for index, alert in enumerate(alerts[:limit], start=1):
        print(f"{index}. [{alert['severity']}] {alert['rule']}")
        print(f"   Time    : {alert['timestamp']}")
        print(f"   User    : {alert['username']}")
        print(f"   IP      : {alert['ip_address']}")
        print(f"   Device  : {alert['device']}")
        print(f"   Action  : {alert['action']}")
        print(f"   Module  : {alert['module']}")
        print(f"   Message : {alert['message']}")
        print("-" * 70)


def export_alerts(alerts, output_path):
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    df_alerts = pd.DataFrame(alerts)
    df_alerts.to_csv(output, index=False)

    print(f"Alert report berhasil disimpan ke: {output}")


def main():
    parser = argparse.ArgumentParser(
        description="User Log Monitoring System"
    )

    parser.add_argument(
        "--file",
        default="data/sample_user_logs.csv",
        help="Path file CSV log user"
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Jumlah alert yang ditampilkan"
    )

    parser.add_argument(
        "--export",
        default="logs/alert_report.csv",
        help="Path output report alert"
    )

    args = parser.parse_args()

    df = load_user_logs(args.file)

    log_summary = get_log_summary(df)
    alerts = analyze_user_logs(df)
    alert_summary = build_alert_summary(alerts)

    print_log_summary(log_summary)
    print_alert_summary(alert_summary)
    print_alerts(alerts, args.limit)

    export_alerts(alerts, args.export)


if __name__ == "__main__":
    main()
