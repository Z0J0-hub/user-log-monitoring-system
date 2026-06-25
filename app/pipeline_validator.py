import argparse
from pathlib import Path
import sys

import pandas as pd

from app.parser import load_user_logs
from app.analyzer import analyze_user_logs


def validate_csv(csv_path):
    try:
        df = load_user_logs(csv_path)
    except Exception as error:
        print(f"[FAILED] CSV tidak bisa dibaca: {error}")
        return False, None

    if df.empty:
        print("[FAILED] CSV berhasil dibaca, tetapi data kosong.")
        return False, None

    if df["timestamp"].isna().sum() > 0:
        print("[FAILED] Terdapat timestamp yang gagal diparsing.")
        return False, None

    print("[OK] CSV berhasil dibaca.")
    print(f"[OK] Total log: {len(df)}")
    print("[OK] Timestamp valid.")

    return True, df


def validate_alerts(df):
    alerts = analyze_user_logs(df)

    if len(alerts) == 0:
        print("[FAILED] Analyzer tidak menghasilkan alert.")
        return False, alerts

    print(f"[OK] Analyzer menghasilkan {len(alerts)} alert.")

    warning_count = len([
        alert for alert in alerts
        if alert.get("severity") == "WARNING"
    ])

    critical_count = len([
        alert for alert in alerts
        if alert.get("severity") == "CRITICAL"
    ])

    print(f"[OK] WARNING alert : {warning_count}")
    print(f"[OK] CRITICAL alert: {critical_count}")

    return True, alerts


def validate_report(report_path):
    path = Path(report_path)

    if not path.exists():
        print(f"[FAILED] File report tidak ditemukan: {report_path}")
        return False

    if path.stat().st_size == 0:
        print(f"[FAILED] File report kosong: {report_path}")
        return False

    try:
        report_df = pd.read_csv(path)
    except Exception as error:
        print(f"[FAILED] File report tidak bisa dibaca: {error}")
        return False

    if report_df.empty:
        print("[FAILED] alert_report.csv kosong.")
        return False

    required_columns = [
        "severity",
        "rule",
        "timestamp",
        "username",
        "ip_address",
        "action",
        "message",
    ]

    missing_columns = [
        column for column in required_columns
        if column not in report_df.columns
    ]

    if missing_columns:
        print(f"[FAILED] Kolom report tidak lengkap: {missing_columns}")
        return False

    print("[OK] alert_report.csv berhasil dibuat.")
    print(f"[OK] Total baris report: {len(report_df)}")

    return True


def main():
    parser = argparse.ArgumentParser(
        description="Pipeline validator for User Log Monitoring System"
    )

    parser.add_argument(
        "--csv",
        default="data/sample_user_logs.csv",
        help="Path file CSV log"
    )

    parser.add_argument(
        "--report",
        default="logs/alert_report.csv",
        help="Path file report alert"
    )

    args = parser.parse_args()

    csv_ok, df = validate_csv(args.csv)

    if not csv_ok:
        sys.exit(1)

    alerts_ok, alerts = validate_alerts(df)

    if not alerts_ok:
        sys.exit(1)

    report_ok = validate_report(args.report)

    if not report_ok:
        sys.exit(1)

    print("[SUCCESS] Semua validasi pipeline berhasil.")


if __name__ == "__main__":
    main()
