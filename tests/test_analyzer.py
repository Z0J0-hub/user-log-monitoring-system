import pandas as pd

from app.analyzer import analyze_user_logs, build_alert_summary


def test_failed_login_warning():
    data = []

    for index in range(5):
        data.append({
            "timestamp": pd.Timestamp("2026-06-24 08:00:00"),
            "username": "staff01",
            "full_name": "Staff 01",
            "role": "staff",
            "action": "login",
            "ip_address": "192.168.10.21",
            "device": "PC-STAFF-01",
            "status": "failed",
            "module": "auth",
            "description": "Password salah",
        })

    df = pd.DataFrame(data)
    alerts = analyze_user_logs(df)

    assert any(
        alert["rule"] == "FAILED_LOGIN_BY_USER"
        and alert["severity"] == "WARNING"
        for alert in alerts
    )


def test_delete_user_is_critical():
    df = pd.DataFrame([
        {
            "timestamp": pd.Timestamp("2026-06-24 20:00:00"),
            "username": "admin01",
            "full_name": "Admin",
            "role": "administrator",
            "action": "delete_user",
            "ip_address": "192.168.10.11",
            "device": "PC-ADMIN-01",
            "status": "success",
            "module": "user_management",
            "description": "Menghapus akun user",
        }
    ])

    alerts = analyze_user_logs(df)

    assert any(
        alert["rule"] == "CRITICAL_ACTION"
        and alert["severity"] == "CRITICAL"
        for alert in alerts
    )


def test_external_ip_failed_login_is_critical():
    data = []

    for index in range(5):
        data.append({
            "timestamp": pd.Timestamp("2026-06-24 18:00:00"),
            "username": "unknown",
            "full_name": "Unknown",
            "role": "unknown",
            "action": "login",
            "ip_address": "203.10.55.91",
            "device": "UNKNOWN-DEVICE",
            "status": "failed",
            "module": "auth",
            "description": "Percobaan login dari IP luar",
        })

    df = pd.DataFrame(data)
    alerts = analyze_user_logs(df)

    assert any(
        alert["rule"] == "FAILED_LOGIN_BY_IP"
        and alert["severity"] == "CRITICAL"
        for alert in alerts
    )


def test_alert_summary_status_critical():
    alerts = [
        {
            "severity": "CRITICAL",
            "rule": "CRITICAL_ACTION",
        },
        {
            "severity": "WARNING",
            "rule": "SENSITIVE_ACTION",
        },
    ]

    summary = build_alert_summary(alerts)

    assert summary["overall_status"] == "CRITICAL"
    assert summary["critical_count"] == 1
    assert summary["warning_count"] == 1
