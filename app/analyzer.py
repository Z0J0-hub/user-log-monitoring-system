import ipaddress


FAILED_LOGIN_WARNING_THRESHOLD = 5
FAILED_LOGIN_CRITICAL_THRESHOLD = 10

WORK_HOUR_START = 8
WORK_HOUR_END = 17


WARNING_ACTIONS = {
    "delete_file": "User melakukan penghapusan file.",
    "change_role": "User melakukan perubahan role.",
    "export_report": "User melakukan export laporan.",
}


CRITICAL_ACTIONS = {
    "delete_user": "User melakukan penghapusan akun.",
    "export_large_data": "User melakukan export data dalam jumlah besar.",
}


def is_external_ip(ip_address):
    try:
        ip = ipaddress.ip_address(ip_address)
        return not ip.is_private
    except ValueError:
        return True


def create_alert(
    severity,
    rule,
    timestamp,
    username,
    ip_address,
    device,
    action,
    module,
    message,
    total_event=None,
):
    return {
        "severity": severity,
        "rule": rule,
        "timestamp": str(timestamp),
        "username": username,
        "ip_address": ip_address,
        "device": device,
        "action": action,
        "module": module,
        "message": message,
        "total_event": total_event,
    }


def detect_failed_login_by_user(df):
    alerts = []

    failed_login_df = df[
        (df["action"] == "login") &
        (df["status"] == "failed")
    ]

    grouped = failed_login_df.groupby("username")

    for username, user_logs in grouped:
        total_failed = len(user_logs)

        if total_failed >= FAILED_LOGIN_WARNING_THRESHOLD:
            last_event = user_logs.iloc[-1]

            if total_failed >= FAILED_LOGIN_CRITICAL_THRESHOLD:
                severity = "CRITICAL"
            else:
                severity = "WARNING"

            alerts.append(
                create_alert(
                    severity=severity,
                    rule="FAILED_LOGIN_BY_USER",
                    timestamp=last_event["timestamp"],
                    username=username,
                    ip_address=last_event["ip_address"],
                    device=last_event["device"],
                    action="login",
                    module="auth",
                    message=(
                        f"User {username} mengalami {total_failed} kali gagal login. "
                        "Aktivitas ini dapat mengindikasikan percobaan login tidak normal."
                    ),
                    total_event=total_failed,
                )
            )

    return alerts


def detect_failed_login_by_ip(df):
    alerts = []

    failed_login_df = df[
        (df["action"] == "login") &
        (df["status"] == "failed")
    ]

    grouped = failed_login_df.groupby("ip_address")

    for ip_address, ip_logs in grouped:
        total_failed = len(ip_logs)

        if total_failed >= FAILED_LOGIN_WARNING_THRESHOLD:
            last_event = ip_logs.iloc[-1]

            if total_failed >= FAILED_LOGIN_CRITICAL_THRESHOLD or is_external_ip(ip_address):
                severity = "CRITICAL"
            else:
                severity = "WARNING"

            alerts.append(
                create_alert(
                    severity=severity,
                    rule="FAILED_LOGIN_BY_IP",
                    timestamp=last_event["timestamp"],
                    username=last_event["username"],
                    ip_address=ip_address,
                    device=last_event["device"],
                    action="login",
                    module="auth",
                    message=(
                        f"IP {ip_address} mengalami {total_failed} kali gagal login. "
                        "Aktivitas ini dapat mengindikasikan brute force atau akses tidak sah."
                    ),
                    total_event=total_failed,
                )
            )

    return alerts


def detect_sensitive_actions(df):
    alerts = []

    for _, row in df.iterrows():
        action = row["action"]

        if action in CRITICAL_ACTIONS:
            alerts.append(
                create_alert(
                    severity="CRITICAL",
                    rule="CRITICAL_ACTION",
                    timestamp=row["timestamp"],
                    username=row["username"],
                    ip_address=row["ip_address"],
                    device=row["device"],
                    action=action,
                    module=row["module"],
                    message=CRITICAL_ACTIONS[action],
                    total_event=1,
                )
            )

        elif action in WARNING_ACTIONS:
            alerts.append(
                create_alert(
                    severity="WARNING",
                    rule="SENSITIVE_ACTION",
                    timestamp=row["timestamp"],
                    username=row["username"],
                    ip_address=row["ip_address"],
                    device=row["device"],
                    action=action,
                    module=row["module"],
                    message=WARNING_ACTIONS[action],
                    total_event=1,
                )
            )

    return alerts


def detect_after_work_hour_activity(df):
    alerts = []

    success_activity_df = df[df["status"] == "success"]

    for _, row in success_activity_df.iterrows():
        event_hour = row["timestamp"].hour

        if event_hour < WORK_HOUR_START or event_hour >= WORK_HOUR_END:
            alerts.append(
                create_alert(
                    severity="WARNING",
                    rule="AFTER_WORK_HOUR_ACTIVITY",
                    timestamp=row["timestamp"],
                    username=row["username"],
                    ip_address=row["ip_address"],
                    device=row["device"],
                    action=row["action"],
                    module=row["module"],
                    message=(
                        f"User {row['username']} melakukan aktivitas "
                        f"{row['action']} di luar jam kerja."
                    ),
                    total_event=1,
                )
            )

    return alerts


def detect_external_ip_activity(df):
    alerts = []

    external_df = df[df["ip_address"].apply(is_external_ip)]

    if external_df.empty:
        return alerts

    grouped = external_df.groupby("ip_address")

    for ip_address, ip_logs in grouped:
        last_event = ip_logs.iloc[-1]
        failed_count = len(ip_logs[ip_logs["status"] == "failed"])

        if failed_count >= FAILED_LOGIN_WARNING_THRESHOLD:
            severity = "CRITICAL"
            message = (
                f"IP eksternal {ip_address} melakukan {failed_count} kali gagal login. "
                "Aktivitas ini sangat mencurigakan dan perlu diperiksa."
            )
        else:
            severity = "WARNING"
            message = (
                f"Terdapat aktivitas dari IP eksternal {ip_address}. "
                "Perlu validasi apakah IP tersebut termasuk jaringan resmi perusahaan."
            )

        alerts.append(
            create_alert(
                severity=severity,
                rule="EXTERNAL_IP_ACTIVITY",
                timestamp=last_event["timestamp"],
                username=last_event["username"],
                ip_address=ip_address,
                device=last_event["device"],
                action=last_event["action"],
                module=last_event["module"],
                message=message,
                total_event=len(ip_logs),
            )
        )

    return alerts


def analyze_user_logs(df):
    alerts = []

    alerts.extend(detect_failed_login_by_user(df))
    alerts.extend(detect_failed_login_by_ip(df))
    alerts.extend(detect_sensitive_actions(df))
    alerts.extend(detect_after_work_hour_activity(df))
    alerts.extend(detect_external_ip_activity(df))

    severity_order = {
        "CRITICAL": 3,
        "WARNING": 2,
        "NORMAL": 1,
    }

    alerts = sorted(
        alerts,
        key=lambda alert: (
            severity_order.get(alert["severity"], 0),
            alert["timestamp"]
        ),
        reverse=True
    )

    return alerts


def build_alert_summary(alerts):
    warning_count = len([
        alert for alert in alerts
        if alert["severity"] == "WARNING"
    ])

    critical_count = len([
        alert for alert in alerts
        if alert["severity"] == "CRITICAL"
    ])

    if critical_count > 0:
        overall_status = "CRITICAL"
    elif warning_count > 0:
        overall_status = "WARNING"
    else:
        overall_status = "NORMAL"

    return {
        "overall_status": overall_status,
        "total_alerts": len(alerts),
        "warning_count": warning_count,
        "critical_count": critical_count,
    }
