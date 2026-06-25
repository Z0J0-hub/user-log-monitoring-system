from pathlib import Path
from datetime import datetime
import platform
import socket
import psutil


CPU_WARNING_THRESHOLD = 85.0
RAM_WARNING_THRESHOLD = 85.0
PARTITION_WARNING_THRESHOLD = 90.0


def read_system_metrics():
    home_path = Path.home()

    cpu_percent = psutil.cpu_percent(interval=0.2)
    ram = psutil.virtual_memory()
    partition = psutil.disk_usage(str(home_path))

    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "platform": platform.platform(),
        "cpu_percent": round(cpu_percent, 2),
        "ram_percent": round(ram.percent, 2),
        "ram_total_gb": round(ram.total / (1024 ** 3), 2),
        "ram_used_gb": round(ram.used / (1024 ** 3), 2),
        "partition_path": str(home_path),
        "partition_percent": round(partition.percent, 2),
        "partition_total_gb": round(partition.total / (1024 ** 3), 2),
        "partition_used_gb": round(partition.used / (1024 ** 3), 2),
    }


def analyze_system_metrics(metrics):
    alerts = []

    if metrics["cpu_percent"] >= CPU_WARNING_THRESHOLD:
        alerts.append({
            "component": "CPU",
            "severity": "WARNING",
            "message": (
                f"Penggunaan CPU mencapai {metrics['cpu_percent']}%. "
                "Beban proses perangkat tinggi dan perlu diperiksa."
            )
        })

    if metrics["ram_percent"] >= RAM_WARNING_THRESHOLD:
        alerts.append({
            "component": "RAM",
            "severity": "WARNING",
            "message": (
                f"Penggunaan RAM mencapai {metrics['ram_percent']}%. "
                "RAM hampir penuh, disarankan segera upgrade RAM."
            )
        })

    if metrics["partition_percent"] >= PARTITION_WARNING_THRESHOLD:
        alerts.append({
            "component": "PARTITION",
            "severity": "WARNING",
            "message": (
                f"Kapasitas partisi {metrics['partition_path']} mencapai "
                f"{metrics['partition_percent']}%. Pengguna disarankan segera "
                "bersihkan penyimpanan."
            )
        })

    if alerts:
        status = "WARNING"
    else:
        status = "NORMAL"

    return {
        "status": status,
        "alerts": alerts
    }
