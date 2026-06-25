from pathlib import Path
import pandas as pd


REQUIRED_COLUMNS = [
    "timestamp",
    "username",
    "full_name",
    "role",
    "action",
    "ip_address",
    "device",
    "status",
    "module",
    "description",
]


class LogParserError(Exception):
    pass


def validate_required_columns(df):
    missing_columns = []

    for column in REQUIRED_COLUMNS:
        if column not in df.columns:
            missing_columns.append(column)

    if missing_columns:
        raise LogParserError(
            f"Kolom wajib tidak ditemukan: {', '.join(missing_columns)}"
        )


def clean_log_dataframe(df):
    df = df.copy()

    df.columns = [column.strip().lower() for column in df.columns]

    validate_required_columns(df)

    string_columns = [
        "username",
        "full_name",
        "role",
        "action",
        "ip_address",
        "device",
        "status",
        "module",
        "description",
    ]

    for column in string_columns:
        df[column] = df[column].fillna("").astype(str).str.strip()

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    invalid_timestamp_rows = df[df["timestamp"].isna()]

    if not invalid_timestamp_rows.empty:
        raise LogParserError(
            f"Terdapat timestamp tidak valid pada baris: "
            f"{invalid_timestamp_rows.index.tolist()}"
        )

    df["username"] = df["username"].str.lower()
    df["role"] = df["role"].str.lower()
    df["action"] = df["action"].str.lower()
    df["status"] = df["status"].str.lower()
    df["module"] = df["module"].str.lower()

    df = df.sort_values("timestamp").reset_index(drop=True)

    return df


def load_user_logs(file_path):
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File log tidak ditemukan: {file_path}")

    if path.suffix.lower() != ".csv":
        raise LogParserError("Format file belum didukung. Gunakan file CSV.")

    df = pd.read_csv(path)
    df = clean_log_dataframe(df)

    return df


def get_log_summary(df):
    return {
        "total_logs": len(df),
        "unique_users": df["username"].nunique(),
        "unique_ip_addresses": df["ip_address"].nunique(),
        "success_logs": len(df[df["status"] == "success"]),
        "failed_logs": len(df[df["status"] == "failed"]),
        "first_event": str(df["timestamp"].min()),
        "last_event": str(df["timestamp"].max()),
    }
