from app.parser import load_user_logs, get_log_summary


def test_csv_can_be_read():
    df = load_user_logs("data/sample_user_logs.csv")

    assert len(df) > 0
    assert "timestamp" in df.columns
    assert "username" in df.columns
    assert "action" in df.columns
    assert "status" in df.columns


def test_timestamp_parsing_valid():
    df = load_user_logs("data/sample_user_logs.csv")

    assert df["timestamp"].isna().sum() == 0


def test_log_summary_valid():
    df = load_user_logs("data/sample_user_logs.csv")
    summary = get_log_summary(df)

    assert summary["total_logs"] > 0
    assert summary["unique_users"] > 0
    assert summary["success_logs"] >= 0
    assert summary["failed_logs"] >= 0
