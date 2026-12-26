import pandas as pd

KEY = ["window_start", "source"]
FEATURES = ["total_attempts", "failed_attempts", "successful_attempts",
            "failure_ratio", "unique_users", "unique_destinations"]


def aggregate(events):
    """One row per source and occupied UTC window [start, start + 5 min).
    Input is one complete batch with one login attempt per row. Naive times mean UTC.
    """
    cols = ["timestamp", "source", "username", "destination_asset", "status"]
    df = events[cols].copy()
    if df.isna().any().any():
        raise ValueError("Missing authentication fields")
    for col in cols[1:]:
        df[col] = df[col].astype(str).str.strip()
        if df[col].eq("").any():
            raise ValueError(f"Empty {col}")
    df["status"] = df.status.str.lower()
    if not df.status.isin(["success", "fail"]).all():
        raise ValueError("Map outcomes to Success or Fail before aggregation")
    ts = pd.to_datetime(df.timestamp, utc=True, errors="raise", format="mixed")
    if ts.isna().any():
        raise ValueError("Missing timestamp")
    df["window_start"] = ts.dt.floor("5min")
    df["failed"] = df.status.eq("fail")
    out = df.groupby(KEY).agg(
        total_attempts=("status", "size"), failed_attempts=("failed", "sum"),
        unique_users=("username", "nunique"),
        unique_destinations=("destination_asset", "nunique")
    ).reset_index()
    out["successful_attempts"] = out.total_attempts - out.failed_attempts
    out["failure_ratio"] = out.failed_attempts / out.total_attempts
    return out[KEY + FEATURES]


BASE = ["total_attempts","failed_attempts","failure_ratio","unique_users","unique_destinations"]
EXTRA = ["attempt_duration","avg_time_between_attempts","max_consecutive_failures","success_after_failure"]


def build_features(raw):
    base = aggregate(raw)
    e = raw.copy()
    e["timestamp"] = pd.to_datetime(e.timestamp, utc=True, format="mixed")
    e = e.sort_values("timestamp", kind="stable")
    e["window_start"] = e.timestamp.dt.floor("5min")
    e["fail"] = e.status.str.strip().str.lower().eq("fail")
    # Never connect a failure on one account or asset to another's success.
    keys = KEY + ["username", "destination_asset"]
    for col in keys[1:]:
        e[col] = e[col].astype(str).str.strip()
    e["ok"] = ~e.fail
    group = e.groupby(keys)
    e["recovery"] = e.ok & group.fail.shift(fill_value=False)
    e["segment"] = group.ok.cumsum()
    e["streak"] = e.groupby(keys + ["segment"]).fail.cumsum()
    timing = e.groupby(KEY).agg(first=("timestamp","min"), last=("timestamp","max"),
        max_consecutive_failures=("streak","max"), success_after_failure=("recovery","max"))
    out = base.join(timing, on=KEY)
    out["success_after_failure"] = out.success_after_failure.astype(int)
    out["attempt_duration"] = (out.pop("last") - out.pop("first")).dt.total_seconds()
    out["avg_time_between_attempts"] = out.attempt_duration / (out.total_attempts-1).clip(lower=1)
    return out


