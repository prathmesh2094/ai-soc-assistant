"""Run from the project root with Python 3.10+ and pandas 2.x.
Synthetic demo only. Output directories are ignored by the project's Git rules.
"""
from pathlib import Path
from random import Random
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


def simulate(seed=42):
    rng = Random(seed)
    # Scenario, relative frequency, attempt range, account pool, failure probability range.
    # These are illustrative assumptions. Shared devices and stale credentials
    # deliberately produce benign activity that resembles simulated attacks.
    profiles = {
        "routine": (75, 1, 5, 1, .01, .25),
        "forgotten_password": (10, 2, 10, 1, .45, .95),
        "shared_device": (8, 4, 25, 15, .05, .65),
        "stale_credentials": (3, 4, 24, 1, .8, 1),
        "guessing": (2, 3, 30, 1, .65, 1),
        "spraying": (1, 4, 25, 20, .55, 1),
        "stuffing_like": (1, 3, 20, 12, .35, .95),
    }
    rows, truth = [], []
    origin = pd.Timestamp("2026-01-01", tz="UTC")
    scenarios = rng.choices(list(profiles), weights=[p[0] for p in profiles.values()], k=18000)
    for scenario in scenarios:
        _, low, high, pool, p_min, p_max = profiles[scenario]
        label = int(scenario in {"guessing", "spraying", "stuffing_like"})
        start = origin + pd.Timedelta(seconds=rng.randrange(30 * 86400))
        src = f"192.0.2.{rng.randint(1, 80)}"
        users = rng.sample(range(500), pool)
        assets = rng.sample(range(12), rng.choice([1, 1, 1, 2, 3]))
        p = rng.uniform(p_min, p_max)
        for _ in range(rng.randint(low, high)):
            event_id = len(rows)
            ts = start + pd.Timedelta(seconds=rng.randrange(120))
            rows.append((event_id, ts, src, f"user{rng.choice(users)}",
                         f"server{rng.choice(assets)}", "Fail" if rng.random() < p else "Success"))
            truth.append((event_id, scenario, label))
    raw = pd.DataFrame(rows, columns=["event_id", "timestamp", "source", "username",
                                      "destination_asset", "status"]).sort_values("timestamp")
    return raw, pd.DataFrame(truth, columns=["event_id", "scenario", "label"])


def check_boundaries():
    events = pd.DataFrame({
        "timestamp": ["2026-01-01 10:04:59", "2026-01-01 10:05:00",
                      "2026-01-01 10:04:00", "2026-01-01 10:04:30"],
        "source": ["A", "A", "B", "A"], "username": ["u", "u", "u", "v"],
        "destination_asset": ["x", "x", "x", "y"], "status": ["Fail","Fail","Fail","Success"]
    })
    result = aggregate(events)
    assert len(result) == 3
    assert result.iloc[0][FEATURES].tolist() == [2, 1, 1, .5, 2, 2]
    assert result.iloc[-1].window_start.minute == 5


def main():
    check_boundaries()
    raw, truth = simulate()
    data = aggregate(raw)
    # Label a window positive if it contains at least one simulated attack event.
    labels = raw[["event_id", "source", "timestamp"]].merge(
        truth, on="event_id", validate="one_to_one")
    labels["window_start"] = labels.timestamp.dt.floor("5min")
    targets = labels.groupby(KEY).label.max().reset_index()
    data = data.merge(targets, on=KEY, validate="one_to_one").sort_values(KEY)
    assert data.total_attempts.sum() == len(raw) == len(labels)
    assert data.failure_ratio.between(0, 1).all()
    assert not data.duplicated(KEY).any()
    assert not data.isna().any().any()
    print("Events:", len(raw), "Windows:", len(data))
    print("Positive windows (%):", round(100 * data.label.mean(), 2))
    print(data.groupby("label")[FEATURES].mean().round(2).to_string())
    print("Windows by split and label")
    for name, start, end in [("train", 1, 21), ("validation", 22, 25), ("test", 26, 31)]:
        part = data[data.window_start.dt.day.between(start, end)]
        assert part.label.nunique() == 2
        print(name, part.label.value_counts().sort_index().to_dict())
    folder = Path("data/raw/synthetic")
    processed = Path("data/processed")
    folder.mkdir(parents=True, exist_ok=True)
    processed.mkdir(parents=True, exist_ok=True)
    raw.to_csv(folder / "logins.csv", index=False)
    truth.to_csv(folder / "event_labels.csv", index=False)
    data.to_csv(processed / "synthetic_windows.csv", index=False)
    print("Day 1 checks passed")


if __name__ == "__main__":
    main()
