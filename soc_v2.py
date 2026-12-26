"""Run from the project root with Python 3.10+ and pandas 2.x.
Synthetic demo only. Output directories are ignored by the project's Git rules.
"""
from pathlib import Path
from random import Random
import pandas as pd
from app.ml.window_features import KEY, BASE, EXTRA, aggregate, build_features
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
        # Overlapping synthetic rhythms. Even benign services can retry quickly.
        typical = dict(routine=15, forgotten_password=12, shared_device=8,
                       stale_credentials=6, guessing=4, spraying=9, stuffing_like=5)
        gap = typical[scenario] * rng.uniform(.35, 2.5)
        n = rng.randint(low, high)
        recovered = scenario == "forgotten_password" and rng.random() < .6
        ts = start
        for i in range(n):
            if i:
                ts += pd.Timedelta(milliseconds=max(1, round(1000*rng.expovariate(1/gap))))
            user = rng.choice(users)
            asset = rng.choice(assets) if pool > 1 else assets[0]
            fail = i < n-1 if recovered else rng.random() < p
            idx = len(rows)
            rows.append((idx, ts, src, f"user{user}", f"server{asset}", "Fail" if fail else "Success"))
            truth.append((idx, scenario, label))
    raw = pd.DataFrame(rows, columns=["event_id","timestamp","source","username",
                                      "destination_asset","status"]).sort_values("timestamp",kind="stable")
    return raw, pd.DataFrame(truth, columns=["event_id","scenario","label"])


def compare(data):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import precision_recall_curve, average_precision_score
    from xgboost import XGBClassifier
    train = data[data.window_start < "2026-01-22"]
    val = data[(data.window_start >= "2026-01-22") & (data.window_start < "2026-01-26")]
    print("Train and validation sizes:",len(train),len(val))
    print("Validation positives:", val.label.sum())
    for cols in [BASE, BASE + EXTRA]:
        models = {
            "Forest": RandomForestClassifier(n_estimators=200,max_depth=6,min_samples_leaf=10,
                max_features=1.0,class_weight="balanced",random_state=42,n_jobs=1),
            "XGBoost": XGBClassifier(n_estimators=100,max_depth=3,learning_rate=.05,subsample=.8,
                tree_method="hist",scale_pos_weight=1,random_state=42,n_jobs=1)}
        for name, model in models.items():
            model.fit(train[cols], train.label)
            score = model.predict_proba(val[cols])[:,1]
            p,r,t = precision_recall_curve(val.label,score)
            f = 2*p*r/(p+r+1e-12)
            i = f[:-1].argmax()
            alert = score >= t[i]
            fp = (alert & val.label.eq(0)).sum()
            fn = (~alert & val.label.eq(1)).sum()
            print(name,len(cols),f"AP={average_precision_score(val.label,score):.4f}",
                  f"F1={f[i]:.4f} P={p[i]:.4f} R={r[i]:.4f} FP={fp} FN={fn} threshold={t[i]:.6f}")


def main():
    raw, truth = simulate()
    data = build_features(raw)
    tagged = raw.merge(truth,on="event_id",validate="one_to_one")
    tagged["window_start"] = tagged.timestamp.dt.floor("5min")
    data = data.join(tagged.groupby(KEY).label.max(),on=KEY)
    assert data.total_attempts.sum() == len(raw) == len(tagged)
    assert not data.duplicated(KEY).any() and not data.isna().any().any()
    assert (data.max_consecutive_failures <= data.failed_attempts).all()
    folder = Path("data/raw/synthetic_v2")
    folder.mkdir(parents=True,exist_ok=True)
    Path("data/processed").mkdir(parents=True,exist_ok=True)
    raw.to_csv(folder/"logins.csv",index=False)
    truth.to_csv(folder/"event_labels.csv",index=False)
    data.to_csv("data/processed/synthetic_windows_v2.csv",index=False)
    print("Events and windows:",len(raw),len(data))
    compare(data)


if __name__ == "__main__":
    main()
