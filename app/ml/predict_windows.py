"""Offline V2 inference. Supply complete five-minute windows in one batch.
Run from project root: python -m app.ml.predict_windows data/raw/synthetic_v2/logins.csv
"""
import argparse
import json
from pathlib import Path
import numpy as np
import pandas as pd
from xgboost import XGBClassifier

from app.ml.window_features import build_features, BASE, EXTRA
from app.ml.risk import RiskConfig, classify_risk

ROOT = Path(__file__).resolve().parents[2]
FIELDS = ["timestamp", "source", "username", "destination_asset", "status"]


class WindowPredictor:
    def __init__(self, root=ROOT):
        root = Path(root)
        folder = root / "models" / "soc_v2"
        meta = json.loads((folder / "metadata.json").read_text(encoding="utf-8-sig"))
        if (meta["window_minutes"], meta["group_by"], meta["timezone"]) != (5, "source", "UTC"):
            raise ValueError("Expected five-minute UTC windows grouped by source")
        self.features = meta["features"]
        self.threshold = float(meta["binary_threshold"])
        if not 0 <= self.threshold <= 1:
            raise ValueError("Invalid binary threshold")
        self.model = XGBClassifier()
        self.model.load_model(str(folder / "xgboost.json"))
        if self.features != BASE + EXTRA or self.features != self.model.get_booster().feature_names:
            raise ValueError("Model, metadata and V2 feature order must agree")
        self.settings = root / "config" / "risk.json"

    def predict(self, raw):
        """One row per attempt. Naive times mean UTC. Equal timestamps retain input order."""
        missing = set(FIELDS) - set(raw.columns)
        if missing or raw.empty:
            raise ValueError(f"Need nonempty authentication logs. Missing columns: {sorted(missing)}")
        if "event_id" in raw and (raw.event_id.isna().any() or raw.event_id.duplicated().any()):
            raise ValueError("If supplied, event_id must be unique and present")
        if pd.api.types.is_numeric_dtype(raw.timestamp):
            raise ValueError("Convert numeric timestamps to UTC datetimes with an explicit unit first")
        config = RiskConfig.model_validate_json(self.settings.read_text(encoding="utf-8-sig"))
        data = build_features(raw[FIELDS].copy())
        X = data[self.features]
        if not np.isfinite(X.to_numpy()).all() or data.total_attempts.sum() != len(raw):
            raise ValueError("Invalid features or lost events")
        scores = self.model.predict_proba(X)[:, 1]
        data["ml_score"] = scores
        data["ml_class"] = (scores >= self.threshold).astype(int)
        data["risk_level"] = [classify_risk(float(s), config) for s in scores]
        data["investigation_candidate"] = data.risk_level.eq("high")
        data["medium_threshold"] = config.medium_threshold
        data["high_threshold"] = config.high_threshold
        return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    raw = pd.read_csv(args.csv, dtype=str, keep_default_na=False)
    predictions = WindowPredictor().predict(raw)
    print("Events", len(raw), "Windows", len(predictions))
    print(predictions.risk_level.value_counts())
    print(predictions[["window_start","source","ml_score","ml_class","risk_level"]].head())
    if args.output:
        predictions.to_csv(args.output, index=False, mode="x")
