"""Offline tests. No project model, external services or test partition required."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import pandas as pd
from xgboost import XGBClassifier
from app.ml.window_features import build_features, BASE, EXTRA
from app.ml.risk import RiskConfig, classify_risk
from app.ml.predict_windows import WindowPredictor
from soc_finalize import finalize


def events():
    return pd.DataFrame({
        "timestamp": ["2026-02-01 10:04:59", "2026-02-01 10:05:00",
                      "2026-02-01 10:05:01", "2026-02-01 10:05:02"],
        "source": ["A","A","A","B"], "username": ["john"] * 4,
        "destination_asset": ["server"] * 4,
        "status": ["Fail","Fail","Success","Success"]
    })


class TestWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        X = build_features(events())[BASE + EXTRA]
        y = pd.Series([1, 0, 0], index=X.index, name="label")
        model = XGBClassifier(n_estimators=2, n_jobs=1, random_state=42).fit(X,y)
        # Only a serialization fixture. No performance claims.
        finalize(model, X, y, 0.2, cls.root)
        cls.predictor = WindowPredictor(cls.root)

    def test_boundary_and_source(self):
        out = self.predictor.predict(events())
        self.assertEqual(out.total_attempts.tolist(), [1,2,1])
        self.assertEqual(out.failed_attempts.tolist(), [1,1,0])
        self.assertEqual(out.success_after_failure.tolist(), [0,1,0])
        self.assertEqual(out.window_start.dt.minute.tolist(), [0,5,5])
        self.assertTrue(out.ml_score.between(0,1).all())
        self.assertTrue((out.failed_attempts + out.successful_attempts == out.total_attempts).all())

    def test_sequence_isolation(self):
        for key in ["username", "destination_asset"]:
            raw = events()
            raw.loc[2,key] = "other"
            self.assertEqual(build_features(raw).success_after_failure.sum(), 0)

    def test_invalid_input(self):
        data = events()
        for bad in [pd.DataFrame(), data.drop(columns="username"), data.assign(status="unknown"),
                    data.assign(timestamp="invalid"), data.assign(source=None), data.assign(event_id=1)]:
            with self.assertRaises(ValueError):
                self.predictor.predict(bad)

    def test_order_and_consistency(self):
        first = self.predictor.predict(events())
        pd.testing.assert_frame_equal(first, self.predictor.predict(events().iloc[::-1]))

    def test_thresholds(self):
        config = RiskConfig()
        self.assertEqual([classify_risk(x,config) for x in [0,.049,.05,.35,.6,1]],
                         ["low","low","medium","medium","high","high"])
        with self.assertRaises(ValueError):
            RiskConfig(medium_threshold=.6,high_threshold=.6)
        for x in [-1,2,float("nan")]:
            with self.assertRaises(ValueError):
                classify_risk(x,config)

    def test_settings_reload(self):
        path = self.root / "config/risk.json"
        self.addCleanup(path.write_bytes, path.read_bytes())
        before = self.predictor.predict(events())
        path.write_text('{"medium_threshold":0,"high_threshold":0.01}',encoding="utf-8")
        after = self.predictor.predict(events())
        self.assertTrue(after.investigation_candidate.all())
        self.assertFalse(before.investigation_candidate.any())
        pd.testing.assert_series_equal(before.ml_score, after.ml_score)
