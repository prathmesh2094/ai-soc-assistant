import pandas as pd
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from xgboost import XGBClassifier

from app.api.auth_windows import get_predictor, router
from app.ml.predict_windows import WindowPredictor
from app.ml.window_features import BASE, EXTRA, build_features
from soc_finalize import finalize

URL = "/v2/auth/windows/preview"
EVENT = dict(source="192.0.2.1", username="alex", destination_asset="ssh-server",
             timestamp="2026-02-01T10:04:59Z", status="Fail")
EVENTS = [EVENT, dict(EVENT, timestamp="2026-02-01T15:34:59+05:30", status="Success"),
          dict(EVENT, timestamp="2026-02-01T10:05:00Z"), dict(EVENT, source="192.0.2.2")]


@pytest.fixture(scope="module")
def api(tmp_path_factory):
    root = tmp_path_factory.mktemp("model")
    x = build_features(pd.DataFrame(EVENTS))[BASE + EXTRA]
    y = pd.Series([0, 1, 0], index=x.index)
    model = XGBClassifier(n_estimators=2, n_jobs=1, random_state=42).fit(x, y)
    finalize(model, x, y, 0.2, root)
    predictor = WindowPredictor(root)
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_predictor] = lambda: predictor
    with TestClient(app) as client:
        yield client, predictor


def test_model_parity(api):
    client, model = api
    result = client.post(URL, json={"events": EVENTS})
    assert result.status_code == 200, result.text
    data = result.json()
    assert (data["total_events"], data["total_windows"]) == (4, 3)
    expected = model.predict(pd.DataFrame(EVENTS))
    assert data["investigation_candidates"] == int(expected.investigation_candidate.sum())
    for row, reference in zip(data["windows"], expected.to_dict("records")):
        assert pd.Timestamp(row["window_start"]) == reference["window_start"]
        for key in row.keys() - {"window_start"}:
            assert row[key] == reference[key]
        assert "username" not in row
    assert data["windows"][0]["successful_attempts"] == 1
    assert client.post(URL, json={"events":[EVENT]}).json()["total_events"] == 1


@pytest.mark.parametrize("events", [
    [], [dict(EVENT, timestamp="2026-02-01T10:00:00")], [dict(EVENT, timestamp=123)],
    [dict(EVENT, source="unknown")], [dict(EVENT, username="  ")], [dict(EVENT, status="maybe")],
    [dict(EVENT, event_id=1), EVENT], [dict(EVENT, event_id=1), dict(EVENT, event_id="1")],
    [dict(EVENT, ml_score=0.9)],
])
def test_reject_bad_batch(api, events):
    assert api[0].post(URL, json={"events": events}).status_code == 422
