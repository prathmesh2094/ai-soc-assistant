"""Evaluate the existing fitted V2 classifier, export it, and verify predictions."""
from pathlib import Path
import json
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import average_precision_score, classification_report, confusion_matrix
from app.ml.window_features import BASE, EXTRA
from app.ml.risk import RiskConfig, classify_risk

FEATURES = BASE + EXTRA

def finalize(model, X_test, y_test, binary_threshold, base_dir, config=None):
    root = Path(base_dir)
    folder = root / "models" / "soc_v2"
    settings = root / "config" / "risk.json"
    if config is None:
        config = (RiskConfig.model_validate_json(settings.read_text(encoding="utf-8-sig"))
                  if settings.exists() else RiskConfig())
    else:
        config = RiskConfig.model_validate(config)
    if not 0 <= binary_threshold <= 1:
        raise ValueError("Invalid validation threshold")
    if list(X_test.columns) != FEATURES or model.get_booster().feature_names != FEATURES:
        raise ValueError("Model and test columns must match the nine V2 features in order")
    if not X_test.index.equals(y_test.index) or set(y_test.unique()) != {0, 1}:
        raise ValueError("Check test row alignment and binary labels")
    if not np.isfinite(X_test.to_numpy()).all():
        raise ValueError("Missing or nonfinite features")
    scores = model.predict_proba(X_test)[:, 1]
    pred = (scores >= binary_threshold).astype(int)
    risk = pd.Series([classify_risk(float(s), config) for s in scores],
                     index=y_test.index, name="risk")
    counts = pd.crosstab(risk, y_test).reindex(["low","medium","high"],fill_value=0)
    counts["total"] = counts.sum(axis=1)
    pos = y_test.eq(1)
    high = risk.eq("high")
    metrics = dict(
        rows=len(y_test), positive_windows=int(pos.sum()),
        average_precision=float(average_precision_score(y_test, scores)),
        classification=classification_report(y_test,pred,output_dict=True,zero_division=0),
        confusion_matrix=confusion_matrix(y_test,pred,labels=[0,1]).tolist(),
        routing=counts.to_dict(orient="index"),
        monitoring_or_higher_coverage=float(risk[pos].ne("low").mean()),
        high_risk_precision=float(y_test[high].mean()) if high.any() else None,
        high_risk_recall=float(high[pos].mean()),
        investigation_candidate_rate=float(high.mean()))
    metadata = dict(features=FEATURES, window_minutes=5, group_by="source",
                    timezone="UTC", training_data="synthetic_v2",
                    xgboost_version=xgb.__version__, binary_threshold=float(binary_threshold),
                    evaluation_routing=config.model_dump())
    folder.mkdir(parents=True,exist_ok=True)
    settings.parent.mkdir(parents=True,exist_ok=True)
    if not settings.exists():
        settings.write_text(config.model_dump_json(indent=2),encoding="utf-8")
    path = folder / "xgboost.json"
    model.save_model(str(path))
    loaded = xgb.XGBClassifier()
    loaded.load_model(str(path))
    np.testing.assert_allclose(loaded.predict_proba(X_test)[:,1],scores,rtol=0,atol=1e-7)
    for name, data in [("metadata",metadata), ("test_metrics",metrics)]:
        (folder / (name+".json")).write_text(json.dumps(data,indent=2,allow_nan=False),encoding="utf-8")
    print("Applied routing", config)
    print("Binary threshold",binary_threshold)
    print(classification_report(y_test,pred,digits=4,zero_division=0))
    print(counts)
    for key,value in metrics.items():
        if isinstance(value,float) or value is None:
            print(key,value)
    print("Reload verified. Saved to",folder)
    return metrics
