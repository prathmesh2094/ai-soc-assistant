import pandas as pd
import joblib
import os

from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    classification_report,
    confusion_matrix,
    recall_score
)

DATA_PATH = "app/ml/soc_ml_data.csv"
MODEL_PATH = "app/ml/soc_threat_model.pkl"
SCALER_PATH = "app/ml/scaler.pkl"


def train_and_compare():
    if not os.path.exists(DATA_PATH):
        print(f"❌ {DATA_PATH} not found. Run generate_data.py first.")
        return

    df = pd.read_csv(DATA_PATH)

    drop_cols = [
        "event_id", "scenario_id", "timestamp", "scenario_type",
        "source_ip", "destination_asset"
    ]
    drop_cols = [c for c in drop_cols if c in df.columns]

    X = df.drop(columns=drop_cols)
    y = df["scenario_type"]

    if "scenario_id" in df.columns:
        groups = df["scenario_id"]
        gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
        train_idx, test_idx = next(gss.split(X, y, groups))
        X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
        y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]
        print("✅ Using GroupShuffleSplit by scenario_id")
    else:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        print("⚠️ scenario_id not found; using random split")

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    models = {
        "Logistic Regression": LogisticRegression(max_iter=1000),
        "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
        "XGBoost": XGBClassifier(random_state=42, eval_metric="mlogloss")
    }

    target_names = ["Benign", "Brute Force", "Port Scan", "Malware", "SQL Injection"]

    best_model_name = None
    best_model = None
    best_macro_f1 = -1.0

    for name, model in models.items():
        print(f"\n--- Training {name} ---")
        model.fit(X_train_scaled, y_train)
        y_pred = model.predict(X_test_scaled)

        acc = accuracy_score(y_test, y_pred)
        macro_f1 = f1_score(y_test, y_pred, average="macro")
        recalls = recall_score(y_test, y_pred, average=None)

        print(f"Accuracy: {acc * 100:.2f}%")
        print(f"Macro F1: {macro_f1:.4f}")

        print("Per-class Recall:")
        for cls_name, rec in zip(target_names, recalls):
            print(f"  {cls_name}: {rec:.3f}")

        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, target_names=target_names))

        print("Confusion Matrix:")
        print(confusion_matrix(y_test, y_pred))

        if macro_f1 > best_macro_f1:
            best_macro_f1 = macro_f1
            best_model_name = name
            best_model = model

    print(f"\n🏆 Best Model by Macro F1: {best_model_name} (Macro F1 = {best_macro_f1:.4f})")

    joblib.dump(best_model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    print(f"✅ Saved best model to {MODEL_PATH}")
    print(f"✅ Saved scaler to {SCALER_PATH}")


if __name__ == "__main__":
    train_and_compare()