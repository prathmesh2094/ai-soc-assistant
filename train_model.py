import pandas as pd
from xgboost import XGBClassifier
import joblib
from sklearn.model_selection import train_test_split
import os

def train_threat_model(data_file='synthetic_soc_data.csv', model_file='xgb_threat_model.pkl'):
    if not os.path.exists(data_file):
        print(f"❌ Error: {data_file} not found. Run generate_data.py first.")
        return

    print(f"Loading data from {data_file}...")
    df = pd.read_csv(data_file)

    X = df[['event_type', 'severity', 'failed_logins']]
    y = df['is_attack']

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    print("Training XGBoost model...")
    model = XGBClassifier(random_state=42, eval_metric='logloss')
    model.fit(X_train, y_train)

    accuracy = model.score(X_test, y_test)
    print(f"✅ Model Accuracy: {accuracy * 100:.2f}%")

    joblib.dump(model, model_file)
    print(f"✅ Model saved as {model_file}")

if __name__ == "__main__":
    train_threat_model()