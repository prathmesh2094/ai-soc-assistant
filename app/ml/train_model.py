import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import classification_report, accuracy_score

def train_and_compare():
    df = pd.read_csv('soc_ml_data.csv')
    
    # DROP the non-predictive columns (This fixes Target Leakage)
    # We drop IDs, timestamps, and the scenario_type itself
    drop_cols = ['event_id', 'scenario_id', 'timestamp', 'scenario_type', 'source_ip', 'destination_asset']
    X = df.drop(columns=drop_cols)
    y = df['scenario_type']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # We will use Logistic Regression based on the document's advice
    model = LogisticRegression(max_iter=1000)
    model.fit(X_train_scaled, y_train)
    
    y_pred = model.predict(X_test_scaled)
    print(f"Accuracy: {accuracy_score(y_test, y_pred) * 100:.2f}%")
    print(classification_report(y_test, y_pred, target_names=["Benign", "Brute Force", "Port Scan", "Malware", "SQLi"]))
    
    joblib.dump(model, 'soc_threat_model.pkl')
    joblib.dump(scaler, 'scaler.pkl')
    print("✅ Saved Logistic Regression and scaler.")

if __name__ == "__main__":
    train_and_compare()