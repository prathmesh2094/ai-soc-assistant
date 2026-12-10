import joblib
import pandas as pd
import os

# Determine the base directory of the project
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ML_DIR = os.path.join(BASE_DIR, 'ml')

# Load the model and scaler globally so they stay in memory
MODEL_PATH = os.path.join(ML_DIR, 'soc_threat_model.pkl')
SCALER_PATH = os.path.join(ML_DIR, 'scaler.pkl')

try:
    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    print("✅ Detection Service: ML Model and Scaler loaded successfully.")
except Exception as e:
    print(f"❌ Detection Service Error: Could not load model. {e}")
    model = None
    scaler = None

# The exact feature order the model expects
FEATURES = [
    'severity', 'failed_logins', 'destination_port', 'bytes_transferred',
    'is_internal_ip', 'duration_seconds', 'geo_location_risk', 'time_of_day',
    'is_known_malware_hash', 'source_ip_frequency', 'user_privilege_level'
]

def predict_threat(event_data: dict) -> dict:
    """
    Takes a dictionary of event features and returns the predicted class and confidence.
    """
    if not model or not scaler:
        return {"error": "Model not loaded"}

    # 1. Extract features in the exact order the model was trained on
    features_df = pd.DataFrame([{k: event_data.get(k, 0) for k in FEATURES}])
    
    # 2. Scale the features
    scaled_features = scaler.transform(features_df)
    
    # 3. Predict
    prediction = int(model.predict(scaled_features)[0])
    
    # 4. Get probability (confidence)
    # Note: Not all models support predict_proba, but Logistic Regression does.
    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(scaled_features)[0]
        confidence = float(probabilities[prediction])
    else:
        confidence = 1.0 # Fallback for models without probability
        
    class_names = ["Benign", "Brute Force", "Port Scan", "Malware", "SQL Injection"]
    
    return {
        "class_id": prediction,
        "class_name": class_names[prediction],
        "confidence": round(confidence, 4)
    }