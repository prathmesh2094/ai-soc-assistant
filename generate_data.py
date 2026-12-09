import pandas as pd
import numpy as np

def generate_synthetic_data(num_samples=5000, filename='synthetic_soc_data.csv'):
    print("Generating synthetic SOC data...")
    np.random.seed(42)
    
    event_types = np.random.choice([0, 1, 2, 3, 4], num_samples, p=[0.6, 0.15, 0.1, 0.1, 0.05])
    severities = np.random.choice([0, 1, 2], num_samples, p=[0.5, 0.3, 0.2])
    failed_logins = np.random.randint(0, 5, num_samples) # Lower base failures
    
    # Brute force usually has high logins, but sometimes the attacker is slow (e.g., 10-20)
    failed_logins[event_types == 1] = np.random.randint(10, 30, size=np.sum(event_types == 1))

    df = pd.DataFrame({
        'event_type': event_types,
        'severity': severities,
        'failed_logins': failed_logins
    })

    # THE FIX: Make the rules fuzzy (Add noise)
    # 1. Most attacks follow the rule, but 5% of the time, the model might see a normal event as an attack (False Positive)
    # 2. Some attacks might slip through if they have low failed logins
    
    # Base rule
    is_attack = ((df['event_type'].isin([1, 2, 3, 4])) | (df['failed_logins'] > 15)).astype(int)
    
    # Add 5% random noise (Flip 5% of the labels)
    noise_indices = np.random.choice(df.index, size=int(num_samples * 0.05), replace=False)
    is_attack.iloc[noise_indices] = 1 - is_attack.iloc[noise_indices]
    
    df['is_attack'] = is_attack

    df.to_csv(filename, index=False)
    print(f"✅ Successfully generated {num_samples} logs and saved to {filename}")

if __name__ == "__main__":
    generate_synthetic_data()