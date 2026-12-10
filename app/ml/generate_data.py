import pandas as pd
import numpy as np
import uuid
from datetime import datetime, timedelta

def generate_soc_data(filename='soc_ml_data.csv'):
    print("Generating sequence-driven SOC logs...")
    np.random.seed(42)
    
    all_events = []
    
    # Generate 2000 scenarios
    for _ in range(2000):
        scenario_type = np.random.choice([0, 1, 2, 3, 4], p=[0.6, 0.1, 0.1, 0.1, 0.1])
        scenario_id = str(uuid.uuid4())
        source_ip = f"192.168.1.{np.random.randint(1, 255)}"
        
        # Determine number of events in this sequence
        num_events = np.random.randint(1, 10)
        start_time = datetime.utcnow()
        
        for i in range(num_events):
            # Base features (Benign by default)
            severity = np.random.choice([0, 1], p=[0.8, 0.2])
            failed_logins = np.random.randint(0, 5)
            destination_port = np.random.choice([80, 443, 22, 3306, 8080])
            bytes_transferred = np.random.randint(100, 5000)
            is_internal_ip = np.random.choice([0, 1], p=[0.7, 0.3])
            duration_seconds = np.random.randint(5, 300)
            geo_location_risk = np.random.choice([0, 1], p=[0.9, 0.1])
            time_of_day = np.random.randint(8, 18)
            is_known_malware_hash = 0
            source_ip_frequency = np.random.randint(1, 10)
            user_privilege_level = np.random.choice([0, 1], p=[0.9, 0.1])
            destination_asset = "web-server"

            # Apply scenario logic (Notice: NO event_type is generated)
            if scenario_type == 1: # Brute Force
                severity = 2
                failed_logins = np.random.randint(15, 50)
                destination_port = 22
                source_ip_frequency = np.random.randint(100, 1000)
                time_of_day = np.random.randint(0, 6)
                destination_asset = "ssh-server"
                
            elif scenario_type == 2: # Port Scan
                severity = 1
                destination_port = np.random.choice([22, 3306, 8080])
                duration_seconds = np.random.randint(1, 3)
                source_ip_frequency = np.random.randint(50, 500)
                destination_asset = "firewall"
                
            elif scenario_type == 3: # Malware
                severity = 2
                bytes_transferred = np.random.randint(50000, 500000)
                is_known_malware_hash = 1
                destination_asset = "employee-laptop"
                
            elif scenario_type == 4: # SQL Injection
                severity = 2
                destination_port = 3306
                failed_logins = np.random.randint(5, 20)
                destination_asset = "database"

            all_events.append({
                'event_id': str(uuid.uuid4()),
                'scenario_id': scenario_id,
                'timestamp': (start_time + timedelta(seconds=i*5)).isoformat(),
                'source_ip': source_ip,
                'destination_asset': destination_asset,
                'severity': severity,
                'failed_logins': failed_logins,
                'destination_port': destination_port,
                'bytes_transferred': bytes_transferred,
                'is_internal_ip': is_internal_ip,
                'duration_seconds': duration_seconds,
                'geo_location_risk': geo_location_risk,
                'time_of_day': time_of_day,
                'is_known_malware_hash': is_known_malware_hash,
                'source_ip_frequency': source_ip_frequency,
                'user_privilege_level': user_privilege_level,
                'scenario_type': scenario_type # The target label
            })

    df = pd.DataFrame(all_events)
    
    # Add noise to the target
    noise_indices = np.random.choice(df.index, size=int(len(df) * 0.05), replace=False)
    df.loc[noise_indices, 'scenario_type'] = np.random.choice([0, 1, 2, 3, 4], size=len(noise_indices))

    df.to_csv(filename, index=False)
    print(f"✅ Generated {len(df)} events across {df['scenario_id'].nunique()} scenarios.")
    print(df['scenario_type'].value_counts())

if __name__ == "__main__":
    generate_soc_data(filename='soc_ml_data.csv')