import os
import sys
import pickle
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath('.'))
from src.models import DeepAutoencoder

def calculate_enterprise_risk_score(
    model_prob,
    historical_trust,
    device_risk,
    travel_speed_kmh,
    vpn_detection,
    tor_detection,
    mfa_used,
    failed_attempts,
    hour_of_day
):
    """
    Computes a composite Enterprise Threat Risk Score (0 - 100)
    combining AI model confidence with dynamic contextual risk modifiers.
    
    Tiers:
    - 0  - 29 : LOW
    - 30 - 59 : MEDIUM
    - 60 - 84 : HIGH
    - 85 - 100: CRITICAL
    """
    # 1. Base ML Probability Weight (45% weight)
    ml_score = model_prob * 45.0
    
    # 2. Device Reputation & Integrity (15% weight)
    device_score = device_risk * 15.0
    
    # 3. Location Anomaly & Travel Speed Velocity (15% weight)
    if travel_speed_kmh > 800:
        travel_score = 15.0
    elif travel_speed_kmh > 300:
        travel_score = 10.0
    else:
        travel_score = 0.0
        
    # 4. Network Anonymizer & Proxy Penalty (10% weight)
    proxy_score = 0.0
    if tor_detection == 1:
        proxy_score += 10.0
    elif vpn_detection == 1:
        proxy_score += 5.0
        
    # 5. Authentication Failure Velocity & MFA Bypass Penalty (10% weight)
    auth_score = 0.0
    if mfa_used == 0:
        auth_score += 5.0
    if failed_attempts >= 5:
        auth_score += 5.0
    elif failed_attempts >= 1:
        auth_score += 2.0
        
    # 6. Off-Hours Temporal Anomaly Penalty (5% weight)
    time_score = 0.0
    if hour_of_day in [1, 2, 3, 4]:
        time_score = 5.0
        
    # Historical trust discount (reduces risk by up to 10 points for high-trust entities)
    trust_discount = (1.0 - historical_trust) * 10.0
    
    # Composite summation
    raw_risk = ml_score + device_score + travel_score + proxy_score + auth_score + time_score + trust_discount
    risk_score = float(np.clip(raw_risk, 0.0, 100.0))
    
    # Categorize Risk Tier
    if risk_score >= 85.0:
        risk_tier = "CRITICAL"
        action = "Automated Session Termination & Account Freeze"
    elif risk_score >= 60.0:
        risk_tier = "HIGH"
        action = "Step-up MFA Challenge & SOC Alert"
    elif risk_score >= 30.0:
        risk_tier = "MEDIUM"
        action = "Flag for Behavioral Audit Log"
    else:
        risk_tier = "LOW"
        action = "Allow Session Access"
        
    return round(risk_score, 1), risk_tier, action

def batch_process_risk_scores(data_path="data/features_transformed.csv", models_path="data/best_models.pkl", output_path="data/risk_scored_events.csv"):
    """
    Computes enterprise risk scores for all events in the dataset.
    """
    print(f"[*] Loading models from '{models_path}'...")
    with open(models_path, 'rb') as f:
        pkg = pickle.load(f)
        
    model = pkg['model_store']['CatBoost']
    imputer = pkg.get('imputer', None)
    
    print(f"[*] Loading dataset from '{data_path}'...")
    df = pd.read_csv(data_path)
    
    drop_cols = ['entity_id', 'device_fingerprint', 'attack_type', 'label']
    df_features = df.drop(columns=[c for c in drop_cols if c in df.columns])
    
    if imputer:
        X_imputed = imputer.transform(df_features.values)
    else:
        X_imputed = df_features.values
        
    print("[*] Inferring model attack probabilities...")
    probs = model.predict_proba(X_imputed)[:, 1]
    
    risk_scores = []
    risk_tiers = []
    actions = []
    
    for i, row in df.iterrows():
        p = probs[i]
        hist_trust = row.get('adapted_trust_score', 0.90)
        d_risk = row.get('device_risk', 0.05)
        t_speed = row.get('travel_speed_kmh', 0.0)
        vpn = row.get('vpn_detection', 0)
        tor = row.get('tor_detection', 0)
        mfa = row.get('mfa_used', 1)
        fails = row.get('failed_attempts', 0)
        hr = row.get('hour_of_day', 12)
        
        score, tier, act = calculate_enterprise_risk_score(
            p, hist_trust, d_risk, t_speed, vpn, tor, mfa, fails, hr
        )
        risk_scores.append(score)
        risk_tiers.append(tier)
        actions.append(act)
        
    df['ml_probability'] = probs
    df['enterprise_risk_score'] = risk_scores
    df['risk_tier'] = risk_tiers
    df['automated_action'] = actions
    
    df.to_csv(output_path, index=False)
    print(f"[+] Saved risk-scored telemetry to '{output_path}'.")
    
    print("\n" + "="*70)
    print("              ENTERPRISE RISK TIER DISTRIBUTION")
    print("="*70)
    print(df['risk_tier'].value_counts())
    print("="*70)

if __name__ == "__main__":
    batch_process_risk_scores()
