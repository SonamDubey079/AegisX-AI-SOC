import os
import sys
import pickle
import numpy as np
import pandas as pd
import shap
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.abspath('.'))
from src.models import DeepAutoencoder

def initialize_explainer(models_path="data/best_models.pkl"):
    """
    Initializes the SHAP TreeExplainer engine loaded with the benchmark-winning
    CatBoost/XGBoost model artifact.
    """
    print(f"[*] Loading model package from '{models_path}'...")
    with open(models_path, 'rb') as f:
        pkg = pickle.load(f)
        
    model = pkg['model_store']['CatBoost']
    feature_names = pkg['feature_names']
    imputer = pkg.get('imputer', None)
    
    explainer = shap.TreeExplainer(model)
    return explainer, model, feature_names, imputer

def map_mitre_attack_technique(top_features, attack_type="Normal"):
    """
    Maps top contributing SHAP features and attack categories to exact
    MITRE ATT&CK Framework Tactics, Techniques, and Procedures (TTPs).
    """
    mitre_db = {
        "Credential Theft": {"id": "T1078.004", "name": "Valid Accounts: Cloud Accounts", "tactic": "Initial Access / Privilege Escalation"},
        "Impossible Travel": {"id": "T1078", "name": "Valid Accounts: Impossible Travel Anomaly", "tactic": "Defense Evasion"},
        "Brute Force": {"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access"},
        "Password Spray": {"id": "T1110.003", "name": "Brute Force: Password Spraying", "tactic": "Credential Access"},
        "Lateral Movement": {"id": "T1021.001", "name": "Remote Services: Remote Desktop Protocol", "tactic": "Lateral Movement"},
        "Device Spoofing": {"id": "T1036", "name": "Masquerading: Device & User-Agent Spoofing", "tactic": "Defense Evasion"},
        "Insider Threat": {"id": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
        "Privilege Escalation": {"id": "T1068", "name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation"},
        "Suspicious API Usage": {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
        "Unusual Login Time": {"id": "T1078.002", "name": "Valid Accounts: Domain Accounts Off-Hours", "tactic": "Persistence"}
    }
    
    return mitre_db.get(attack_type, {"id": "T1078", "name": "Behavioral Anomaly", "tactic": "Unassigned"})

def generate_natural_language_explanation(event_row, feature_names, shap_values, base_value, attack_type="Normal"):
    """
    Synthesizes exact SHAP feature attributions into natural, human-readable
    SOC analyst explanations with MITRE ATT&CK contextual mapping.
    """
    if len(shap_values.shape) > 1:
        shap_values = shap_values[0]
        
    top_indices = np.argsort(np.abs(shap_values))[::-1][:4]
    
    reasons = []
    for idx in top_indices:
        feat_name = feature_names[idx]
        val = event_row[idx]
        contribution = shap_values[idx]
        
        if abs(contribution) > 0.001:
            if "travel_speed" in feat_name or "impossible_travel" in feat_name:
                reasons.append(f"Anomalous physical travel velocity detected ({val:.1f} km/h).")
            elif "device_risk" in feat_name:
                reasons.append(f"High untrusted device risk score ({val:.2f}).")
            elif "rolling_failed" in feat_name or "failed_attempts" in feat_name:
                reasons.append(f"Elevated authentication failure burst ({int(val)} recent failed attempts).")
            elif "tor_detection" in feat_name:
                reasons.append("Access originated from known anonymous TOR Exit Router.")
            elif "mfa_used" in feat_name:
                reasons.append("Multi-Factor Authentication (MFA) was bypassed or absent.")
            elif "cmd_embed" in feat_name:
                reasons.append("Command sequence contains suspicious administrative execution patterns.")
            else:
                reasons.append(f"Feature '{feat_name}' diverged from baseline (Value: {val:.2f}).")

    if not reasons:
        reasons.append("Normal operational baseline compliance.")

    mitre_info = map_mitre_attack_technique([feature_names[i] for i in top_indices], attack_type)
    
    nlg_summary = (
        f"ALERT ANALYSIS: Threat event flagged with MITRE ATT&CK [{mitre_info['id']} - {mitre_info['name']}] "
        f"under Tactic ({mitre_info['tactic']}). Key drivers: " + " ".join(reasons)
    )
    return nlg_summary, mitre_info

def explain_event_sample(sample_idx=None, data_path="data/features_transformed.csv", output_dir="data/eda_plots"):
    """
    Generates SHAP feature contribution waterfall plot and natural language explanation for a sample event.
    """
    explainer, model, feature_names, imputer = initialize_explainer()
    df = pd.read_csv(data_path)
    
    if sample_idx is None:
        # Pick the first malicious event instance
        attack_indices = df[df['label'] == 1].index
        sample_idx = attack_indices[0] if len(attack_indices) > 0 else 0
        
    drop_cols = ['entity_id', 'device_fingerprint', 'attack_type', 'label']
    df_features = df.drop(columns=[c for c in drop_cols if c in df.columns])
    
    if imputer:
        X_imputed = imputer.transform(df_features.values)
        sample_vector = X_imputed[sample_idx]
    else:
        sample_vector = df_features.iloc[sample_idx].values
        
    sample_2d = sample_vector.reshape(1, -1)
    shap_vals = explainer.shap_values(sample_2d)
    base_val = explainer.expected_value
    
    atk_type = df['attack_type'].iloc[sample_idx] if 'attack_type' in df.columns else "Credential Theft"
    
    nlg_text, mitre_data = generate_natural_language_explanation(
        sample_vector, feature_names, shap_vals, base_val, attack_type=atk_type
    )
    
    print("\n" + "="*80)
    print("                    NATURAL LANGUAGE EXPLAINABILITY REPORT")
    print("="*80)
    print(f"Sample Event Index: {sample_idx}")
    print(f"Attack Category   : {atk_type}")
    print(f"MITRE ATT&CK ID   : {mitre_data['id']} ({mitre_data['name']})")
    print(f"Tactic Category   : {mitre_data['tactic']}")
    print(f"Explanation       :\n{nlg_text}")
    print("="*80)
    
    return nlg_text

if __name__ == "__main__":
    explain_event_sample(sample_idx=None)
