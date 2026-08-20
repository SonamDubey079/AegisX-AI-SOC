import os
import sys

sys.path.insert(0, os.path.abspath('.'))
from src.models import DeepAutoencoder
from src.streaming import load_detection_artifacts, predict_security_event, SecurityEventPayload

def test_inference_pipeline():
    print("[*] Testing FastAPI real-time threat inference pipeline...")
    load_detection_artifacts()
    
    payload = SecurityEventPayload(
        entity_id="USR-9999",
        entity_type="user",
        latitude=55.7558,
        longitude=37.6173,
        travel_speed_kmh=950.0,
        device_risk=0.89,
        vpn_detection=0,
        tor_detection=1,
        mfa_used=0,
        failed_attempts=12,
        session_duration=20.0,
        hour_of_day=3,
        day_of_week=1,
        historical_trust_score=0.92,
        command_sequence="login -> sudo_su_root -> dump_credentials"
    )
    
    response = predict_security_event(payload)
    print("\n" + "="*70)
    print("           REAL-TIME STREAMING INFERENCE RESPONSE METRICS")
    print("="*70)
    print(f"Entity ID         : {response.entity_id}")
    print(f"Is Anomaly        : {response.is_anomaly}")
    print(f"ML Probability    : {response.ml_probability}")
    print(f"Risk Score (0-100): {response.enterprise_risk_score} ({response.risk_tier})")
    print(f"SOAR Action       : {response.automated_action}")
    print(f"MITRE ATT&CK ID   : {response.mitre_attack_id} ({response.mitre_tactic})")
    print(f"Inference Latency : {response.inference_latency_ms} ms")
    print(f"Explanation       : {response.explanation}")
    print("="*70)
    print("[+] Test completed successfully!")

if __name__ == "__main__":
    test_inference_pipeline()
