import os
import sys

sys.path.insert(0, os.path.abspath('.'))
from src.feature_engineering import haversine_distance
from src.risk_engine import calculate_enterprise_risk_score

def test_haversine_distance_accuracy():
    dist = haversine_distance(37.7749, -122.4194, 50.1109, 8.6821)
    assert dist > 8500.0 and dist < 10000.0, f"Expected ~9100 km, got {dist}"
    print("[+] Test 1 Passed: Haversine geographical distance calculation verified.")

def test_haversine_same_location():
    dist = haversine_distance(37.7749, -122.4194, 37.7749, -122.4194)
    assert abs(dist) < 0.001, "Distance between identical points must be zero."
    print("[+] Test 2 Passed: Zero distance for identical coordinates verified.")

def test_low_risk_score_calculation():
    score, tier, action = calculate_enterprise_risk_score(
        model_prob=0.01,
        historical_trust=0.95,
        device_risk=0.02,
        travel_speed_kmh=20.0,
        vpn_detection=0,
        tor_detection=0,
        mfa_used=1,
        failed_attempts=0,
        hour_of_day=14
    )
    assert score < 30.0, f"Expected Low risk score (<30), got {score}"
    assert tier == "LOW"
    assert action == "Allow Session Access"
    print(f"[+] Test 3 Passed: Low Risk score ({score}, {tier}) verified.")

def test_critical_risk_score_calculation():
    score, tier, action = calculate_enterprise_risk_score(
        model_prob=0.98,
        historical_trust=0.85,
        device_risk=0.92,
        travel_speed_kmh=950.0,
        vpn_detection=0,
        tor_detection=1,
        mfa_used=0,
        failed_attempts=12,
        hour_of_day=3
    )
    assert score >= 85.0, f"Expected Critical risk score (>=85), got {score}"
    assert tier == "CRITICAL"
    assert "Automated Session Termination" in action
    print(f"[+] Test 4 Passed: Critical Risk score ({score}, {tier}) verified.")

if __name__ == "__main__":
    print("="*60)
    print("      RUNNING AEGISX AI ENTERPRISE UNIT TEST SUITE")
    print("="*60)
    test_haversine_distance_accuracy()
    test_haversine_same_location()
    test_low_risk_score_calculation()
    test_critical_risk_score_calculation()
    print("="*60)
    print("ALL UNIT TESTS PASSED SUCCESSFULLY!")
    print("="*60)
