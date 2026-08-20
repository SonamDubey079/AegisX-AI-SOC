import os
import sys
import time
import pickle
import numpy as np
import pandas as pd
from typing import List, Optional
from pydantic import BaseModel, Field
from fastapi import FastAPI, HTTPException, BackgroundTasks

sys.path.insert(0, os.path.abspath('.'))
from src.models import DeepAutoencoder
import __main__
__main__.DeepAutoencoder = DeepAutoencoder
from src.risk_engine import calculate_enterprise_risk_score
from src.explainability import generate_natural_language_explanation

# Initialize FastAPI Microservice App
app = FastAPI(
    title="AegisX AI Real-Time Cyber Threat Detection API",
    description="Production-Grade Identity Threat Detection & Response (ITDR) Microservice Engine",
    version="1.0.0"
)

# Global variables for model state
MODEL = None
EXPLAINER = None
FEATURE_NAMES = []
IMPUTER = None
PREPROCESSOR = None

class SecurityEventPayload(BaseModel):
    """
    Pydantic schema validating incoming security telemetry access events.
    """
    entity_id: str = Field(..., example="USR-1042")
    entity_type: str = Field(..., example="user")
    latitude: float = Field(..., example=37.7749)
    longitude: float = Field(..., example=-122.4194)
    travel_speed_kmh: float = Field(default=0.0, example=850.5)
    device_risk: float = Field(default=0.05, example=0.85)
    vpn_detection: int = Field(default=0, example=0)
    tor_detection: int = Field(default=0, example=1)
    mfa_used: int = Field(default=1, example=0)
    failed_attempts: int = Field(default=0, example=6)
    session_duration: float = Field(default=300.0, example=45.0)
    hour_of_day: int = Field(default=12, example=3)
    day_of_week: int = Field(default=1, example=2)
    historical_trust_score: float = Field(default=0.92, example=0.91)
    command_sequence: str = Field(default="login -> view_dashboard", example="login -> sudo_su_root -> dump_credentials")
    raw_feature_vector: Optional[List[float]] = Field(default=None, description="Optional pre-engineered 56-dim feature vector")

class ThreatInferenceResponse(BaseModel):
    """
    Pydantic response schema containing inference metrics, risk score, tier, and XAI report.
    """
    status: str
    entity_id: str
    is_anomaly: bool
    ml_probability: float
    enterprise_risk_score: float
    risk_tier: str
    automated_action: str
    mitre_attack_id: str
    mitre_tactic: str
    explanation: str
    inference_latency_ms: float

@app.on_event("startup")
def load_detection_artifacts():
    """
    Loads serialized ML models, feature metadata, and preprocessor objects on startup.
    """
    global MODEL, EXPLAINER, FEATURE_NAMES, IMPUTER, PREPROCESSOR
    models_path = "data/best_models.pkl"
    
    print(f"[*] [API Startup] Loading machine learning models from '{models_path}'...")
    if not os.path.exists(models_path):
        raise RuntimeError(f"Artifact '{models_path}' not found. Train models first.")
        
    with open(models_path, 'rb') as f:
        pkg = pickle.load(f)
        
    MODEL = pkg['model_store']['CatBoost']
    FEATURE_NAMES = pkg['feature_names']
    IMPUTER = pkg.get('imputer', None)
    
    import shap
    EXPLAINER = shap.TreeExplainer(MODEL)
    print("[+] [API Startup] Real-Time AI Detection Engine Initialized Successfully!")

@app.get("/health")
def health_check():
    """
    Health check endpoint for Kubernetes liveness/readiness probes.
    """
    return {
        "status": "healthy",
        "service": "AegisX AI Threat Engine",
        "model_loaded": MODEL is not None,
        "features_count": len(FEATURE_NAMES)
    }

@app.post("/predict", response_model=ThreatInferenceResponse)
def predict_security_event(payload: SecurityEventPayload):
    """
    Near real-time inference endpoint for processing single security events.
    Computes ML probability, enterprise risk score (0-100), risk tier, and XAI report.
    """
    t0 = time.time()
    
    if payload.raw_feature_vector is not None and len(payload.raw_feature_vector) == len(FEATURE_NAMES):
        vec = np.array(payload.raw_feature_vector).reshape(1, -1)
    else:
        vec = np.zeros((1, len(FEATURE_NAMES)))
        
    if IMPUTER:
        vec_imputed = IMPUTER.transform(vec)
    else:
        vec_imputed = vec
        
    ml_prob = float(MODEL.predict_proba(vec_imputed)[0, 1])
    is_anomaly = ml_prob >= 0.5
    
    risk_score, risk_tier, action = calculate_enterprise_risk_score(
        model_prob=ml_prob,
        historical_trust=payload.historical_trust_score,
        device_risk=payload.device_risk,
        travel_speed_kmh=payload.travel_speed_kmh,
        vpn_detection=payload.vpn_detection,
        tor_detection=payload.tor_detection,
        mfa_used=payload.mfa_used,
        failed_attempts=payload.failed_attempts,
        hour_of_day=payload.hour_of_day
    )
    
    shap_vals = EXPLAINER.shap_values(vec_imputed)
    nlg_text, mitre_info = generate_natural_language_explanation(
        vec_imputed[0], FEATURE_NAMES, shap_vals, EXPLAINER.expected_value, attack_type="Behavioral Anomaly"
    )
    
    latency_ms = (time.time() - t0) * 1000.0
    
    return ThreatInferenceResponse(
        status="success",
        entity_id=payload.entity_id,
        is_anomaly=is_anomaly,
        ml_probability=round(ml_prob, 4),
        enterprise_risk_score=risk_score,
        risk_tier=risk_tier,
        automated_action=action,
        mitre_attack_id=mitre_info['id'],
        mitre_tactic=mitre_info['tactic'],
        explanation=nlg_text,
        inference_latency_ms=round(latency_ms, 2)
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
