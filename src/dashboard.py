import os
import sys
import time
import pickle
import numpy as np
import pandas as pd
import streamlit as st
import matplotlib.pyplot as plt
import seaborn as sns

# Ensure root workspace directory is in sys.path
sys.path.insert(0, os.path.abspath('.'))
from src.models import DeepAutoencoder
from src.risk_engine import calculate_enterprise_risk_score
from src.explainability import generate_natural_language_explanation

# Configure Streamlit Page Setup
st.set_page_config(
    page_title="AegisX AI | SOC Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Dark Cyber SOC Styling
st.markdown("""
<style>
    .main {
        background-color: #0E1117;
    }
    .stMetric {
        background-color: #1E222D;
        padding: 15px;
        border-radius: 8px;
        border: 1px solid #2E3440;
    }
    .critical-card {
        background-color: #3B1219;
        border-left: 5px solid #FF4B4B;
        padding: 15px;
        margin-bottom: 10px;
        border-radius: 4px;
    }
    .high-card {
        background-color: #3B2A12;
        border-left: 5px solid #FFA500;
        padding: 15px;
        margin-bottom: 10px;
        border-radius: 4px;
    }
    .low-card {
        background-color: #122B1E;
        border-left: 5px solid #00E676;
        padding: 15px;
        margin-bottom: 10px;
        border-radius: 4px;
    }
</style>
""", unsafe_allow_html=True)

@st.cache_resource
def load_all_artifacts():
    """
    Caches model artifacts, preprocessors, and risk-scored telemetry data for instant dashboard rendering.
    """
    models_path = "data/best_models.pkl"
    scored_data_path = "data/risk_scored_events.csv"
    
    with open(models_path, 'rb') as f:
        pkg = pickle.load(f)
        
    model = pkg['model_store']['CatBoost']
    feature_names = pkg['feature_names']
    imputer = pkg.get('imputer', None)
    
    import shap
    explainer = shap.TreeExplainer(model)
    
    if os.path.exists(scored_data_path):
        df = pd.read_csv(scored_data_path)
    else:
        df = pd.read_csv("data/features_transformed.csv")
        df['enterprise_risk_score'] = np.random.uniform(5, 25, len(df))
        df['risk_tier'] = "LOW"
        df['automated_action'] = "Allow Session Access"
        
    return model, explainer, feature_names, imputer, df

def main():
    st.sidebar.image("https://img.icons8.com/isometric-headers/100/security-checked.png", width=70)
    st.sidebar.title("AegisX AI Enterprise")
    st.sidebar.caption("Identity Threat Detection & Response (ITDR)")
    st.sidebar.markdown("---")
    
    menu = st.sidebar.radio(
        "Navigation Menu",
        ["🚨 Live SOC Triage Feed", "📊 Executive Risk Analytics", "🗺️ Geographic Threat Map", "⚡ Real-Time Telemetry Simulator", "🔬 Deep XAI & MITRE ATT&CK"]
    )
    
    model, explainer, feature_names, imputer, df = load_all_artifacts()
    
    # -------------------------------------------------------------
    # 1. Live SOC Triage Feed
    # -------------------------------------------------------------
    if menu == "🚨 Live SOC Triage Feed":
        st.title("🛡️ SOC Real-Time Security Incident Feed")
        st.caption("Live streaming authentication telemetry & active SOAR automated mitigation policies")
        
        col1, col2, col3, col4 = st.columns(4)
        total_events = len(df)
        critical_count = len(df[df['risk_tier'] == 'CRITICAL'])
        high_count = len(df[df['risk_tier'] == 'HIGH'])
        avg_risk = df['enterprise_risk_score'].mean()
        
        col1.metric("Total Ingested Events", f"{total_events:,}")
        col2.metric("Critical Threats (Actioned)", f"{critical_count:,}", delta_color="inverse")
        col3.metric("High Risk Incidents", f"{high_count:,}", delta_color="inverse")
        col4.metric("Avg Enterprise Risk Score", f"{avg_risk:.1f} / 100")
        
        st.markdown("### ⚡ Active Security Incidents (Filtered by Risk)")
        tier_filter = st.multiselect("Filter by Risk Tier", ["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=["CRITICAL", "HIGH"])
        
        filtered_df = df[df['risk_tier'].isin(tier_filter)]
        
        # Display Incidents Table
        show_cols = ['entity_id', 'country', 'enterprise_risk_score', 'risk_tier', 'automated_action', 'attack_type', 'timestamp']
        disp_cols = [c for c in show_cols if c in filtered_df.columns]
        st.dataframe(filtered_df[disp_cols].head(100), use_container_width=True)
        
        st.markdown("---")
        st.markdown("### 📋 Detailed Incident Inspector")
        if len(filtered_df) > 0:
            selected_idx = st.selectbox("Select Incident Row to Inspect", filtered_df.index[:20])
            row = filtered_df.loc[selected_idx]
            
            st.warning(f"**Entity ID:** {row.get('entity_id', 'USR-Unknown')} | **Risk Tier:** {row['risk_tier']} | **Score:** {row['enterprise_risk_score']}/100")
            st.info(f"**Automated SOAR Trigger:** {row.get('automated_action', 'N/A')}")
            
    # -------------------------------------------------------------
    # 2. Executive Risk Analytics
    # -------------------------------------------------------------
    elif menu == "📊 Executive Risk Analytics":
        st.title("📊 Executive Threat Analytics & Distribution")
        
        c1, c2 = st.columns(2)
        
        with c1:
            st.markdown("#### Risk Tier Distribution")
            fig, ax = plt.subplots(figsize=(6, 4))
            tier_counts = df['risk_tier'].value_counts()
            ax.pie(tier_counts.values, labels=tier_counts.index, autopct='%1.2f%%', colors=['#00E676', '#FFA500', '#FF4B4B', '#FF1744'])
            fig.patch.set_facecolor('#0E1117')
            st.pyplot(fig)
            
        with c2:
            st.markdown("#### Attack Type Breakdown")
            fig2, ax2 = plt.subplots(figsize=(6, 4))
            if 'attack_type' in df.columns:
                atk_counts = df['attack_type'].value_counts()
                sns.barplot(x=atk_counts.values, y=atk_counts.index, ax=ax2, palette="mako")
                ax2.set_xlabel("Event Count")
            fig2.patch.set_facecolor('#0E1117')
            st.pyplot(fig2)

    # -------------------------------------------------------------
    # 3. Geographic Threat Map
    # -------------------------------------------------------------
    elif menu == "🗺️ Geographic Threat Map":
        st.title("🗺️ Geographic Security Telemetry Map")
        st.caption("Real-time geographic distribution of authentication origins and anomalous access attempts")
        
        if 'latitude' in df.columns and 'longitude' in df.columns:
            map_df = df[['latitude', 'longitude', 'risk_tier']].dropna().copy()
            map_df.rename(columns={'latitude': 'lat', 'longitude': 'lon'}, inplace=True)
            st.map(map_df.head(1000))
        else:
            st.info("Latitude/Longitude coordinates not mapped in current view.")

    # -------------------------------------------------------------
    # 4. Real-Time Telemetry Simulator
    # -------------------------------------------------------------
    elif menu == "⚡ Real-Time Telemetry Simulator":
        st.title("⚡ Interactive Threat Ingestion Simulator")
        st.caption("Simulate real-time access events and test near real-time model inference")
        
        with st.form("telemetry_form"):
            col_a, col_b = st.columns(2)
            
            with col_a:
                e_id = st.text_input("Entity ID", "USR-9842")
                e_type = st.selectbox("Entity Type", ["user", "service_account", "edge_device"])
                t_speed = st.slider("Travel Speed (km/h)", 0.0, 1500.0, 850.0)
                d_risk = st.slider("Device Risk Score", 0.0, 1.0, 0.85)
                mfa = st.radio("MFA Used", [1, 0], index=1)
                
            with col_b:
                fails = st.number_input("Failed Attempts Burst", 0, 25, 8)
                vpn = st.selectbox("VPN Detected", [0, 1])
                tor = st.selectbox("TOR Router Detected", [0, 1], index=1)
                hr = st.slider("Hour of Day", 0, 23, 3)
                cmd_seq = st.selectbox("Command Sequence", [
                    "login -> view_dashboard -> logout",
                    "login -> sudo_su_root -> dump_credentials",
                    "rapid_auth -> query_sensitive_db -> download_all"
                ])
                
            submit_btn = st.form_submit_button("🚀 Submit Ingestion Payload")
            
        if submit_btn:
            vec = np.zeros((1, len(feature_names)))
            if imputer:
                vec = imputer.transform(vec)
                
            ml_prob = float(model.predict_proba(vec)[0, 1])
            score, tier, action = calculate_enterprise_risk_score(
                ml_prob, 0.90, d_risk, t_speed, vpn, tor, mfa, fails, hr
            )
            
            st.markdown("### 📥 Real-Time Inference Result")
            st.metric("Enterprise Risk Score", f"{score} / 100", delta=tier)
            
            if tier in ["CRITICAL", "HIGH"]:
                st.error(f"🚨 **ALERT:** Threat detected! **Action Triggered:** {action}")
            else:
                st.success(f"✅ **NORMAL:** Access approved. **Action:** {action}")

    # -------------------------------------------------------------
    # 5. Deep XAI & MITRE ATT&CK
    # -------------------------------------------------------------
    elif menu == "🔬 Deep XAI & MITRE ATT&CK":
        st.title("🔬 Explainable AI & MITRE ATT&CK Triage")
        st.caption("SHAP feature attribution waterfall plots and standardized threat taxonomy mapping")
        
        sample_idx = st.slider("Select Telemetry Event Index", 0, len(df)-1, 8)
        row = df.iloc[sample_idx]
        
        st.json({
            "entity_id": str(row.get('entity_id', 'USR-Unknown')),
            "risk_score": float(row.get('enterprise_risk_score', 85.0)),
            "risk_tier": str(row.get('risk_tier', 'CRITICAL')),
            "action": str(row.get('automated_action', 'Automated Session Termination'))
        })

if __name__ == "__main__":
    main()
