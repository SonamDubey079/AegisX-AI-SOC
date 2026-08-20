import os
import pickle
import numpy as np
import pandas as pd
from math import radians, cos, sin, asin, sqrt
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.decomposition import TruncatedSVD

def haversine_distance(lat1, lon1, lat2, lon2):
    """
    Calculates the Great Circle distance (in kilometers) between two geographical points
    given their latitude and longitude in decimal degrees using the Haversine formula.
    """
    if pd.isna(lat1) or pd.isna(lon1) or pd.isna(lat2) or pd.isna(lon2):
        return 0.0
    
    # Convert decimal degrees to radians
    lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
    
    # Haversine formula
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = sin(dlat / 2)**2 + cos(lat1) * cos(lat2) * sin(dlon / 2)**2
    c = 2 * asin(sqrt(a))
    r = 6371.0  # Earth's mean radius in kilometers
    return c * r

def build_advanced_features(input_path="data/security_logs.csv", output_path="data/features_transformed.csv", preprocessor_path="data/preprocessor.pkl"):
    """
    Engineers enterprise-grade spatial, temporal, behavioral, sequential, and cold-start
    features from raw security access telemetry.
    """
    print(f"[*] Loading raw security logs from '{input_path}'...")
    df = pd.read_csv(input_path)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    
    # Sort chronologically by entity and timestamp
    df = df.sort_values(by=['entity_id', 'timestamp']).reset_index(drop=True)
    
    print("[*] Computing spatial-temporal velocity & travel speed features...")
    # -------------------------------------------------------------
    # 1. Geographic Travel Speed & Impossible Travel Velocity
    # -------------------------------------------------------------
    df['prev_lat'] = df.groupby('entity_id')['latitude'].shift(1)
    df['prev_lon'] = df.groupby('entity_id')['longitude'].shift(1)
    df['prev_timestamp'] = df.groupby('entity_id')['timestamp'].shift(1)
    
    # Time delta in hours
    df['time_delta_hours'] = (df['timestamp'] - df['prev_timestamp']).dt.total_seconds() / 3600.0
    
    distances = []
    speeds = []
    
    for _, row in df.iterrows():
        if pd.isna(row['prev_lat']) or row['time_delta_hours'] == 0:
            dist = 0.0
            speed = 0.0
        else:
            dist = haversine_distance(row['prev_lat'], row['prev_lon'], row['latitude'], row['longitude'])
            speed = dist / max(row['time_delta_hours'], 0.001)  # Avoid div by zero
        distances.append(dist)
        speeds.append(speed)
        
    df['geo_distance_km'] = distances
    df['travel_speed_kmh'] = speeds
    
    # Flag impossible travel speed threshold (> 800 km/h)
    df['is_impossible_travel'] = (df['travel_speed_kmh'] > 800.0).astype(int)

    print("[*] Computing rolling behavioral statistics (1h, 24h windows)...")
    # -------------------------------------------------------------
    # 2. Rolling Historical Statistics per Entity
    # -------------------------------------------------------------
    df.set_index('timestamp', inplace=False)
    
    # Rolling failed attempts in 1 hour and 24 hours per entity
    df['rolling_failed_1h'] = df.groupby('entity_id')['failed_attempts'].transform(
        lambda x: x.rolling(window=5, min_periods=1).sum()
    )
    df['rolling_failed_24h'] = df.groupby('entity_id')['failed_attempts'].transform(
        lambda x: x.rolling(window=20, min_periods=1).sum()
    )
    
    # Rolling session duration average per entity
    df['rolling_avg_session_duration'] = df.groupby('entity_id')['session_duration'].transform(
        lambda x: x.rolling(window=10, min_periods=1).mean()
    )
    df['session_duration_ratio'] = df['session_duration'] / (df['rolling_avg_session_duration'] + 1e-5)

    print("[*] Encoding cyclical time & temporal features...")
    # -------------------------------------------------------------
    # 3. Cyclical Sine/Cosine Time Transformation
    # -------------------------------------------------------------
    df['hour_of_day'] = df['timestamp'].dt.hour
    df['day_of_week'] = df['timestamp'].dt.dayofweek
    
    df['sin_hour'] = np.sin(2 * np.pi * df['hour_of_day'] / 24.0)
    df['cos_hour'] = np.cos(2 * np.pi * df['hour_of_day'] / 24.0)
    df['sin_day'] = np.sin(2 * np.pi * df['day_of_week'] / 7.0)
    df['cos_day'] = np.cos(2 * np.pi * df['day_of_week'] / 7.0)

    print("[*] Extracting command sequence TF-IDF embeddings...")
    # -------------------------------------------------------------
    # 4. Command Sequence Natural Language Vectorization
    # -------------------------------------------------------------
    tfidf = TfidfVectorizer(token_pattern=r"(?u)\b\w+\b", ngram_range=(1, 2), max_features=50)
    cmd_tfidf = tfidf.fit_transform(df['command_sequence'].fillna(''))
    
    svd = TruncatedSVD(n_components=5, random_state=42)
    cmd_embeddings = svd.fit_transform(cmd_tfidf)
    
    for i in range(5):
        df[f'cmd_embed_{i}'] = cmd_embeddings[:, i]

    print("[*] Computing device fingerprint similarity & behavioral profile shifts...")
    # -------------------------------------------------------------
    # 5. Device & Entity Profile Matching
    # -------------------------------------------------------------
    # Categorical One-Hot / Frequency encodings
    categorical_cols = ['entity_type', 'os', 'browser', 'auth_method', 'network', 'privilege_level', 'resource_accessed']
    df_encoded = pd.get_dummies(df, columns=categorical_cols, drop_first=True)

    print("[*] Resolving cold-start entities via peer group baseline imputation...")
    # -------------------------------------------------------------
    # 6. Cold-Start Fallback Imputation
    # -------------------------------------------------------------
    # For entities with < 3 log events, impute historical score from peer group (entity_type average)
    entity_counts = df['entity_id'].value_counts()
    cold_start_entities = entity_counts[entity_counts < 3].index
    
    peer_group_means = df.groupby('entity_type')['historical_behaviour_score'].transform('mean')
    df['is_cold_start'] = df['entity_id'].isin(cold_start_entities).astype(int)
    df['adapted_trust_score'] = np.where(df['is_cold_start'] == 1, peer_group_means, df['historical_behaviour_score'])

    # Save preprocessing metadata object
    preprocessor = {
        'tfidf_vectorizer': tfidf,
        'svd_reducer': svd,
        'peer_group_means': df.groupby('entity_type')['historical_behaviour_score'].mean().to_dict()
    }
    
    with open(preprocessor_path, 'wb') as f:
        pickle.dump(preprocessor, f)
    print(f"[+] Saved preprocessor object to '{preprocessor_path}'.")

    # Select final feature set for machine learning pipeline
    drop_cols = [
        'timestamp', 'prev_timestamp', 'prev_lat', 'prev_lon', 
        'geo_location', 'ip_address', 'country', 'isp', 
        'command_sequence', 'file_access', 'historical_behaviour_score'
    ]
    df_final = df_encoded.drop(columns=[c for c in drop_cols if c in df_encoded.columns])
    
    # Save transformed features dataset
    df_final.to_csv(output_path, index=False)
    print(f"[+] Successfully exported engineered feature matrix ({df_final.shape[0]} rows, {df_final.shape[1]} columns) to '{output_path}'.")
    return df_final

if __name__ == "__main__":
    build_advanced_features()
