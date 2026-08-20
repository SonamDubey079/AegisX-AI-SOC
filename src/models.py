import os
import pickle
import time
import numpy as np
import pandas as pd

from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, precision_recall_curve, auc
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.neighbors import LocalOutlierFactor
from sklearn.impute import SimpleImputer

import xgboost as xgb
import lightgbm as lgb
import catboost as cb

import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset

np.random.seed(42)
torch.manual_seed(42)

class DeepAutoencoder(nn.Module):
    """
    Deep Autoencoder PyTorch architecture for unsupervised anomaly detection
    via reconstruction loss thresholding.
    """
    def __init__(self, input_dim):
        super(DeepAutoencoder, self).__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.BatchNorm1d(16),
            nn.ReLU(),
            nn.Linear(16, 8)
        )
        self.decoder = nn.Sequential(
            nn.Linear(8, 16),
            nn.BatchNorm1d(16),
            nn.ReLU(),
            nn.Linear(16, 32),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.Linear(32, input_dim)
        )

    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded

def train_and_evaluate_models(data_path="data/features_transformed.csv", models_output_path="data/best_models.pkl"):
    """
    Trains, tunes, and evaluates multi-modal ML algorithms (Unsupervised Anomaly Detectors,
    Gradient Boosted Trees, and Deep PyTorch Autoencoders) on imbalanced security telemetry.
    """
    print(f"[*] Loading feature matrix from '{data_path}'...")
    df = pd.read_csv(data_path)
    
    # Drop string/meta columns
    drop_meta = ['entity_id', 'device_fingerprint', 'attack_type']
    df_clean = df.drop(columns=[c for c in drop_meta if c in df.columns])
    
    X_raw = df_clean.drop(columns=['label']).values
    y = df_clean['label'].astype(int).values
    feature_names = [c for c in df_clean.columns if c != 'label']
    
    # Impute missing values / NaNs
    imputer = SimpleImputer(strategy='median')
    X = imputer.fit_transform(X_raw)
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.20, random_state=42, stratify=y)
    
    print(f"[*] Train set shape: {X_train.shape}, Test set shape: {X_test.shape}")
    print(f"[*] Class imbalance ratio in Train set: Normal={np.sum(y_train==0)}, Anomaly={np.sum(y_train==1)}")

    results = []
    model_store = {}

    scale_pos_weight = float(np.sum(y_train == 0)) / np.sum(y_train == 1)
    
    # -------------------------------------------------------------
    # 1. Isolation Forest
    # -------------------------------------------------------------
    print("[*] Training Model 1/7: Isolation Forest...")
    t0 = time.time()
    iso = IsolationForest(n_estimators=100, contamination=0.025, random_state=42, n_jobs=-1)
    iso.fit(X_train)
    iso_preds = np.where(iso.predict(X_test) == -1, 1, 0)
    iso_scores = -iso.score_samples(X_test)
    latency = (time.time() - t0) / len(X_test) * 1000
    
    prec = precision_score(y_test, iso_preds)
    rec = recall_score(y_test, iso_preds)
    f1 = f1_score(y_test, iso_preds)
    roc = roc_auc_score(y_test, iso_scores)
    pr_p, pr_r, _ = precision_recall_curve(y_test, iso_scores)
    pr_auc = auc(pr_r, pr_p)
    results.append({"Model": "Isolation Forest", "Precision": prec, "Recall": rec, "F1-Score": f1, "ROC-AUC": roc, "PR-AUC": pr_auc, "Latency (ms)": latency})
    model_store["IsolationForest"] = iso

    # -------------------------------------------------------------
    # 2. Local Outlier Factor
    # -------------------------------------------------------------
    print("[*] Training Model 2/7: Local Outlier Factor...")
    t0 = time.time()
    lof = LocalOutlierFactor(n_neighbors=20, contamination=0.025, novelty=True, n_jobs=-1)
    lof.fit(X_train)
    lof_preds = np.where(lof.predict(X_test) == -1, 1, 0)
    lof_scores = -lof.score_samples(X_test)
    latency = (time.time() - t0) / len(X_test) * 1000
    
    prec = precision_score(y_test, lof_preds)
    rec = recall_score(y_test, lof_preds)
    f1 = f1_score(y_test, lof_preds)
    roc = roc_auc_score(y_test, lof_scores)
    pr_p, pr_r, _ = precision_recall_curve(y_test, lof_scores)
    pr_auc = auc(pr_r, pr_p)
    results.append({"Model": "Local Outlier Factor", "Precision": prec, "Recall": rec, "F1-Score": f1, "ROC-AUC": roc, "PR-AUC": pr_auc, "Latency (ms)": latency})
    model_store["LOF"] = lof

    # -------------------------------------------------------------
    # 3. Random Forest Classifier
    # -------------------------------------------------------------
    print("[*] Training Model 3/7: Random Forest Classifier...")
    t0 = time.time()
    rf = RandomForestClassifier(n_estimators=100, class_weight='balanced', random_state=42, n_jobs=-1)
    rf.fit(X_train, y_train)
    rf_probs = rf.predict_proba(X_test)[:, 1]
    rf_preds = (rf_probs >= 0.5).astype(int)
    latency = (time.time() - t0) / len(X_test) * 1000
    
    prec = precision_score(y_test, rf_preds)
    rec = recall_score(y_test, rf_preds)
    f1 = f1_score(y_test, rf_preds)
    roc = roc_auc_score(y_test, rf_probs)
    pr_p, pr_r, _ = precision_recall_curve(y_test, rf_probs)
    pr_auc = auc(pr_r, pr_p)
    results.append({"Model": "Random Forest", "Precision": prec, "Recall": rec, "F1-Score": f1, "ROC-AUC": roc, "PR-AUC": pr_auc, "Latency (ms)": latency})
    model_store["RandomForest"] = rf

    # -------------------------------------------------------------
    # 4. XGBoost Classifier
    # -------------------------------------------------------------
    print("[*] Training Model 4/7: XGBoost Classifier...")
    t0 = time.time()
    xgb_clf = xgb.XGBClassifier(
        n_estimators=150, learning_rate=0.05, max_depth=6, scale_pos_weight=scale_pos_weight, random_state=42, n_jobs=-1, eval_metric='logloss'
    )
    xgb_clf.fit(X_train, y_train)
    xgb_probs = xgb_clf.predict_proba(X_test)[:, 1]
    xgb_preds = (xgb_probs >= 0.5).astype(int)
    latency = (time.time() - t0) / len(X_test) * 1000
    
    prec = precision_score(y_test, xgb_preds)
    rec = recall_score(y_test, xgb_preds)
    f1 = f1_score(y_test, xgb_preds)
    roc = roc_auc_score(y_test, xgb_probs)
    pr_p, pr_r, _ = precision_recall_curve(y_test, xgb_probs)
    pr_auc = auc(pr_r, pr_p)
    results.append({"Model": "XGBoost", "Precision": prec, "Recall": rec, "F1-Score": f1, "ROC-AUC": roc, "PR-AUC": pr_auc, "Latency (ms)": latency})
    model_store["XGBoost"] = xgb_clf

    # -------------------------------------------------------------
    # 5. LightGBM Classifier
    # -------------------------------------------------------------
    print("[*] Training Model 5/7: LightGBM Classifier...")
    t0 = time.time()
    lgb_clf = lgb.LGBMClassifier(
        n_estimators=150, learning_rate=0.05, num_leaves=31, scale_pos_weight=scale_pos_weight, random_state=42, n_jobs=-1, verbose=-1
    )
    lgb_clf.fit(X_train, y_train)
    lgb_probs = lgb_clf.predict_proba(X_test)[:, 1]
    lgb_preds = (lgb_probs >= 0.5).astype(int)
    latency = (time.time() - t0) / len(X_test) * 1000
    
    prec = precision_score(y_test, lgb_preds)
    rec = recall_score(y_test, lgb_preds)
    f1 = f1_score(y_test, lgb_preds)
    roc = roc_auc_score(y_test, lgb_probs)
    pr_p, pr_r, _ = precision_recall_curve(y_test, lgb_probs)
    pr_auc = auc(pr_r, pr_p)
    results.append({"Model": "LightGBM", "Precision": prec, "Recall": rec, "F1-Score": f1, "ROC-AUC": roc, "PR-AUC": pr_auc, "Latency (ms)": latency})
    model_store["LightGBM"] = lgb_clf

    # -------------------------------------------------------------
    # 6. CatBoost Classifier
    # -------------------------------------------------------------
    print("[*] Training Model 6/7: CatBoost Classifier...")
    t0 = time.time()
    cb_clf = cb.CatBoostClassifier(
        iterations=150, learning_rate=0.05, depth=6, scale_pos_weight=scale_pos_weight, random_seed=42, verbose=0
    )
    cb_clf.fit(X_train, y_train)
    cb_probs = cb_clf.predict_proba(X_test)[:, 1]
    cb_preds = (cb_probs >= 0.5).astype(int)
    latency = (time.time() - t0) / len(X_test) * 1000
    
    prec = precision_score(y_test, cb_preds)
    rec = recall_score(y_test, cb_preds)
    f1 = f1_score(y_test, cb_preds)
    roc = roc_auc_score(y_test, cb_probs)
    pr_p, pr_r, _ = precision_recall_curve(y_test, cb_probs)
    pr_auc = auc(pr_r, pr_p)
    results.append({"Model": "CatBoost", "Precision": prec, "Recall": rec, "F1-Score": f1, "ROC-AUC": roc, "PR-AUC": pr_auc, "Latency (ms)": latency})
    model_store["CatBoost"] = cb_clf

    # -------------------------------------------------------------
    # 7. Deep PyTorch Autoencoder
    # -------------------------------------------------------------
    print("[*] Training Model 7/7: Deep PyTorch Autoencoder...")
    t0 = time.time()
    X_train_normal = torch.tensor(X_train[y_train == 0], dtype=torch.float32)
    X_test_tensor = torch.tensor(X_test, dtype=torch.float32)
    
    dataloader = DataLoader(TensorDataset(X_train_normal), batch_size=256, shuffle=True)
    autoencoder = DeepAutoencoder(input_dim=X_train.shape[1])
    criterion = nn.MSELoss()
    optimizer = optim.Adam(autoencoder.parameters(), lr=0.001)
    
    autoencoder.train()
    for epoch in range(10):
        for batch in dataloader:
            inputs = batch[0]
            optimizer.zero_grad()
            outputs = autoencoder(inputs)
            loss = criterion(outputs, inputs)
            loss.backward()
            optimizer.step()
            
    autoencoder.eval()
    with torch.no_grad():
        reconstructions = autoencoder(X_test_tensor)
        mse_loss = torch.mean((reconstructions - X_test_tensor)**2, dim=1).numpy()
        
    ae_threshold = np.percentile(mse_loss, 97.5)
    ae_preds = (mse_loss > ae_threshold).astype(int)
    latency = (time.time() - t0) / len(X_test) * 1000
    
    prec = precision_score(y_test, ae_preds)
    rec = recall_score(y_test, ae_preds)
    f1 = f1_score(y_test, ae_preds)
    roc = roc_auc_score(y_test, mse_loss)
    pr_p, pr_r, _ = precision_recall_curve(y_test, mse_loss)
    pr_auc = auc(pr_r, pr_p)
    results.append({"Model": "Deep Autoencoder", "Precision": prec, "Recall": rec, "F1-Score": f1, "ROC-AUC": roc, "PR-AUC": pr_auc, "Latency (ms)": latency})
    model_store["Autoencoder"] = autoencoder

    results_df = pd.DataFrame(results).sort_values(by="F1-Score", ascending=False).reset_index(drop=True)
    
    print("\n" + "="*85)
    print("                MODEL BENCHMARK COMPARISON TABLE (TEST SET)")
    print("="*85)
    print(results_df.to_string(index=False, float_format=lambda x: f"{x:.4f}"))
    print("="*85)

    save_package = {
        'model_store': model_store,
        'feature_names': feature_names,
        'imputer': imputer,
        'benchmark_results': results_df,
        'best_model_name': results_df.iloc[0]['Model']
    }
    
    os.makedirs("data", exist_ok=True)
    with open(models_output_path, 'wb') as f:
        pickle.dump(save_package, f)
    print(f"\n[+] Successfully saved trained models & benchmarks to '{models_output_path}'.")

if __name__ == "__main__":
    train_and_evaluate_models()
