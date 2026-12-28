import os
import json
import sys
import pandas as pd
import numpy as np
import joblib
import datetime
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import MinMaxScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    precision_score, recall_score, f1_score, roc_auc_score,
    confusion_matrix, average_precision_score
)
import xgboost as xgb

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from preprocessing.pipeline import SDNPreprocessor
from audit.utils import setup_logger, AuditTimer

def normalize_column_name(col):
    return col.strip()

def get_manual_overrides():
    return {
        "Min Packet Length": "Pkt Len Min",
        "Max Packet Length": "Pkt Len Max",
        "Average Packet Size": "Packet Length Mean",
        "Fwd Header Length.1": "Fwd Header Len",
        "Init_Win_bytes_forward": "Init Fwd Win Byts",
        "Init_Win_bytes_backward": "Init Bwd Win Byts",
        "act_data_pkt_fwd": "Fwd Act Data Pkts",
        "min_seg_size_forward": "Fwd Seg Size Min",
    }

def build_master_sample(inventory, feature_mapping, logger, frac=0.05):
    logger.info("Building 5% master sample for Phase 8 training...")
    chunk_size = 100000
    sampled_chunks = []
    overrides = get_manual_overrides()
    
    for stat in inventory:
        file_path = stat['file_path']
        logger.info(f"Sampling {file_path}")
        try:
            for chunk in pd.read_csv(file_path, chunksize=chunk_size, on_bad_lines='skip', encoding='utf-8', engine='python'):
                rename_dict = {}
                for raw_col in chunk.columns:
                    norm_col = normalize_column_name(raw_col)
                    mapped = feature_mapping.get(norm_col, norm_col)
                    mapped = overrides.get(mapped, mapped)
                    rename_dict[raw_col] = mapped
                    
                chunk.rename(columns=rename_dict, inplace=True)
                
                # Merge duplicate canonical columns (keep first)
                duplicates = chunk.columns[chunk.columns.duplicated()].unique().tolist()
                if duplicates:
                    chunk = chunk.loc[:, ~chunk.columns.duplicated(keep='first')].copy()
                    
                if len(chunk) > 0:
                    sampled_chunks.append(chunk.sample(frac=frac, random_state=42))
        except Exception as e:
            logger.error(f"Error sampling {file_path}: {e}")
            
    if sampled_chunks:
        return pd.concat(sampled_chunks, ignore_index=True)
    return pd.DataFrame()

def evaluate_model(y_true, y_pred, y_prob):
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    
    roc_auc = roc_auc_score(y_true, y_prob)
    pr_auc = average_precision_score(y_true, y_prob)
    
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0
    
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "fpr": fpr,
        "fnr": fnr,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}
    }

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    preprocessor_dir = os.path.join(base_dir, "preprocessor")
    models_dir = os.path.join(base_dir, "models")
    reports_dir = os.path.join(base_dir, "reports", "phase8")
    
    os.makedirs(models_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase8_training", log_dir)
    
    inventory_path = os.path.join(base_dir, "reports", "phase1", "dataset_inventory.json")
    mapping_path = os.path.join(base_dir, "reports", "phase1_6", "feature_mapping.json")
    
    with open(inventory_path, 'r') as f:
        inventory = json.load(f)
    with open(mapping_path, 'r') as f:
        feature_mapping = json.load(f)
        
    with AuditTimer(logger, "Phase 8: Model Training & Artifact Generation"):
        master_df = build_master_sample(inventory, feature_mapping, logger, frac=0.05)
        logger.info(f"Master sample constructed with {len(master_df)} rows.")
        
        # Binary Encode Labels
        logger.info("Applying binary classification mapping (BENIGN -> 0, ATTACK -> 1)")
        y = master_df['Label'].astype(str).str.strip().str.upper().apply(lambda x: 0 if x == 'BENIGN' else 1).values
        
        # Preprocessing
        logger.info("Loading preprocessor and transforming data...")
        preprocessor = SDNPreprocessor(metadata_dir=preprocessor_dir)
        preprocessor.load()
        X = preprocessor.transform(master_df)
        
        assert X.shape[1] == 40, f"Expected 40 features, got {X.shape[1]}"
        
        # Train-Test Split FIRST to prevent data leakage
        logger.info("Splitting dataset 80/20 with stratification...")
        X_train_base, X_test_base, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
        
        # Model 1: Isolation Forest (Fit ONLY on X_train)
        logger.info("Training Isolation Forest on X_train...")
        iso_forest = IsolationForest(n_estimators=100, contamination=0.1, random_state=42, n_jobs=-1)
        iso_forest.fit(X_train_base)
        
        # Compute anomaly scores
        raw_train_scores = -iso_forest.score_samples(X_train_base)
        raw_test_scores = -iso_forest.score_samples(X_test_base)
        
        # Normalize anomaly scores (Fit MinMaxScaler ONLY on training scores)
        logger.info("Normalizing anomaly scores...")
        score_scaler = MinMaxScaler()
        norm_train_scores = score_scaler.fit_transform(raw_train_scores.reshape(-1, 1))
        norm_test_scores = score_scaler.transform(raw_test_scores.reshape(-1, 1))
        
        # Log distribution on the test set for an unbiased view
        benign_scores = norm_test_scores[y_test == 0]
        attack_scores = norm_test_scores[y_test == 1]
        
        if len(benign_scores) > 0 and len(attack_scores) > 0:
            logger.info(f"Test Set - Benign Score Mean: {benign_scores.mean():.4f}, Attack Score Mean: {attack_scores.mean():.4f}")
            
        # Append score to X
        logger.info("Augmenting feature matrix with normalized anomaly score (41 features total).")
        X_train = np.hstack([X_train_base, norm_train_scores])
        X_test = np.hstack([X_test_base, norm_test_scores])
        
        assert X_train.shape[1] == 41, f"Expected 41 features, got {X_train.shape[1]}"
        assert X_test.shape[1] == 41, f"Expected 41 features, got {X_test.shape[1]}"
        
        # Model 2: XGBoost
        logger.info("Training XGBoost Classifier...")
        xgb_model = xgb.XGBClassifier(
            n_estimators=200,
            learning_rate=0.1,
            max_depth=6,
            random_state=42,
            n_jobs=-1,
            eval_metric='logloss',
            use_label_encoder=False
        )
        xgb_model.fit(X_train, y_train)
        
        # Predict and Evaluate
        logger.info("Evaluating XGBoost...")
        y_pred = xgb_model.predict(X_test)
        y_prob = xgb_model.predict_proba(X_test)[:, 1]
        
        metrics = evaluate_model(y_test, y_pred, y_prob)
        
        # Feature Importance
        # The 41st feature is 'Anomaly_Score'
        feature_names = preprocessor.feature_list + ["Anomaly_Score"]
        importances = xgb_model.feature_importances_
        feature_importances = {name: float(imp) for name, imp in zip(feature_names, importances)}
        
        # Sort feature importances
        sorted_fi = sorted(feature_importances.items(), key=lambda x: x[1], reverse=True)
        
        # Serialize Artifacts
        logger.info("Serializing model artifacts...")
        joblib.dump(iso_forest, os.path.join(models_dir, "isolation_forest.pkl"))
        joblib.dump(score_scaler, os.path.join(models_dir, "iso_score_scaler.pkl"))
        xgb_model.save_model(os.path.join(models_dir, "xgboost_model.json"))
        
        with open(os.path.join(models_dir, "label_encoder.json"), "w") as f:
            json.dump({"BENIGN": 0, "ATTACK": 1}, f)
            
        with open(os.path.join(preprocessor_dir, "preprocessing_metadata.json"), "r") as f:
            prep_meta = json.load(f)
            
        training_metadata = {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "training_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "preprocessing_version": prep_meta.get("version", "unknown"),
            "preprocessing_checksum": prep_meta.get("checksum_sha256", "unknown"),
            "hyperparameters": {
                "isolation_forest": {"n_estimators": 100, "contamination": 0.1},
                "xgboost": {"n_estimators": 200, "learning_rate": 0.1, "max_depth": 6}
            },
            "metrics": metrics,
            "feature_importance_top10": sorted_fi[:10]
        }
        
        with open(os.path.join(models_dir, "training_metadata.json"), "w") as f:
            json.dump(training_metadata, f, indent=4)
            
        # Write Markdown Report
        md_path = os.path.join(reports_dir, "Model_Training_Report.md")
        with open(md_path, "w") as f:
            f.write("# Phase 8: Model Training & Artifact Generation\n\n")
            
            f.write("## 1. Training Overview\n")
            f.write(f"- **Total Flows Analyzed:** {len(master_df):,}\n")
            f.write(f"- **Train/Test Split:** 80% / 20% ({len(X_train):,} / {len(X_test):,})\n")
            f.write(f"- **Classification:** Binary (`0` = BENIGN, `1` = ATTACK)\n")
            f.write(f"- **Architecture:** `SDNPreprocessor` (40 features) ➔ `IsolationForest` (1 score) ➔ `XGBoost` (41 features)\n\n")
            
            f.write("## 2. Evaluation Metrics\n")
            f.write("| Metric | Value |\n")
            f.write("|---|---|\n")
            f.write(f"| **F1-Score** | {metrics['f1']:.4f} |\n")
            f.write(f"| **Precision** | {metrics['precision']:.4f} |\n")
            f.write(f"| **Recall** | {metrics['recall']:.4f} |\n")
            f.write(f"| **ROC-AUC** | {metrics['roc_auc']:.4f} |\n")
            f.write(f"| **PR-AUC** | {metrics['pr_auc']:.4f} |\n")
            f.write(f"| **False Positive Rate (FPR)** | {metrics['fpr']:.4f} |\n")
            f.write(f"| **False Negative Rate (FNR)** | {metrics['fnr']:.4f} |\n\n")
            
            f.write("## 3. Confusion Matrix\n")
            f.write("| | Predicted Benign | Predicted Attack |\n")
            f.write("|---|---|---|\n")
            f.write(f"| **Actual Benign** | {metrics['confusion_matrix']['tn']:,} (TN) | {metrics['confusion_matrix']['fp']:,} (FP) |\n")
            f.write(f"| **Actual Attack** | {metrics['confusion_matrix']['fn']:,} (FN) | {metrics['confusion_matrix']['tp']:,} (TP) |\n\n")
            
            f.write("## 4. Isolation Forest Distribution\n")
            f.write("Normalized anomaly score distribution across classes (0.0 to 1.0, where 1.0 = highly anomalous):\n")
            if len(benign_scores) > 0 and len(attack_scores) > 0:
                f.write(f"- **Benign Traffic Mean Anomaly Score:** {benign_scores.mean():.4f} (Std: {benign_scores.std():.4f})\n")
                f.write(f"- **Attack Traffic Mean Anomaly Score:** {attack_scores.mean():.4f} (Std: {attack_scores.std():.4f})\n\n")
                
            f.write("## 5. Top 10 Feature Importances (XGBoost)\n")
            f.write("| Rank | Feature | Importance |\n")
            f.write("|---|---|---|\n")
            for i, (feat, imp) in enumerate(sorted_fi[:10], 1):
                f.write(f"| {i} | {feat} | {imp:.4f} |\n")
                
            f.write("\n## 6. Serialized Artifacts\n")
            f.write("The following deployment-ready artifacts have been saved to `ml_training_v2/models/`:\n")
            f.write("- `isolation_forest.pkl`\n")
            f.write("- `iso_score_scaler.pkl`\n")
            f.write("- `xgboost_model.json`\n")
            f.write("- `label_encoder.json`\n")
            f.write("- `training_metadata.json`\n")
            
        logger.info(f"Phase 8 complete. Report saved to {md_path}")

if __name__ == "__main__":
    main()
