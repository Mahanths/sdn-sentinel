import os
import json
import time
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score, precision_score, recall_score, f1_score
from sklearn.utils.class_weight import compute_sample_weight
import pickle
from datetime import datetime

def train_v3():
    print("Starting Phase 4-7: Model Training V3")
    
    # 1. Load Data
    train_path = 'data/dataset_v3/xgboost_training_v3.csv'
    test_path = 'data/dataset_v3/xgboost_testing_v3.csv'
    
    if not os.path.exists(train_path) or not os.path.exists(test_path):
        print("Training/Testing data not found. Please run build_v3_dataset.py first.")
        return
        
    print("Loading datasets...")
    train_df = pd.read_csv(train_path, low_memory=False)
    test_df = pd.read_csv(test_path, low_memory=False)
    
    # Extract features (first 40 columns based on contract)
    contract_path = 'scripts/dataset_v3/feature_contract.json'
    with open(contract_path, 'r') as f:
        contract = json.load(f)
    
    feature_names = [f['name'] for f in contract['features']]
    
    X_train = train_df[feature_names].astype(float)
    y_train = train_df['Label']
    
    X_test = test_df[feature_names].astype(float)
    y_test = test_df['Label']
    
    # Label Encoding
    le = LabelEncoder()
    # Combine to ensure all labels are known
    all_labels = pd.concat([y_train, y_test]).unique()
    le.fit(all_labels)
    
    y_train_enc = le.transform(y_train)
    y_test_enc = le.transform(y_test)
    
    # Preprocessing (StandardScaling)
    print("Preprocessing data (StandardScaling)...")
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Phase 4: Isolation Forest
    print("\n[Phase 4] Training Isolation Forest (Benign ONLY)...")
    # Identify benign class
    benign_labels = [label.lower() for label in contract['labels']['benign_labels']]
    benign_mask = y_train.astype(str).str.lower().str.strip().isin(benign_labels)
    
    X_train_benign = X_train_scaled[benign_mask]
    
    iso_forest = IsolationForest(
        n_estimators=100,
        contamination=0.01,
        random_state=42,
        n_jobs=-1
    )
    iso_forest.fit(X_train_benign)
    
    # Calculate Trust Thresholds
    scores = iso_forest.decision_function(X_train_benign)
    if_min = float(np.min(scores))
    if_max = float(np.max(scores))
    print(f"  Isolation Forest Min: {if_min:.4f}, Max: {if_max:.4f}")
    
    # Phase 5: XGBoost with Class Weighting
    print("\n[Phase 5] Training XGBoost with Class Weighting...")
    
    # Determine if we have multiple classes
    unique_classes = len(np.unique(y_train_enc))
    if unique_classes <= 1:
        print("[WARNING] Only one class present (Benign). XGBoost cannot be trained until attack data is provided.")
        xgb_model = None
    else:
        sample_weights = compute_sample_weight(class_weight='balanced', y=y_train_enc)
        
        # Determine objective based on num classes
        objective = 'multi:softprob' if unique_classes > 2 else 'binary:logistic'
        
        xgb_model = xgb.XGBClassifier(
            n_estimators=200,
            max_depth=6,
            learning_rate=0.1,
            objective=objective,
            num_class=unique_classes if unique_classes > 2 else None,
            random_state=42,
            n_jobs=-1
        )
        
        xgb_model.fit(
            X_train_scaled, 
            y_train_enc, 
            sample_weight=sample_weights,
            eval_set=[(X_test_scaled, y_test_enc)],
            verbose=False
        )
        
        # Phase 6: Evaluation
        print("\n[Phase 6] Evaluating Model...")
        y_pred = xgb_model.predict(X_test_scaled)
        if unique_classes > 2:
            y_prob = xgb_model.predict_proba(X_test_scaled)
            roc_auc = roc_auc_score(y_test_enc, y_prob, multi_class='ovr')
        else:
            y_prob = xgb_model.predict_proba(X_test_scaled)[:, 1]
            roc_auc = roc_auc_score(y_test_enc, y_prob)
            
        print("Classification Report:")
        print(classification_report(y_test_enc, y_pred, target_names=le.classes_))
        
        print("Confusion Matrix:")
        print(confusion_matrix(y_test_enc, y_pred))
        
        print(f"ROC-AUC Score: {roc_auc:.4f}")
        
    # Phase 7: Deployment (Versioned)
    print("\n[Phase 7] Exporting Models to v3...")
    model_dir = 'models/v3'
    os.makedirs(model_dir, exist_ok=True)
    
    # Export Scaler and IF
    with open(f'{model_dir}/scaler.pkl', 'wb') as f:
        pickle.dump(scaler, f)
    with open(f'{model_dir}/isolation_forest.pkl', 'wb') as f:
        pickle.dump(iso_forest, f)
    
    # Export XGBoost (if trained)
    if xgb_model:
        xgb_model.save_model(f'{model_dir}/xgboost.json')
    
    # Generate metadata.json
    metadata = {
        "dataset_version": "v3.0",
        "training_date": datetime.now().isoformat(),
        "random_seed": 42,
        "features": feature_names,
        "xgboost_parameters": xgb_model.get_params() if xgb_model else {},
        "isolation_forest_parameters": iso_forest.get_params(),
        "isolation_forest_thresholds": {
            "min_score": if_min,
            "max_score": if_max
        },
        "labels": {str(i): cls for i, cls in enumerate(le.classes_)}
    }
    
    with open(f'{model_dir}/metadata.json', 'w') as f:
        json.dump(metadata, f, indent=4)
        
    # Generate preprocessor config for Java
    java_config = {
        "features": feature_names,
        "labels": {str(i): cls for i, cls in enumerate(le.classes_)},
        "scaling": {
            "means": scaler.mean_.tolist(),
            "scales": scaler.scale_.tolist()
        },
        "trust": {
            "if_min_score": if_min,
            "if_max_score": if_max
        }
    }
    
    with open(f'{model_dir}/java_preprocessor_config.json', 'w') as f:
        json.dump(java_config, f, indent=4)
        
    print(f"Models and Metadata successfully saved to {model_dir}/")

if __name__ == "__main__":
    train_v3()
