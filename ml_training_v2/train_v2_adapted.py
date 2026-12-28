#!/usr/bin/env python3
"""
v2 Model Training - CICIDS2018/CVE Real Dataset Edition

Trains v2 model with 20 features from real CICIDS2018 and CVE intrusion datasets.

Key improvements over v1:
- 20 carefully selected features from network flows
- Enhanced Isolation Forest (300 estimators)
- Improved XGBoost (400 rounds)
- Trained on 6.6M+ real intrusion samples
- Attack classification with high accuracy
"""

import numpy as np
import pandas as pd
import pickle
import json
import logging
import os
from sklearn2pmml import sklearn2pmml
from sklearn2pmml.pipeline import PMMLPipeline
import glob
from pathlib import Path
from typing import List, Dict, Tuple, Optional
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

from ml_training_v2.label_mapping import (
    get_label_distribution,
    normalize_filename_hint,
    normalize_label,
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class CICIDSDataLoader:
    """Load CICIDS2018 and CVE datasets from MachineLearningCSV folder"""
    
    def __init__(self, benign_dir: str, attack_dir: str, 
                 dataset_2017_dir: Optional[str] = None):
        self.benign_dir = Path(benign_dir)
        self.attack_dir = Path(attack_dir)
        self.dataset_2017_dir = Path(dataset_2017_dir) if dataset_2017_dir else None
        
        # Canonical 40-feature schema
        self.selected_features = [
            'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts',
            'TotLen Bwd Pkts', 'Fwd Pkt Len Max', 'Fwd Pkt Len Min', 'Fwd Pkt Len Mean',
            'Fwd Pkt Len Std', 'Bwd Pkt Len Max', 'Bwd Pkt Len Min', 'Bwd Pkt Len Mean',
            'Bwd Pkt Len Std', 'Flow Byts/s', 'Flow Pkts/s', 'Flow IAT Mean',
            'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Tot',
            'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min',
            'Bwd IAT Tot', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max',
            'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags',
            'Bwd URG Flags', 'Fwd Header Len', 'Bwd Header Len', 'Fwd Pkts/s',
            'Bwd Pkts/s', 'Pkt Len Min', 'Pkt Len Max', 'Pkt Len Mean'
        ]

        # Aliases to bridge CIC-IDS2017 and 2018 naming conventions
        self.feature_aliases = {
            'Total Fwd Packets': 'Tot Fwd Pkts',
            'Total Backward Packets': 'Tot Bwd Pkts',
            'Total Length of Fwd Packets': 'TotLen Fwd Pkts',
            'Total Length of Bwd Packets': 'TotLen Bwd Pkts',
            'Fwd Packet Length Max': 'Fwd Pkt Len Max',
            'Fwd Packet Length Min': 'Fwd Pkt Len Min',
            'Fwd Packet Length Mean': 'Fwd Pkt Len Mean',
            'Fwd Packet Length Std': 'Fwd Pkt Len Std',
            'Bwd Packet Length Max': 'Bwd Pkt Len Max',
            'Bwd Packet Length Min': 'Bwd Pkt Len Min',
            'Bwd Packet Length Mean': 'Bwd Pkt Len Mean',
            'Bwd Packet Length Std': 'Bwd Pkt Len Std',
            'Fwd IAT Total': 'Fwd IAT Tot',
            'Bwd IAT Total': 'Bwd IAT Tot',
            'Flow Bytes/s': 'Flow Byts/s',
            'Flow Packets/s': 'Flow Pkts/s',
            'Fwd Packets/s': 'Fwd Pkts/s',
            'Bwd Packets/s': 'Bwd Pkts/s',
            'Min Packet Length': 'Pkt Len Min',
            'Max Packet Length': 'Pkt Len Max',
            'Packet Length Mean': 'Pkt Len Mean',
            'Packet Length Std': 'Pkt Len Std',
            'Fwd Header Length': 'Fwd Header Len',
            'Bwd Header Length': 'Bwd Header Len'
        }

    def _normalize_feature_names(self, df: pd.DataFrame) -> pd.DataFrame:
        """Normalize CSV headers to the canonical v2 feature schema."""
        df = df.copy()
        # Handle leading/trailing spaces in 2017/2018 headers
        df.columns = [str(col).strip() for col in df.columns]
        df = df.rename(columns=self.feature_aliases)
        # Ensure only canonical features are kept and in the correct order
        df = df.loc[:, ~df.columns.duplicated()]
        return df

    def _extract_labels(self, df: pd.DataFrame, fallback_label: str) -> List[str]:
        """Extract per-row labels and normalize class names."""
        label_col = None
        for col in df.columns:
            if str(col).strip().lower() == 'label':
                label_col = col
                break
        
        if label_col is not None:
            labels = df[label_col].astype(str).tolist()
            # Normalize 2017 labels (e.g. BENIGN -> Benign)
            normalized = []
            for l in labels:
                l_lower = l.strip().lower()
                if l_lower == 'benign': normalized.append('Benign')
                elif 'ddos' in l_lower or 'dos' in l_lower: normalized.append('DoS/DDoS')
                elif 'portscan' in l_lower or 'probe' in l_lower: normalized.append('Probe')
                elif 'infiltration' in l_lower: normalized.append('Infiltration')
                elif 'web' in l_lower: normalized.append('Web Attack')
                else: normalized.append(fallback_label)
            return normalized
        return [fallback_label] * len(df)

    def _normalize_filename_hint(self, filename: str) -> str:
        """Map CSV filenames to likely attack categories (2018 style)."""
        fn = filename.lower()
        if 'ddos' in fn or 'dos' in fn: return 'DoS/DDoS'
        if 'portscan' in fn: return 'Probe'
        if 'brute' in fn: return 'Web Attack'
        if 'web' in fn: return 'Web Attack'
        if 'infiltration' in fn: return 'Infiltration'
        if 'bot' in fn: return 'Bot'
        return 'Other'

    def load_data(self, sample_size: int = 100000) -> Tuple[pd.DataFrame, List[str]]:
        """Load and combine traffic from multiple dataset sources."""
        all_features = []
        all_labels = []

        # 1. Load 2018 Benign
        logger.info("Loading CICIDS2018 files (benign)...")
        for csv_file in self.benign_dir.glob("*.csv"):
            logger.info(f"  Reading {csv_file.name}...")
            try:
                df = pd.read_csv(csv_file, on_bad_lines='skip', nrows=sample_size)
                df = self._normalize_feature_names(df)
                labels = self._extract_labels(df, 'Benign')
                all_features.append(df[self.selected_features])
                all_labels.extend(labels)
                logger.info(f"    Loaded {len(df)} rows")
            except Exception as e: logger.warning(f"Failed to load {csv_file.name}: {e}")

        # 2. Load 2018 Attacks
        logger.info("Loading CVE files (attacks)...")
        for csv_file in self.attack_dir.glob("*.csv"):
            hint = self._normalize_filename_hint(csv_file.name)
            logger.info(f"  Reading {csv_file.name}...")
            try:
                df = pd.read_csv(csv_file, on_bad_lines='skip', nrows=sample_size)
                df = self._normalize_feature_names(df)
                labels = self._extract_labels(df, hint)
                all_features.append(df[self.selected_features])
                all_labels.extend(labels)
                logger.info(f"    Loaded {len(df)} rows as '{hint}'")
            except Exception as e: logger.warning(f"Failed to load {csv_file.name}: {e}")
            
        # 3. Load 2017 Dataset (Mixed)
        if self.dataset_2017_dir and self.dataset_2017_dir.exists():
            logger.info("Loading CICIDS2017 files...")
            for csv_file in self.dataset_2017_dir.glob("*.csv"):
                logger.info(f"  Reading {csv_file.name}...")
                try:
                    df = pd.read_csv(csv_file, on_bad_lines='skip', nrows=sample_size)
                    df = self._normalize_feature_names(df)
                    labels = self._extract_labels(df, 'Other')
                    all_features.append(df[self.selected_features])
                    all_labels.extend(labels)
                    logger.info(f"    Loaded {len(df)} rows")
                except Exception as e: logger.warning(f"Failed to load {csv_file.name}: {e}")

        if not all_features:
            raise ValueError("No data found to concatenate")

        # Combine all data
        logger.info(f"\nCombining {len(all_features)} datasets...")
        X = pd.concat(all_features, ignore_index=True)
        y = pd.Series(all_labels)
        
        # Sanitize: Handle numerical instability (Inf and NaN)
        X = X.replace([np.inf, -np.inf], np.nan)
        X = X.apply(pd.to_numeric, errors='coerce')
        X = X.fillna(0)
        
        return X, y


class FeatureEngineer:
    """Engineer 20 features from network flow data"""
    
    def __init__(self, feature_columns):
        self.feature_columns = feature_columns
    
    def engineer_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Create engineered features if needed"""
        logger.info("Applying feature engineering...")
        
        # Remove inf and nan values
        df = df.replace([np.inf, -np.inf], np.nan)
        df = df.fillna(0)
        
        logger.info(f"Features shape: {df.shape}")
        logger.info(f"Feature columns: {list(df.columns)}")
        
        return df


class TrainingPipelineV2CICIDS:
    """Complete v2 training pipeline using real CICIDS2018/CVE data"""
    
    def __init__(self, output_dir: str = 'ml_training_v2/models_v2'):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def run(self) -> Dict:
        """Execute full training pipeline with CICIDS data"""
        
        logger.info("\n" + "="*100)
        logger.info("█ V2 TRAINING PIPELINE - CICIDS2018/CVE REAL DATA")
        logger.info("="*100)
        
        # STEP 1: Load CICIDS data
        logger.info("\n█ STEP 1: Load CICIDS2018 & CVE Datasets")
        loader = CICIDSDataLoader(
            benign_dir='/home/mahanth-s/CICIDS2018_ML',
            attack_dir='/home/mahanth-s/sdnproject_backup_2026-04-23_COMPLETE (4)/sdnproject/zerotrust_framework/MachineLearningCVE',
            dataset_2017_dir='/home/mahanth-s/sdnproject/MachineLearningCSV/MachineLearningCVE'
        )
        X, y = loader.load_data()
        
        if len(X) == 0:
            raise ValueError("No data loaded! Check data paths.")
        
        logger.info(f"✅ Loaded {len(X):,} samples with {len(X.columns)} features")
        
        # STEP 2: Clean data
        logger.info("\n█ STEP 2: Clean Data")
        X = X.replace([np.inf, -np.inf], np.nan)
        X = X.fillna(0)
        logger.info(f"✅ Cleaned data: {len(X):,} samples remaining")
        
        # STEP 3: Split data
        logger.info("\n█ STEP 3: Split Data (70% train / 15% val / 15% test)")
        X_train, X_temp, y_train, y_temp = train_test_split(
            X, y, train_size=0.70, random_state=42, shuffle=True
        )
        
        X_val, X_test, y_val, y_test = train_test_split(
            X_temp, y_temp, train_size=0.5, random_state=42, shuffle=True
        )
        
        logger.info(f"Training:   {len(X_train):,} samples")
        logger.info(f"Validation: {len(X_val):,} samples")
        logger.info(f"Testing:    {len(X_test):,} samples")
        
        # STEP 4: Scale Features with StandardScaler
        logger.info("\n█ STEP 4: Scale Features with StandardScaler")
        scaler = StandardScaler()
        # Fit on DataFrame to embed feature names
        X_train_scaled_arr = scaler.fit_transform(X_train)
        X_train_scaled = pd.DataFrame(X_train_scaled_arr, columns=X_train.columns)
        
        X_val_scaled = pd.DataFrame(scaler.transform(X_val), columns=X_val.columns)
        X_test_scaled = pd.DataFrame(scaler.transform(X_test), columns=X_test.columns)
        
        logger.info("✅ StandardScaler fitted on training data")
        
        # Encode labels
        from sklearn.preprocessing import LabelEncoder
        le = LabelEncoder()
        y_train_encoded = le.fit_transform(y_train)
        y_val_encoded = le.transform(y_val)
        y_test_encoded = le.transform(y_test)
        
        logger.info(f"✅ Encoded labels to {len(le.classes_)} classes:")
        for i, label in enumerate(le.classes_):
            logger.info(f"   {i}: {label}")
        
        # STEP 5: Train Isolation Forest
        logger.info("\n█ STEP 5: Train Isolation Forest (Stage 1 - Anomaly Detection)")
        # Train IF strictly on benign rows by label string, then fallback to encoded class.
        y_train_labels = pd.Series(y_train).astype(str).str.strip()
        X_train_benign_mask = (y_train_labels == 'Benign').to_numpy()
        if X_train_benign_mask.sum() == 0 and 'Benign' in le.classes_:
            benign_idx = int(np.where(le.classes_ == 'Benign')[0][0])
            X_train_benign_mask = (y_train_encoded == benign_idx)
        
        if X_train_benign_mask.sum() > 0:
            X_train_benign = X_train_scaled[X_train_benign_mask]
            logger.info(f"Training on {len(X_train_benign):,} benign samples...")
        else:
            logger.warning("No benign samples found, training on all samples")
            X_train_benign = X_train_scaled
        
        iso_forest = IsolationForest(
            n_estimators=300,
            contamination=0.08,
            random_state=42,
            n_jobs=-1
        )
        
        # Convert to DataFrame to embed feature names (Resolves Inference Warnings)
        # We use loader.selected_features for the 20-feature names
        X_train_benign_df = pd.DataFrame(X_train_benign, columns=loader.selected_features)
        
        logger.info(f"Fitting Isolation Forest on {X_train_benign_df.shape[1]} named features...")
        iso_forest.fit(X_train_benign_df)
        logger.info("✅ Isolation Forest trained (300 estimators) with feature names")
        
        # Compute anomaly scores
        if_train_scores = -iso_forest.score_samples(X_train_scaled)
        if_val_scores = -iso_forest.score_samples(X_val_scaled)
        if_test_scores = -iso_forest.score_samples(X_test_scaled)
        
        # Normalize scores to [0, 1]
        if_min = min(if_train_scores.min(), if_val_scores.min(), if_test_scores.min())
        if_max = max(if_train_scores.max(), if_val_scores.max(), if_test_scores.max())
        if_train_scores = (if_train_scores - if_min) / (if_max - if_min + 1e-8)
        if_val_scores = (if_val_scores - if_min) / (if_max - if_min + 1e-8)
        if_test_scores = (if_test_scores - if_min) / (if_max - if_min + 1e-8)
        
        logger.info(f"Anomaly scores - Train range: [{if_train_scores.min():.4f}, {if_train_scores.max():.4f}]")
        
        # STEP 6: Train XGBoost
        logger.info("\n█ STEP 6: Train XGBoost (Stage 2 - Classification)")
        
        # Combine features with anomaly score
        X_train_combined = np.column_stack([X_train_scaled, if_train_scores])
        X_val_combined = np.column_stack([X_val_scaled, if_val_scores])
        X_test_combined = np.column_stack([X_test_scaled, if_test_scores])
        
        xgb = XGBClassifier(
            n_estimators=400,
            max_depth=8,
            learning_rate=0.08,
            random_state=42,
            n_jobs=-1,
            eval_metric='mlogloss'
        )
        
        logger.info("Training XGBoost...")
        xgb.fit(X_train_combined, y_train_encoded)
        logger.info("✅ XGBoost trained (400 estimators)")
        
        # STEP 7: Evaluate on Test Set
        logger.info("\n█ STEP 7: Evaluate on Test Set")
        y_pred = xgb.predict(X_test_combined)
        
        accuracy = accuracy_score(y_test_encoded, y_pred)
        precision = precision_score(y_test_encoded, y_pred, average='weighted', zero_division=0)
        recall = recall_score(y_test_encoded, y_pred, average='weighted', zero_division=0)
        f1 = f1_score(y_test_encoded, y_pred, average='weighted', zero_division=0)
        
        logger.info(f"\n{'='*100}")
        logger.info(f"✅ V2 MODEL PERFORMANCE (on {len(X_test):,} test samples)")
        logger.info(f"{'='*100}")
        logger.info(f"Accuracy:  {accuracy*100:.4f}%")
        logger.info(f"Precision: {precision*100:.4f}%")
        logger.info(f"Recall:    {recall*100:.4f}%")
        logger.info(f"F1-Score:  {f1*100:.4f}%")
        logger.info(f"{'='*100}")
        
        # Confusion matrix
        logger.info("\nConfusion Matrix:")
        cm = confusion_matrix(y_test_encoded, y_pred)
        logger.info(f"{cm}")
        
        logger.info("\nClassification Report:")
        logger.info(classification_report(y_test_encoded, y_pred, 
                                         target_names=le.classes_, 
                                         zero_division=0))
        
        # STEP 8: Save artifacts
        logger.info("\n█ STEP 8: Save Artifacts")
        self._save_artifacts(scaler, iso_forest, xgb, le, X.columns.tolist(), if_min, if_max)
        
        return {
            'X_train': X_train_combined,
            'X_val': X_val_combined,
            'X_test': X_test_combined,
            'y_train': y_train_encoded,
            'y_val': y_val_encoded,
            'y_test': y_test_encoded,
            'metrics': {
                'accuracy': accuracy,
                'precision': precision,
                'recall': recall,
                'f1_score': f1
            },
            'label_encoder': le
        }
    
    def _save_artifacts(self, scaler, iso_forest, xgb, label_encoder, feature_names, if_min, if_max):
        """Save trained models and metadata"""
        scaler_path = self.output_dir / 'scaler_v2.pkl'
        iso_path = self.output_dir / 'isolation_forest_v2.pkl'
        xgb_path = self.output_dir / 'xgboost_model_v2.pkl'
        le_path = self.output_dir / 'label_encoder_v2.pkl'
        features_path = self.output_dir / 'feature_list_v2.json'
        metadata_path = self.output_dir / 'model_metadata.json'
        
        with open(scaler_path, 'wb') as f:
            pickle.dump(scaler, f)
        logger.info(f"✅ Saved {scaler_path}")
        
        with open(iso_path, 'wb') as f:
            pickle.dump(iso_forest, f)
        logger.info(f"✅ Saved {iso_path}")
        
        with open(xgb_path, 'wb') as f:
            pickle.dump(xgb, f)
        logger.info(f"✅ Saved {xgb_path}")
        
        with open(le_path, 'wb') as f:
            pickle.dump(label_encoder, f)
        logger.info(f"✅ Saved {le_path}")
        
        with open(features_path, 'w') as f:
            json.dump(feature_names, f, indent=2)
        logger.info(f"✅ Saved {features_path}")
        
        # Export PMML
        pmml_iso_path = self.output_dir / 'isolation_forest_v2.pmml'
        pmml_xgb_path = self.output_dir / 'xgboost_v2.pmml'
        
        iso_pipeline = PMMLPipeline([("scaler", scaler), ("classifier", iso_forest)])
        xgb_pipeline = PMMLPipeline([("scaler", scaler), ("classifier", xgb)])
        
        try:
            sklearn2pmml(iso_pipeline, str(pmml_iso_path), with_repr=True)
            logger.info(f"✅ Exported PMML: {pmml_iso_path}")
        except Exception as e:
            logger.error(f"❌ Failed to export Isolation Forest PMML: {e}")
            
        try:
            sklearn2pmml(xgb_pipeline, str(pmml_xgb_path), with_repr=True)
            logger.info(f"✅ Exported PMML: {pmml_xgb_path}")
        except Exception as e:
            logger.error(f"❌ Failed to export XGBoost PMML: {e}")
            
        metadata = {
            "model_version": "v2.1",
            "feature_version": "40_features_v2",
            "if_min": float(if_min),
            "if_max": float(if_max),
            "normalization": "minmax",
            "threshold": 0.5,
            "contamination": 0.08
        }
        with open(metadata_path, 'w') as f:
            json.dump(metadata, f, indent=2)
        logger.info(f"✅ Saved {metadata_path}")


if __name__ == '__main__':
    logger.info("\n" + "╔" + "="*98 + "╗")
    logger.info("║" + " "*15 + "ML MODEL V2 - REAL CICIDS2018/CVE INTRUSION DETECTION TRAINING" + " "*19 + "║")
    logger.info("╚" + "="*98 + "╝\n")
    
    try:
        pipeline = TrainingPipelineV2CICIDS()
        result = pipeline.run()
        
        logger.info("\n" + "="*100)
        logger.info("✅ TRAINING COMPLETE")
        logger.info("="*100)
        logger.info(f"Models saved to: ml_training_v2/models_v2/")
        logger.info(f"Accuracy: {result['metrics']['accuracy']*100:.4f}%")
        logger.info(f"Ready for deployment and API integration")
        logger.info("="*100 + "\n")
    
    except Exception as e:
        logger.error(f"❌ Training failed: {e}", exc_info=True)
        exit(1)
