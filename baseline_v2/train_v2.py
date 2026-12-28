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
import glob
from pathlib import Path
from typing import Dict, Tuple, List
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
    
    def __init__(self):
        self.cicids2018_path = Path('/home/mahanth-s/sdnproject/MachineLearningCSV/CICIDS2018_ML')
        self.cve_path = Path('/home/mahanth-s/sdnproject/MachineLearningCSV/MachineLearningCVE')
        
        # Canonical 20-feature schema used by the saved v2 model artifacts.
        self.selected_features = [
            'Flow Duration',
            'Total Fwd Packets',
            'Total Backward Packets',
            'Flow Bytes/s',
            'Flow Packets/s',
            'Fwd Packet Length Mean',
            'Bwd Packet Length Mean',
            'Flow IAT Mean',
            'Flow IAT Std',
            'Fwd IAT Mean',
            'Bwd IAT Mean',
            'SYN Flag Count',
            'ACK Flag Count',
            'PSH Flag Count',
            'URG Flag Count',
            'Packet Length Mean',
            'Packet Length Std',
            'Active Mean',
            'Idle Mean',
            'Subflow Fwd Packets'
        ]

        # Common dataset header variants mapped into the canonical schema above.
        self.feature_aliases = {
            'Tot Fwd Pkts': 'Total Fwd Packets',
            'Tot Bwd Pkts': 'Total Backward Packets',
            'Flow Byts/s': 'Flow Bytes/s',
            'Flow Pkts/s': 'Flow Packets/s',
            'Fwd Pkt Len Mean': 'Fwd Packet Length Mean',
            'Bwd Pkt Len Mean': 'Bwd Packet Length Mean',
            'Pkt Len Mean': 'Packet Length Mean',
            'Pkt Len Std': 'Packet Length Std',
            'Fwd Pkts/s': 'Fwd Packets/s',
            'Bwd Pkts/s': 'Bwd Packets/s'
        }

    def _normalize_feature_names(self, df: pd.DataFrame) -> pd.DataFrame:
        """Normalize CSV headers to the canonical v2 feature schema."""
        df = df.copy()
        df.columns = [col.strip() for col in df.columns]
        df = df.rename(columns=self.feature_aliases)
        df = df.loc[:, ~df.columns.duplicated()]
        return df

    def _extract_labels(self, df: pd.DataFrame, fallback_label: str) -> List[str]:
        """Extract per-row labels from CSV if present, otherwise use fallback label."""
        label_col = None
        for col in df.columns:
            if str(col).strip().lower() == 'label':
                label_col = col
                break

        if label_col is None:
            return [fallback_label] * len(df)

        return [normalize_label(val, fallback_label) for val in df[label_col].tolist()]
    
    def load_data(self, sample_size=None) -> Tuple[pd.DataFrame, pd.Series]:
        """Load and combine CICIDS2018 and CVE datasets"""
        logger.info("Loading CICIDS2018 and CVE datasets...")
        
        all_dfs = []
        labels = []
        
        # Load CICIDS2018 (benign traffic)
        logger.info("Loading CICIDS2018 files (benign)...")
        for csv_file in sorted(glob.glob(str(self.cicids2018_path / '*.csv'))):
            logger.info(f"  Reading {Path(csv_file).name}...")
            try:
                df = pd.read_csv(csv_file, on_bad_lines='skip', nrows=sample_size)
                df = self._normalize_feature_names(df)
                current_labels = self._extract_labels(df, fallback_label='Benign')
                logger.info(f"    Loaded {len(df)} rows")
                all_dfs.append(df)
                labels.extend(current_labels)
            except Exception as e:
                logger.warning(f"    Error loading {csv_file}: {e}")
        
        # Load CVE datasets (attacks)
        logger.info("Loading CVE files (attacks)...")
        for csv_file in sorted(glob.glob(str(self.cve_path / '*.csv'))):
            filename = Path(csv_file).name
            logger.info(f"  Reading {filename}...")
            
            # Determine attack type
            attack_type = normalize_filename_hint(filename)
            
            try:
                df = pd.read_csv(csv_file, on_bad_lines='skip', nrows=sample_size)
                df = self._normalize_feature_names(df)
                current_labels = self._extract_labels(df, fallback_label=attack_type)
                logger.info(f"    Loaded {len(df)} rows as '{attack_type}'")
                all_dfs.append(df)
                labels.extend(current_labels)
            except Exception as e:
                logger.warning(f"    Error loading {csv_file}: {e}")
        
        # Combine all data
        logger.info(f"\nCombining {len(all_dfs)} datasets...")
        combined_df = pd.concat(all_dfs, ignore_index=True)
        logger.info(f"Total samples loaded: {len(combined_df)}")
        logger.info(f"Total labels created: {len(labels)}")

        label_counts = get_label_distribution(labels)
        logger.info(f"Normalized label distribution: {label_counts}")

        # Restrict to the canonical 20-feature schema in the exact order expected by v2.
        combined_df = combined_df.reindex(columns=self.selected_features)
        
        # Check and select available features
        available_features = [f for f in self.selected_features if f in combined_df.columns]
        logger.info(f"Available features: {len(available_features)}/{len(self.selected_features)}")
        
        if len(available_features) < len(self.selected_features):
            logger.error("Not enough features available!")
            logger.info("Available columns (first 30):")
            for i, col in enumerate(combined_df.columns[:30]):
                logger.info(f"  {i+1}. {col}")
            raise ValueError("Insufficient features available")
        
        return combined_df[available_features], pd.Series(labels)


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
        loader = CICIDSDataLoader()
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
        
        # STEP 4: Scale features
        logger.info("\n█ STEP 4: Scale Features with StandardScaler")
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train.values)
        X_val_scaled = scaler.transform(X_val.values)
        X_test_scaled = scaler.transform(X_test.values)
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
        iso_forest.fit(X_train_benign)
        logger.info("✅ Isolation Forest trained (300 estimators)")
        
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
        self._save_artifacts(scaler, iso_forest, xgb, le, X.columns.tolist())
        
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
    
    def _save_artifacts(self, scaler, iso_forest, xgb, label_encoder, feature_names):
        """Save trained models and metadata"""
        scaler_path = self.output_dir / 'scaler_v2.pkl'
        iso_path = self.output_dir / 'isolation_forest_v2.pkl'
        xgb_path = self.output_dir / 'xgboost_model_v2.pkl'
        le_path = self.output_dir / 'label_encoder_v2.pkl'
        features_path = self.output_dir / 'feature_list_v2.json'
        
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
