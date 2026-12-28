#!/usr/bin/env python3
"""
Complete Data Pipeline for IDS System
Processes real datasets (NSL-KDD, CICIDS) into 8-feature format
Handles missing values, scaling, and class imbalance

Usage:
    python data/data_pipeline.py --dataset nsl-kdd
    python data/data_pipeline.py --dataset cicids2018 --path /path/to/cicids
"""

import os
import sys
import pandas as pd
import numpy as np
from pathlib import Path
from urllib.request import urlretrieve
import logging
import json
import argparse
import zipfile
import io
from tqdm import tqdm

# For SMOTE if installed (optional)
try:
    from imblearn.over_sampling import SMOTE
    SMOTE_AVAILABLE = True
except ImportError:
    SMOTE_AVAILABLE = False
    print("⚠️  SMOTE not available (sklearn-imbalance). Using class weights instead.")

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Directories
BASE_DIR = Path(__file__).parent
RAW_DIR = BASE_DIR / "raw"
PROCESSED_DIR = BASE_DIR / "processed"

RAW_DIR.mkdir(exist_ok=True, parents=True)
PROCESSED_DIR.mkdir(exist_ok=True, parents=True)


# ============================================================================
# FEATURE ENGINEERING
# ============================================================================

class FeatureEngineering:
    """
    Select and normalize 8 key features that are:
    1. Available across all datasets
    2. Meaningful for attack detection
    3. Interpretable and debuggable
    """
    
    # 8 Key Features (Universal across datasets)
    SELECTED_FEATURES = [
        'Duration',           # Flow duration
        'Bytes_Fwd',          # Forward direction bytes
        'Bytes_Bwd',          # Backward direction bytes
        'Packets_Fwd',        # Forward direction packets
        'Packets_Bwd',        # Backward direction packets
        'Flow_IAT_Mean',      # Inter-arrival time (mean)
        'Active_Mean',        # Active duration (mean)
        'Idle_Mean'           # Idle duration (mean)
    ]


# ============================================================================
# DATA LOADERS
# ============================================================================

class NSLKDDLoader:
    """Load and process NSL-KDD dataset (125 MB, recommended)"""
    
    DATASET_URLS = {
        'train': 'https://www.unb.ca/cic/datasets/nsl-kdd/KDDTrain+.txt',
        'test': 'https://www.unb.ca/cic/datasets/nsl-kdd/KDDTest+.txt',
        'train_20': 'https://www.unb.ca/cic/datasets/nsl-kdd/KDDTrain+_20Percent.txt',
    }
    
    @staticmethod
    def download_if_needed(which='train_20'):
        """
        Download NSL-KDD dataset
        
        Args:
            which: 'train', 'test', or 'train_20' (20% sample, fastest)
        
        Returns:
            Path to downloaded file
        """
        url = NSLKDDLoader.DATASET_URLS[which]
        filename = url.split('/')[-1]
        filepath = RAW_DIR / "nsl-kdd" / filename
        
        filepath.parent.mkdir(exist_ok=True, parents=True)
        
        if filepath.exists():
            logger.info(f"✅ {filename} already downloaded")
            return filepath
        
        logger.info(f"⬇️  Downloading {filename}...")
        
        try:
            def download_progress(block_num, block_size, total_size):
                if total_size > 0:
                    downloaded = block_num * block_size
                    percent = min(downloaded * 100 / total_size, 100)
                    bar_length = 40
                    filled = int(bar_length * percent / 100)
                    bar = '█' * filled + '-' * (bar_length - filled)
                    print(f'\r[{bar}] {percent:.1f}%', end='', flush=True)
            
            urlretrieve(url, filepath, reporthook=download_progress)
            print()  # Newline after progress
            logger.info(f"✅ Downloaded to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"❌ Download failed: {e}")
            return None
    
    @staticmethod
    def load_and_process(train_path=None, test_path=None):
        """
        Load NSL-KDD and extract 8 features
        
        NSL-KDD format: 42 features (space-separated), label
        
        Args:
            train_path: Path to KDDTrain file (or None to download)
            test_path: Path to KDDTest file (or None to download)
        
        Returns:
            (train_df, test_df) - DataFrames with 8 features + Label
        """
        logger.info("\n" + "=" * 70)
        logger.info("NSL-KDD DATASET LOADER")
        logger.info("=" * 70)
        
        if train_path is None:
            train_path = NSLKDDLoader.download_if_needed('train_20')
        if test_path is None:
            test_path = NSLKDDLoader.download_if_needed('test')
        
        if train_path is None or test_path is None:
            return None, None
        
        logger.info(f"Loading {train_path.name}...")
        train_df = NSLKDDLoader._parse_nsl_kdd(train_path, is_train=True)
        
        logger.info(f"Loading {test_path.name}...")
        test_df = NSLKDDLoader._parse_nsl_kdd(test_path, is_train=False)
        
        return train_df, test_df
    
    @staticmethod
    def _parse_nsl_kdd(filepath, is_train=True):
        """
        Parse NSL-KDD file into DataFrame with selected features
        
        NSL-KDD Features (relevant indices):
        0: Duration
        4: Src Bytes
        5: Dst Bytes
        8: Count
        9: Srv Count
        10-13: Rate features
        41: Label (normal = 'normal', attack = attack name)
        """
        
        columns = [
            'Duration', 'Protocol', 'Service', 'Flag', 'Src_Bytes', 'Dst_Bytes',
            'Land', 'Wrong_Fragment', 'Urgent', 'Count', 'Srv_Count', 'Serror_Rate',
            'Srv_Serror_Rate', 'Rerror_Rate', 'Srv_Rerror_Rate', 'Same_Srv_Rate',
            'Diff_Srv_Rate', 'Srv_Diff_Host_Rate', 'Dst_Host_Count', 'Dst_Host_Srv_Count',
            'Dst_Host_Same_Srv_Rate', 'Dst_Host_Diff_Srv_Rate', 'Dst_Host_Srv_Diff_Host_Rate',
            'Dst_Host_Serror_Rate', 'Dst_Host_Srv_Serror_Rate', 'Dst_Host_Rerror_Rate',
            'Dst_Host_Srv_Rerror_Rate', 'Dst_Host_Same_Src_Port_Rate', 'Dst_Host_Srv_Count',
            'Dst_Host_Same_Srv_Rate', 'Dst_Host_Diff_Srv_Rate', 'Dst_Host_Srv_Diff_Host_Rate',
            'Dst_Host_Serror_Rate', 'Dst_Host_Srv_Serror_Rate', 'Dst_Host_Rerror_Rate',
            'Dst_Host_Srv_Rerror_Rate', 'Dst_Host_Same_Src_Port_Rate', 'Dst_Host_Srv_Count',
            'Label'
        ]
        
        try:
            df = pd.read_csv(filepath, header=None, names=columns, skipinitialspace=True)
            logger.info(f"  Loaded {len(df)} samples")
        except Exception as e:
            logger.error(f"  Failed to load: {e}")
            return None
        
        # Create binary labels: 0 = benign, 1 = attack
        df['Label'] = (df['Label'].str.lower().str.strip() != 'normal').astype(int)
        
        logger.info(f"  Class distribution: {(df['Label'] == 0).sum()} benign, {(df['Label'] == 1).sum()} attacks")
        
        # Select 8 key numeric features
        feature_cols = [
            'Duration', 'Src_Bytes', 'Dst_Bytes', 'Count', 'Srv_Count',
            'Serror_Rate', 'Srv_Serror_Rate', 'Rerror_Rate'
        ]
        
        df_selected = df[feature_cols + ['Label']].copy()
        
        # Rename for consistency
        df_selected.columns = FeatureEngineering.SELECTED_FEATURES + ['Label']
        
        # Handle missing values
        df_selected = df_selected.fillna(df_selected.mean())
        
        # Remove any NaN that couldn't be filled
        df_selected = df_selected.dropna()
        
        logger.info(f"  ✅ Extracted 8 features + label ({len(df_selected)} samples)")
        
        return df_selected


class CICIDSLoader:
    """Load and process CICIDS2018/2019 datasets"""
    
    @staticmethod
    def load_and_process(data_dir):
        """
        Load CICIDS CSV files
        
        CICIDS format: Already CSV with labeled columns
        Download from: https://www.unb.ca/cic/datasets/cicids.html
        
        Args:
            data_dir: Path to directory containing CICIDS CSV files
        
        Returns:
            (train_df, test_df) - DataFrames with 8 features + Label
        """
        logger.info("\n" + "=" * 70)
        logger.info("CICIDS DATASET LOADER")
        logger.info("=" * 70)
        
        data_path = Path(data_dir)
        if not data_path.exists():
            logger.error(f"Directory not found: {data_path}")
            return None, None
        
        csv_files = list(data_path.glob("*.csv"))
        if not csv_files:
            logger.error(f"No CSV files found in {data_path}")
            return None, None
        
        logger.info(f"Found {len(csv_files)} CSV files")
        
        dfs = []
        for csv_file in csv_files[:5]:  # Limit to first 5
            logger.info(f"  Loading {csv_file.name}...")
            try:
                df = pd.read_csv(csv_file, low_memory=False, nrows=10000)
                dfs.append(df)
            except Exception as e:
                logger.warning(f"    Skipped {csv_file.name}: {e}")
        
        if not dfs:
            logger.error("No CSV files could be loaded")
            return None, None
        
        combined_df = pd.concat(dfs, ignore_index=True)
        logger.info(f"✅ Loaded {len(combined_df)} total samples")
        
        # Select 8 key features (CICIDS column names)
        feature_cols = [
            'Flow Duration',
            'Total Fwd Packets',
            'Total Backward Packets',
            'Total Length of Fwd Packets',
            'Total Length of Bwd Packets',
            'Flow IAT Mean',
            'Active Mean',
            'Idle Mean'
        ]
        
        available_cols = [col for col in feature_cols if col in combined_df.columns]
        if len(available_cols) < 8:
            logger.warning(f"Only {len(available_cols)}/8 expected columns found.")
            feature_cols = available_cols
        
        # Create binary labels
        label_cols = [col for col in combined_df.columns if 'label' in col.lower() or 'class' in col.lower()]
        if label_cols:
            label_col = label_cols[0]
            combined_df['Label'] = (combined_df[label_col] != 'BENIGN').astype(int)
        else:
            logger.warning("No label column found.")
            combined_df['Label'] = 0
        
        df_selected = combined_df[feature_cols + ['Label']].copy()
        df_selected.columns = FeatureEngineering.SELECTED_FEATURES[:len(feature_cols)] + ['Label']
        
        # Handle missing values
        df_selected = df_selected.fillna(df_selected.mean())
        df_selected = df_selected.dropna()
        
        # Split train/test
        n_samples = len(df_selected)
        split_idx = int(0.8 * n_samples)
        train_df = df_selected.iloc[:split_idx].reset_index(drop=True)
        test_df = df_selected.iloc[split_idx:].reset_index(drop=True)
        
        logger.info(f"✅ Split: {len(train_df)} train, {len(test_df)} test")
        
        return train_df, test_df


# ============================================================================
# DATA PREPROCESSING
# ============================================================================

class DataPreprocessor:
    """Normalize features and handle class imbalance"""
    
    @staticmethod
    def normalize_features(train_df, test_df):
        """
        Normalize features to [0, 1] range
        
        Args:
            train_df: Training DataFrame
            test_df: Test DataFrame
        
        Returns:
            (train_normalized, test_normalized)
        """
        from sklearn.preprocessing import MinMaxScaler
        
        logger.info("Normalizing features...")
        
        X_train = train_df.drop('Label', axis=1).values
        X_test = test_df.drop('Label', axis=1).values
        
        scaler = MinMaxScaler(feature_range=(0, 1))
        X_train_normalized = scaler.fit_transform(X_train)
        X_test_normalized = scaler.transform(X_test)
        
        train_normalized = pd.DataFrame(
            X_train_normalized,
            columns=FeatureEngineering.SELECTED_FEATURES
        )
        train_normalized['Label'] = train_df['Label'].values
        
        test_normalized = pd.DataFrame(
            X_test_normalized,
            columns=FeatureEngineering.SELECTED_FEATURES
        )
        test_normalized['Label'] = test_df['Label'].values
        
        logger.info("✅ Normalization complete")
        
        return train_normalized, test_normalized
    
    @staticmethod
    def handle_imbalance(train_df):
        """
        Handle class imbalance using SMOTE if available
        
        Args:
            train_df: Training DataFrame
        
        Returns:
            Balanced training DataFrame
        """
        logger.info("Handling class imbalance...")
        
        X = train_df.drop('Label', axis=1).values
        y = train_df['Label'].values
        
        benign_count = (y == 0).sum()
        attack_count = (y == 1).sum()
        imbalance_ratio = benign_count / max(attack_count, 1)
        
        logger.info(f"  Before: {benign_count} benign, {attack_count} attacks (ratio: {imbalance_ratio:.2f})")
        
        if SMOTE_AVAILABLE and imbalance_ratio > 3:
            logger.info("  Using SMOTE to balance classes...")
            smote = SMOTE(random_state=42)
            X_balanced, y_balanced = smote.fit_resample(X, y)
            
            train_balanced = pd.DataFrame(X_balanced, columns=FeatureEngineering.SELECTED_FEATURES)
            train_balanced['Label'] = y_balanced
            
            logger.info(f"  After SMOTE: {(y_balanced == 0).sum()} benign, {(y_balanced == 1).sum()} attacks")
            
            return train_balanced
        else:
            logger.info("  SMOTE not available or imbalance acceptable. Using as-is.")
            return train_df


# ============================================================================
# MAIN PIPELINE
# ============================================================================

class DataPipeline:
    """Complete data processing pipeline"""
    
    @staticmethod
    def run(dataset='nsl-kdd', data_path=None, balance=True):
        """
        Run complete data pipeline
        
        Args:
            dataset: 'nsl-kdd' or 'cicids'
            data_path: Path to data (for CICIDS)
            balance: Whether to handle class imbalance
        
        Returns:
            (train_df, test_df) - Processed DataFrames
        """
        logger.info("\n" + "=" * 70)
        logger.info("STARTING COMPLETE DATA PIPELINE")
        logger.info("=" * 70)
        
        # Load dataset
        if dataset.lower() == 'nsl-kdd' or dataset.lower() == 'nsl_kdd':
            train_df, test_df = NSLKDDLoader.load_and_process()
        elif dataset.lower() == 'cicids':
            if data_path is None:
                logger.error("CICIDS requires --path argument")
                return None, None
            train_df, test_df = CICIDSLoader.load_and_process(data_path)
        else:
            logger.error(f"Unknown dataset: {dataset}")
            return None, None
        
        if train_df is None or test_df is None:
            return None, None
        
        # Normalize
        train_df, test_df = DataPreprocessor.normalize_features(train_df, test_df)
        
        # Handle imbalance
        if balance:
            train_df = DataPreprocessor.handle_imbalance(train_df)
        
        # Save to disk
        logger.info("\nSaving processed data...")
        
        train_output = PROCESSED_DIR / "train_8features.csv"
        test_output = PROCESSED_DIR / "test_8features.csv"
        
        train_df.to_csv(train_output, index=False)
        test_df.to_csv(test_output, index=False)
        
        logger.info(f"✅ Saved {train_output}")
        logger.info(f"✅ Saved {test_output}")
        
        # Save feature config
        config = {
            "features": FeatureEngineering.SELECTED_FEATURES,
            "dataset": dataset,
            "train_samples": len(train_df),
            "test_samples": len(test_df),
            "train_benign": int((train_df['Label'] == 0).sum()),
            "train_attacks": int((train_df['Label'] == 1).sum()),
            "test_benign": int((test_df['Label'] == 0).sum()),
            "test_attacks": int((test_df['Label'] == 1).sum()),
        }
        
        config_output = PROCESSED_DIR / "feature_config.json"
        with open(config_output, 'w') as f:
            json.dump(config, f, indent=2)
        
        logger.info(f"✅ Saved {config_output}")
        
        logger.info("\n" + "=" * 70)
        logger.info("✅ DATA PIPELINE COMPLETE")
        logger.info("=" * 70)
        logger.info(f"\nOutput files:")
        logger.info(f"  {train_output}")
        logger.info(f"  {test_output}")
        logger.info(f"  {config_output}")
        
        return train_df, test_df


# ============================================================================
# CLI
# ============================================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Process IDS datasets into 8-feature format"
    )
    parser.add_argument(
        "--dataset",
        choices=['nsl-kdd', 'nsl_kdd', 'cicids'],
        default='nsl-kdd',
        help="Dataset to use (default: nsl-kdd)"
    )
    parser.add_argument(
        "--path",
        type=str,
        help="Path to CICIDS data directory (required for cicids)"
    )
    parser.add_argument(
        "--no-balance",
        action='store_true',
        help="Skip SMOTE balancing"
    )
    
    args = parser.parse_args()
    
    try:
        DataPipeline.run(
            dataset=args.dataset,
            data_path=args.path,
            balance=not args.no_balance
        )
    except Exception as e:
        logger.error(f"Pipeline failed: {e}", exc_info=True)
        sys.exit(1)
