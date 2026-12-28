"""
Feature Extraction Engine
Extracts and normalizes flow-level statistics from network traffic

Supports:
- CICIDS2017 dataset
- NSL-KDD dataset
- Real-time OpenFlow statistics
"""

import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.preprocessing import StandardScaler, MinMaxScaler
import logging
from typing import Dict, List, Tuple, Any, Optional
import pickle

from ..constants import (
    CORE_FEATURES, EXTENDED_FEATURES, FEATURE_COUNT,
    CICIDS_FEATURE_MAPPING, CICIDS_LABEL_MAPPING,
    FEATURE_SCALING_METHOD
)

logger = logging.getLogger(__name__)


class FeatureExtractor:
    """
    Extracts and normalizes features from network flows
    
    Standardizes features across different data sources:
    - CICIDS2017
    - NSL-KDD
    - Real-time OpenFlow statistics
    """
    
    def __init__(self, feature_set: str = 'extended'):
        """
        Initialize feature extractor
        
        Args:
            feature_set: 'core' (8 features) or 'extended' (15 features)
        """
        self.feature_set = feature_set
        self.features = EXTENDED_FEATURES if feature_set == 'extended' else CORE_FEATURES
        self.num_features = len(self.features)
        
        # Scalers
        self.scaler = None
        self.scaler_type = FEATURE_SCALING_METHOD
        
        logger.info(f"✅ Feature extractor initialized with {self.num_features} {feature_set} features")
    
    # ========================================================================
    # DATASET LOADING AND PARSING
    # ========================================================================
    
    def load_cicids2017(self, filepath: str, label_column: str = 'Label') -> pd.DataFrame:
        """
        Load CICIDS2017 dataset and extract features
        
        Args:
            filepath: Path to CICIDS2017 CSV file
            label_column: Name of label column
        
        Returns:
            DataFrame with extracted and normalized features
        
        Example:
            df = extractor.load_cicids2017('CICIDS2017.csv')
            # Returns DataFrame with columns: [feature1, feature2, ..., Label]
        """
        logger.info(f"Loading CICIDS2017 from {filepath}...")
        
        try:
            # Load CSV
            df = pd.read_csv(filepath, low_memory=False)
            logger.info(f"   Loaded {len(df)} samples")
            
            # Map labels
            if label_column in df.columns:
                df['Label'] = df[label_column].map(CICIDS_LABEL_MAPPING)
                df = df.dropna(subset=['Label'])
                logger.info(f"   After label mapping: {len(df)} samples")
            
            # Extract features
            feature_cols = [col for col in self.features if col in df.columns]
            
            if len(feature_cols) < len(self.features):
                missing = set(self.features) - set(feature_cols)
                logger.warning(f"   Missing columns: {missing}")
            
            # Create output dataframe
            output_df = pd.DataFrame(index=df.index)
            for feature in self.features:
                if feature in df.columns:
                    output_df[feature] = df[feature]
                else:
                    output_df[feature] = 0  # Default for missing features
            
            output_df['Label'] = df['Label']
            
            # Handle missing values
            output_df = self._handle_missing_values(output_df)
            
            logger.info(f"✅ Extracted {len(output_df)} samples with {len(self.features)} features")
            
            return output_df
        
        except Exception as e:
            logger.error(f"❌ Failed to load CICIDS2017: {e}")
            raise
    
    def load_nslkdd(self, train_file: str, test_file: str) -> Tuple[pd.DataFrame, pd.DataFrame]:
        """
        Load NSL-KDD dataset (already processed into 8 features)
        
        Args:
            train_file: Path to training CSV
            test_file: Path to test CSV
        
        Returns:
            Tuple of (train_df, test_df)
        """
        logger.info(f"Loading NSL-KDD from {train_file} and {test_file}...")
        
        try:
            train_df = pd.read_csv(train_file)
            test_df = pd.read_csv(test_file)
            
            logger.info(f"   Train: {len(train_df)} samples")
            logger.info(f"   Test: {len(test_df)} samples")
            
            # Handle missing values
            train_df = self._handle_missing_values(train_df)
            test_df = self._handle_missing_values(test_df)
            
            logger.info(f"✅ Loaded NSL-KDD datasets")
            
            return train_df, test_df
        
        except Exception as e:
            logger.error(f"❌ Failed to load NSL-KDD: {e}")
            raise
    
    # ========================================================================
    # FEATURE NORMALIZATION
    # ========================================================================
    
    def fit_scaler(self, X: np.ndarray) -> None:
        """
        Fit scaler on training data
        
        Args:
            X: Training feature matrix (n_samples, n_features)
        """
        logger.info(f"Fitting {self.scaler_type} scaler on {len(X)} samples...")
        
        if self.scaler_type == 'standard':
            self.scaler = StandardScaler()
        else:  # minmax
            self.scaler = MinMaxScaler()
        
        self.scaler.fit(X)
        logger.info("✅ Scaler fitted")
    
    def transform(self, X: np.ndarray) -> np.ndarray:
        """
        Normalize features using fitted scaler
        
        Args:
            X: Feature matrix (n_samples, n_features)
        
        Returns:
            Normalized feature matrix
        """
        if self.scaler is None:
            logger.warning("⚠️  Scaler not fitted. Fitting on provided data...")
            self.fit_scaler(X)
        
        return self.scaler.transform(X)
    
    def save_scaler(self, filepath: str) -> None:
        """Save fitted scaler to disk"""
        if self.scaler is None:
            logger.error("❌ No scaler to save")
            return
        
        with open(filepath, 'wb') as f:
            pickle.dump(self.scaler, f)
        logger.info(f"✅ Scaler saved to {filepath}")
    
    def load_scaler(self, filepath: str) -> None:
        """Load scaler from disk"""
        with open(filepath, 'rb') as f:
            self.scaler = pickle.load(f)
        logger.info(f"✅ Scaler loaded from {filepath}")
    
    # ========================================================================
    # REAL-TIME FEATURE EXTRACTION FROM OPENFLOW
    # ========================================================================
    
    def extract_from_openflow_stats(self, flow_stats: Dict[str, Any]) -> np.ndarray:
        """
        Extract features from OpenFlow flow statistics
        
        Args:
            flow_stats: OpenFlow statistics dictionary
                {
                    'duration_seconds': int,
                    'byte_count': int,
                    'packet_count': int,
                    ...
                }
        
        Returns:
            Feature vector (normalized)
        
        Example:
            stats = {
                'duration_seconds': 120,
                'byte_count': 5000,
                'packet_count': 50,
                ...
            }
            features = extractor.extract_from_openflow_stats(stats)
        """
        
        # Map OpenFlow stats to features
        feature_vector = {}
        
        # Extract from OpenFlow naming conventions
        feature_vector['Duration'] = flow_stats.get('duration_seconds', 0)
        feature_vector['Bytes_Fwd'] = flow_stats.get('byte_count', 0)
        feature_vector['Bytes_Bwd'] = flow_stats.get('byte_count_reverse', 0)
        feature_vector['Packets_Fwd'] = flow_stats.get('packet_count', 0)
        feature_vector['Packets_Bwd'] = flow_stats.get('packet_count_reverse', 0)
        feature_vector['Flow_IAT_Mean'] = flow_stats.get('flow_iat_mean', 0)
        feature_vector['Active_Mean'] = flow_stats.get('active_mean', 0)
        feature_vector['Idle_Mean'] = flow_stats.get('idle_mean', 0)
        
        # Extended features
        if self.feature_set == 'extended':
            feature_vector['Fwd_IAT_Max'] = flow_stats.get('fwd_iat_max', 0)
            feature_vector['Bwd_IAT_Max'] = flow_stats.get('bwd_iat_max', 0)
            feature_vector['Active_Max'] = flow_stats.get('active_max', 0)
            feature_vector['Idle_Max'] = flow_stats.get('idle_max', 0)
            feature_vector['Fwd_PSH_Cnt'] = flow_stats.get('fwd_psh_count', 0)
            feature_vector['Bwd_PSH_Cnt'] = flow_stats.get('bwd_psh_count', 0)
        
        # Create feature array in correct order
        features = np.array([
            [feature_vector.get(feat, 0) for feat in self.features]
        ], dtype=np.float32)
        
        # Normalize
        if self.scaler is None:
            logger.warning("⚠️  Scaler not fitted. Using raw features")
            return features
        
        return self.scaler.transform(features)
    
    # ========================================================================
    # UTILITY METHODS
    # ========================================================================
    
    def _handle_missing_values(self, df: pd.DataFrame) -> pd.DataFrame:
        """Handle missing values in dataset"""
        
        # Count missing values
        missing = df.isnull().sum()
        if missing.sum() > 0:
            logger.warning(f"   Found {missing.sum()} missing values")
            
            # Fill missing numeric columns with 0
            for col in df.columns:
                if df[col].dtype in [np.float64, np.int64, np.float32, np.int32]:
                    df[col].fillna(0, inplace=True)
            
            logger.info(f"   Filled missing values with 0")
        
        return df
    
    def get_feature_info(self) -> Dict[str, Any]:
        """Get feature information"""
        return {
            'feature_set': self.feature_set,
            'num_features': self.num_features,
            'features': self.features,
            'scaler_type': self.scaler_type,
            'scaler_fitted': self.scaler is not None
        }


class DataPipeline:
    """
    Complete data pipeline for training and inference
    
    Handles:
    - Dataset loading
    - Feature extraction
    - Data splitting
    - Normalization
    - Batch processing
    """
    
    def __init__(self, feature_set: str = 'extended'):
        """Initialize data pipeline"""
        self.extractor = FeatureExtractor(feature_set)
        self.X_train = None
        self.y_train = None
        self.X_test = None
        self.y_test = None
        logger.info("✅ Data pipeline initialized")
    
    def prepare_cicids2017(self, filepath: str, test_split: float = 0.2) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """
        Prepare CICIDS2017 for training
        
        Args:
            filepath: Path to CSV file
            test_split: Test set fraction
        
        Returns:
            Tuple of (X_train, y_train, X_test, y_test)
        """
        logger.info("Preparing CICIDS2017 dataset...")
        
        # Load data
        df = self.extractor.load_cicids2017(filepath)
        
        # Split features and labels
        X = df[self.extractor.features].values
        y = df['Label'].values
        
        # Fit scaler on training data
        n_train = int(len(X) * (1 - test_split))
        self.extractor.fit_scaler(X[:n_train])
        
        # Normalize all data
        X_normalized = self.extractor.transform(X)
        
        # Split
        self.X_train = X_normalized[:n_train]
        self.y_train = y[:n_train]
        self.X_test = X_normalized[n_train:]
        self.y_test = y[n_train:]
        
        logger.info(f"✅ Data prepared:")
        logger.info(f"   Train: {len(self.X_train)} samples")
        logger.info(f"   Test: {len(self.X_test)} samples")
        
        return self.X_train, self.y_train, self.X_test, self.y_test
    
    def prepare_nslkdd(self, train_file: str, test_file: str) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """Prepare NSL-KDD for training"""
        logger.info("Preparing NSL-KDD dataset...")
        
        # Load data
        train_df, test_df = self.extractor.load_nslkdd(train_file, test_file)
        
        # Extract features
        X_train = train_df[self.extractor.features].values
        y_train = train_df['Label'].values
        X_test = test_df[self.extractor.features].values
        y_test = test_df['Label'].values
        
        # Fit scaler on training data
        self.extractor.fit_scaler(X_train)
        
        # Normalize
        X_train_norm = self.extractor.transform(X_train)
        X_test_norm = self.extractor.transform(X_test)
        
        self.X_train = X_train_norm
        self.y_train = y_train
        self.X_test = X_test_norm
        self.y_test = y_test
        
        logger.info(f"✅ Data prepared:")
        logger.info(f"   Train: {len(self.X_train)} samples")
        logger.info(f"   Test: {len(self.X_test)} samples")
        
        return self.X_train, self.y_train, self.X_test, self.y_test
    
    def get_batch(self, batch_size: int = 100, training: bool = True) -> Tuple[np.ndarray, np.ndarray]:
        """
        Get a batch of data for training or testing
        
        Args:
            batch_size: Number of samples per batch
            training: If True, use training data; else use test data
        
        Yields:
            Tuples of (batch_X, batch_y)
        """
        X = self.X_train if training else self.X_test
        y = self.y_train if training else self.y_test
        
        if X is None:
            raise ValueError("Data not prepared. Call prepare_*() first.")
        
        n_batches = (len(X) + batch_size - 1) // batch_size
        
        for i in range(n_batches):
            start = i * batch_size
            end = min((i + 1) * batch_size, len(X))
            
            yield X[start:end], y[start:end]

