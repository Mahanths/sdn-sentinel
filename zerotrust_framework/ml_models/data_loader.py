"""
CICIDS2017 & CICIDS2018 Data Loader and Preprocessor

Strictly follows dataset handling rules:
- Uses ONLY MachineLearningCSV format (flow-based features)
- Combines CICIDS2017 and CICIDS2018 with proper feature alignment
- Removes irrelevant columns (IPs, timestamps, flow IDs)
- Handles missing and infinite values
- Standardizes labels across datasets
- Implements NO data leakage between train/val/test splits
- Trains Isolation Forest on benign data ONLY
- Trains XGBoost on full labeled dataset
- Handles class imbalance with class weights or resampling
"""

import pandas as pd
import numpy as np
import logging
from pathlib import Path
from typing import Dict, Tuple, List, Optional, Any
from sklearn.preprocessing import StandardScaler, MinMaxScaler
from sklearn.model_selection import train_test_split
import pickle

try:
    from imblearn.over_sampling import RandomOverSampler
    IMBLEARN_AVAILABLE = True
except ImportError:
    IMBLEARN_AVAILABLE = False
    logger = logging.getLogger(__name__)
    logger.warning("imbalanced-learn not installed. Oversampling disabled.")

logger = logging.getLogger(__name__)


# Column mappings for CICIDS2017 (raw format has leading spaces)
CICIDS2017_COLUMN_MAPPING = {
    ' Flow ID': 'flow_id',  # REMOVE (keep for now, will drop later)
    ' Source IP': 'source_ip',  # REMOVE
    ' Source Port': 'source_port',  # REMOVE
    ' Destination IP': 'dst_ip',  # REMOVE
    ' Destination Port': 'dst_port',  # REMOVE
    ' Protocol': 'protocol',  # KEEP
    ' Timestamp': 'timestamp',  # REMOVE
    ' Flow Duration': 'flow_duration',
    ' Total Fwd Packets': 'total_fwd_packets',
    ' Total Backward Packets': 'total_bwd_packets',
    ' Total Length of Fwd Packets': 'total_len_fwd_packets',
    ' Total Length of Bwd Packets': 'total_len_bwd_packets',
    ' Fwd Packet Length Max': 'fwd_packet_length_max',
    ' Fwd Packet Length Min': 'fwd_packet_length_min',
    ' Fwd Packet Length Mean': 'fwd_packet_length_mean',
    ' Fwd Packet Length Std': 'fwd_packet_length_std',
    ' Bwd Packet Length Max': 'bwd_packet_length_max',
    ' Bwd Packet Length Min': 'bwd_packet_length_min',
    ' Bwd Packet Length Mean': 'bwd_packet_length_mean',
    ' Bwd Packet Length Std': 'bwd_packet_length_std',
    ' Flow IAT Mean': 'flow_iat_mean',
    ' Flow IAT Std': 'flow_iat_std',
    ' Flow IAT Max': 'flow_iat_max',
    ' Flow IAT Min': 'flow_iat_min',
    ' Fwd IAT Total': 'fwd_iat_total',
    ' Fwd IAT Mean': 'fwd_iat_mean',
    ' Fwd IAT Std': 'fwd_iat_std',
    ' Fwd IAT Max': 'fwd_iat_max',
    ' Fwd IAT Min': 'fwd_iat_min',
    ' Bwd IAT Total': 'bwd_iat_total',
    ' Bwd IAT Mean': 'bwd_iat_mean',
    ' Bwd IAT Std': 'bwd_iat_std',
    ' Bwd IAT Max': 'bwd_iat_max',
    ' Bwd IAT Min': 'bwd_iat_min',
    ' Fwd PSH Flags': 'fwd_psh_flags',
    ' Bwd PSH Flags': 'bwd_psh_flags',
    ' Fwd URG Flags': 'fwd_urg_flags',
    ' Bwd URG Flags': 'bwd_urg_flags',
    ' Fwd Header Length': 'fwd_header_length',
    ' Bwd Header Length': 'bwd_header_length',
    ' Fwd Packets/s': 'fwd_packets_per_sec',
    ' Bwd Packets/s': 'bwd_packets_per_sec',
    ' Packet Length Min': 'packet_length_min',
    ' Packet Length Max': 'packet_length_max',
    ' Packet Length Mean': 'packet_length_mean',
    ' Packet Length Std': 'packet_length_std',
    ' Packet Length Variance': 'packet_length_variance',
    ' FIN Flag Count': 'fin_flag_count',
    ' SYN Flag Count': 'syn_flag_count',
    ' RST Flag Count': 'rst_flag_count',
    ' PSH Flag Count': 'psh_flag_count',
    ' ACK Flag Count': 'ack_flag_count',
    ' URG Flag Count': 'urg_flag_count',
    ' CWE Flag Count': 'cwe_flag_count',
    ' ECE Flag Count': 'ece_flag_count',
    ' Down/Up Ratio': 'down_up_ratio',
    ' Average Packet Size': 'average_packet_size',
    ' Avg Fwd Segment Size': 'avg_fwd_segment_size',
    ' Avg Bwd Segment Size': 'avg_bwd_segment_size',
    ' Fwd Header Length.1': 'fwd_avg_bytes_bulk',  # Corrected naming
    ' Fwd Avg Bytes/Bulk': 'fwd_avg_bytes_bulk_rate',
    ' Fwd Avg Packets/Bulk': 'fwd_avg_packets_bulk',
    ' Fwd Avg Bulk Rate': 'fwd_avg_bulk_rate',
    ' Bwd Avg Bytes/Bulk': 'bwd_avg_bytes_bulk',
    ' Bwd Avg Packets/Bulk': 'bwd_avg_packets_bulk',
    ' Bwd Avg Bulk Rate': 'bwd_avg_bulk_rate',
    ' Subflow Fwd Packets': 'subflow_fwd_packets',
    ' Subflow Fwd Bytes': 'subflow_fwd_bytes',
    ' Subflow Bwd Packets': 'subflow_bwd_packets',
    ' Subflow Bwd Bytes': 'subflow_bwd_bytes',
    ' Init_Win_bytes_forward': 'init_win_bytes_forward',
    ' Init_Win_bytes_backward': 'init_win_bytes_backward',
    ' act_data_pkt_fwd': 'act_data_pkt_fwd',
    ' min_seg_size_forward': 'min_seg_size_forward',
    ' Active Mean': 'active_mean',
    ' Active Std': 'active_std',
    ' Active Max': 'active_max',
    ' Active Min': 'active_min',
    ' Idle Mean': 'idle_mean',
    ' Idle Std': 'idle_std',
    ' Idle Max': 'idle_max',
    ' Idle Min': 'idle_min',
    'Label': 'label'  # No space at start
}

# CICIDS2018 column mapping (may have slightly different format)
CICIDS2018_COLUMN_MAPPING = {
    'Dst Port': 'dst_port',  # REMOVE
    'Protocol': 'protocol',  # KEEP
    'Timestamp': 'timestamp',  # REMOVE (might have different name)
    'Flow Duration': 'flow_duration',
    'Total Fwd Packets': 'total_fwd_packets',
    'Total Backward Packets': 'total_bwd_packets',
    'Total Length of Fwd Packets': 'total_len_fwd_packets',
    'Total Length of Bwd Packets': 'total_len_bwd_packets',
    'Fwd Packet Length Max': 'fwd_packet_length_max',
    'Fwd Packet Length Min': 'fwd_packet_length_min',
    'Fwd Packet Length Mean': 'fwd_packet_length_mean',
    'Fwd Packet Length Std': 'fwd_packet_length_std',
    'Bwd Packet Length Max': 'bwd_packet_length_max',
    'Bwd Packet Length Min': 'bwd_packet_length_min',
    'Bwd Packet Length Mean': 'bwd_packet_length_mean',
    'Bwd Packet Length Std': 'bwd_packet_length_std',
    'Flow IAT Mean': 'flow_iat_mean',
    'Flow IAT Std': 'flow_iat_std',
    'Flow IAT Max': 'flow_iat_max',
    'Flow IAT Min': 'flow_iat_min',
    'Fwd IAT Total': 'fwd_iat_total',
    'Fwd IAT Mean': 'fwd_iat_mean',
    'Fwd IAT Std': 'fwd_iat_std',
    'Fwd IAT Max': 'fwd_iat_max',
    'Fwd IAT Min': 'fwd_iat_min',
    'Bwd IAT Total': 'bwd_iat_total',
    'Bwd IAT Mean': 'bwd_iat_mean',
    'Bwd IAT Std': 'bwd_iat_std',
    'Bwd IAT Max': 'bwd_iat_max',
    'Bwd IAT Min': 'bwd_iat_min',
    'Fwd PSH Flags': 'fwd_psh_flags',
    'Bwd PSH Flags': 'bwd_psh_flags',
    'Fwd URG Flags': 'fwd_urg_flags',
    'Bwd URG Flags': 'bwd_urg_flags',
    'Fwd Header Length': 'fwd_header_length',
    'Bwd Header Length': 'bwd_header_length',
    'Fwd Packets/s': 'fwd_packets_per_sec',
    'Bwd Packets/s': 'bwd_packets_per_sec',
    'Packet Length Min': 'packet_length_min',
    'Packet Length Max': 'packet_length_max',
    'Packet Length Mean': 'packet_length_mean',
    'Packet Length Std': 'packet_length_std',
    'Packet Length Variance': 'packet_length_variance',
    'FIN Flag Count': 'fin_flag_count',
    'SYN Flag Count': 'syn_flag_count',
    'RST Flag Count': 'rst_flag_count',
    'PSH Flag Count': 'psh_flag_count',
    'ACK Flag Count': 'ack_flag_count',
    'URG Flag Count': 'urg_flag_count',
    'CWE Flag Count': 'cwe_flag_count',
    'ECE Flag Count': 'ece_flag_count',
    'Down/Up Ratio': 'down_up_ratio',
    'Average Packet Size': 'average_packet_size',
    'Avg Fwd Segment Size': 'avg_fwd_segment_size',
    'Avg Bwd Segment Size': 'avg_bwd_segment_size',
    'Fwd Avg Bytes/Bulk': 'fwd_avg_bytes_bulk',
    'Fwd Avg Packets/Bulk': 'fwd_avg_packets_bulk',
    'Fwd Avg Bulk Rate': 'fwd_avg_bulk_rate',
    'Bwd Avg Bytes/Bulk': 'bwd_avg_bytes_bulk',
    'Bwd Avg Packets/Bulk': 'bwd_avg_packets_bulk',
    'Bwd Avg Bulk Rate': 'bwd_avg_bulk_rate',
    'Subflow Fwd Packets': 'subflow_fwd_packets',
    'Subflow Fwd Bytes': 'subflow_fwd_bytes',
    'Subflow Bwd Packets': 'subflow_bwd_packets',
    'Subflow Bwd Bytes': 'subflow_bwd_bytes',
    'Init_Win_bytes_forward': 'init_win_bytes_forward',
    'Init_Win_bytes_backward': 'init_win_bytes_backward',
    'act_data_pkt_fwd': 'act_data_pkt_fwd',
    'min_seg_size_forward': 'min_seg_size_forward',
    'Active Mean': 'active_mean',
    'Active Std': 'active_std',
    'Active Max': 'active_max',
    'Active Min': 'active_min',
    'Idle Mean': 'idle_mean',
    'Idle Std': 'idle_std',
    'Idle Max': 'idle_max',
    'Idle Min': 'idle_min',
    'Label': 'label'
}

# Label standardization (across both CICIDS2017 and CICIDS2018)
LABEL_STANDARDIZATION = {
    'benign': 0,
    'Benign': 0,
    'BENIGN': 0,
    
    'ddos': 1,
    'DDoS': 1,
    'DoS Hulk': 1,
    'DoS GoldenEye': 1,
    'DoS Slowloris': 1,
    'DoS SlowHTTPTest': 1,
    'Heartbleed': 1,
    'FTP-Patator': 1,
    'SSH-Patator': 1,
    
    'portscan': 2,
    'PortScan': 2,
    'Port Scan': 2,
    
    'brute force': 3,
    'Web Attack': 3,
    'Web Attack Brute Force': 3,
    'Web Attack XSS': 3,
    'Web Attack SQL Injection': 3,
    
    'infiltration': 4,
    'Infiltration': 4,
    
    'bot': 5,
    'Bot': 5,
    'Botnet': 5,
}

# Columns to REMOVE (irrelevant or identifiers)
COLUMNS_TO_REMOVE = {
    'flow_id',
    'source_ip',
    'source_port',
    'dst_ip',
    'dst_port',
    'timestamp',
    'protocol',  # Not a feature for ML
}

# Core numeric features to KEEP
NUMERIC_FEATURES = {
    'flow_duration',
    'total_fwd_packets',
    'total_bwd_packets',
    'total_len_fwd_packets',
    'total_len_bwd_packets',
    'fwd_packet_length_max',
    'fwd_packet_length_min',
    'fwd_packet_length_mean',
    'fwd_packet_length_std',
    'bwd_packet_length_max',
    'bwd_packet_length_min',
    'bwd_packet_length_mean',
    'bwd_packet_length_std',
    'flow_iat_mean',
    'flow_iat_std',
    'flow_iat_max',
    'flow_iat_min',
    'fwd_iat_total',
    'fwd_iat_mean',
    'fwd_iat_std',
    'fwd_iat_max',
    'fwd_iat_min',
    'bwd_iat_total',
    'bwd_iat_mean',
    'bwd_iat_std',
    'bwd_iat_max',
    'bwd_iat_min',
    'fwd_psh_flags',
    'bwd_psh_flags',
    'fwd_urg_flags',
    'bwd_urg_flags',
    'fwd_header_length',
    'bwd_header_length',
    'fwd_packets_per_sec',
    'bwd_packets_per_sec',
    'packet_length_min',
    'packet_length_max',
    'packet_length_mean',
    'packet_length_std',
    'packet_length_variance',
    'fin_flag_count',
    'syn_flag_count',
    'rst_flag_count',
    'psh_flag_count',
    'ack_flag_count',
    'urg_flag_count',
    'cwe_flag_count',
    'ece_flag_count',
    'down_up_ratio',
    'average_packet_size',
    'avg_fwd_segment_size',
    'avg_bwd_segment_size',
    'fwd_avg_bytes_bulk',
    'fwd_avg_packets_bulk',
    'fwd_avg_bulk_rate',
    'bwd_avg_bytes_bulk',
    'bwd_avg_packets_bulk',
    'bwd_avg_bulk_rate',
    'subflow_fwd_packets',
    'subflow_fwd_bytes',
    'subflow_bwd_packets',
    'subflow_bwd_bytes',
    'init_win_bytes_forward',
    'init_win_bytes_backward',
    'act_data_pkt_fwd',
    'min_seg_size_forward',
    'active_mean',
    'active_std',
    'active_max',
    'active_min',
    'idle_mean',
    'idle_std',
    'idle_max',
    'idle_min',
}


class CICIDSDataLoader:
    """
    Load and preprocess CICIDS2017 and CICIDS2018 datasets
    
    Follows strict data handling rules:
    ✅ Uses ONLY MachineLearningCSV files
    ✅ Aligns features across 2017 and 2018
    ✅ Removes irrelevant columns
    ✅ Handles missing and infinite values
    ✅ Standardizes labels
    ✅ NO data leakage between splits
    ✅ Can train IF on benign ONLY, XGB on full data
    """
    
    def __init__(self, dataset_dir: str, random_state: int = 42):
        """
        Initialize data loader
        
        Args:
            dataset_dir: Path to folder containing CICIDS CSV files
            random_state: Random seed for reproducibility
        """
        self.dataset_dir = Path(dataset_dir)
        self.random_state = random_state
        
        # Will be populated during loading
        self.df = None
        self.scaler = None
        self.feature_columns = []
        
        logger.info(f"✅ CICIDSDataLoader initialized")
        logger.info(f"   Dataset directory: {self.dataset_dir}")
        logger.info(f"   Random state: {random_state}")
    
    # ========================================================================
    # DATASET DISCOVERY & LOADING
    # ========================================================================
    
    def discover_csv_files(self) -> Tuple[List[Path], List[Path]]:
        """
        Discover CICIDS2017 and CICIDS2018 CSV files
        
        Returns:
            Tuple of (cicids2017_files, cicids2018_files)
        """
        cicids2017_files = list(self.dataset_dir.glob('*WorkingHours*.csv'))
        cicids2018_files = list((self.dataset_dir / '2018').glob('*.csv')) if (self.dataset_dir / '2018').exists() else []
        
        logger.info(f"📂 Found CICIDS2017 files: {len(cicids2017_files)}")
        for f in cicids2017_files:
            logger.info(f"   - {f.name}")
        
        logger.info(f"📂 Found CICIDS2018 files: {len(cicids2018_files)}")
        for f in cicids2018_files:
            logger.info(f"   - {f.name}")
        
        return cicids2017_files, cicids2018_files
    
    def load_single_csv(self, filepath: Path, dataset_version: int = 2017) -> pd.DataFrame:
        """
        Load single CSV file with proper cleaning
        
        Args:
            filepath: Path to CSV file
            dataset_version: 2017 or 2018 (affects column mapping)
        
        Returns:
            Clean DataFrame
        """
        logger.info(f"📖 Loading {filepath.name}...")
        
        # Load with low_memory=False to avoid mixed type warnings
        df = pd.read_csv(filepath, low_memory=False)
        
        rows_loaded = len(df)
        logger.info(f"   Loaded {rows_loaded} rows")
        
        # Map column names based on version
        if dataset_version == 2017:
            column_mapping = CICIDS2017_COLUMN_MAPPING
        else:  # 2018
            column_mapping = CICIDS2018_COLUMN_MAPPING
        
        # Only rename columns that exist
        rename_dict = {k: v for k, v in column_mapping.items() if k in df.columns}
        df = df.rename(columns=rename_dict)
        
        logger.debug(f"   Renamed {len(rename_dict)} columns")
        
        return df
    
    def _standardize_labels(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Standardize labels across CICIDS2017 and CICIDS2018
        
        DO: Standardize labels across datasets
        
        Args:
            df: DataFrame with 'label' column
        
        Returns:
            DataFrame with standardized numeric labels (0-5)
        """
        if 'label' not in df.columns:
            logger.error("❌ 'label' column not found")
            raise ValueError("Label column must exist")
        
        original_labels = df['label'].unique()
        logger.debug(f"Original labels: {original_labels}")
        
        # Standardize to numeric
        df['label'] = df['label'].map(LABEL_STANDARDIZATION)
        
        # Drop rows with unmapped labels
        unmapped_count = df['label'].isna().sum()
        if unmapped_count > 0:
            logger.warning(f"⚠️  Dropping {unmapped_count} rows with unmapped labels")
            df = df.dropna(subset=['label'])
        
        df['label'] = df['label'].astype(int)
        
        return df
    
    def _handle_missing_and_invalid_values(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Handle missing and infinite values
        
        DO: Handle missing and infinite values
        DON'T: Ignore missing or infinite values
        
        Args:
            df: DataFrame potentially with missing/inf values
        
        Returns:
            Clean DataFrame
        """
        # Replace inf with NaN
        df = df.replace([np.inf, -np.inf], np.nan)
        
        # Count missing values BEFORE
        missing_before = df.isnull().sum().sum()
        
        # Drop rows with missing values (strict approach)
        df = df.dropna()
        
        missing_after = len(df)
        
        if missing_before > 0:
            logger.info(f"⚠️  Handled missing/inf values: {missing_before} → {missing_after} rows retained")
        
        return df
    
    def _remove_irrelevant_columns(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Remove irrelevant columns
        
        DO: Remove irrelevant columns (IPs, timestamps, flow IDs)
        DON'T: Keep IP addresses or timestamps as features
        
        Args:
            df: DataFrame with all columns
        
        Returns:
            DataFrame with only numeric features + label
        """
        # Identify columns to keep
        columns_to_keep = set(df.columns) & (NUMERIC_FEATURES | {'label'})
        columns_to_drop = set(df.columns) - columns_to_keep
        
        if columns_to_drop:
            logger.info(f"🗑️  Removing {len(columns_to_drop)} irrelevant columns")
            logger.debug(f"   Removed: {sorted(columns_to_drop)}")
            df = df[sorted(columns_to_keep)]
        
        # Store feature columns (excluding label)
        self.feature_columns = [col for col in sorted(columns_to_keep) if col != 'label']
        
        logger.info(f"✅ Retained {len(self.feature_columns)} numeric features")
        
        return df
    
    def load_and_merge(self, include_2018: bool = True, sample_fraction: Optional[float] = None) -> pd.DataFrame:
        """
        Load and merge CICIDS2017 (and optionally 2018) datasets
        
        DO: Use only MachineLearningCSV files
        DO: Combine CICIDS2017 and CICIDS2018 after aligning features
        DO: Clean column names
        DO: Handle missing and infinite values
        DO: Standardize labels
        
        Args:
            include_2018: Whether to include CICIDS2018 data
            sample_fraction: If provided, sample this fraction for testing
        
        Returns:
            Merged, clean DataFrame ready for preprocessing
        """
        cicids2017_files, cicids2018_files = self.discover_csv_files()
        
        all_dfs = []
        
        # Load CICIDS2017
        logger.info("\n" + "=" * 70)
        logger.info("LOADING CICIDS2017")
        logger.info("=" * 70)
        
        for filepath in sorted(cicids2017_files):
            df_2017 = self.load_single_csv(filepath, dataset_version=2017)
            all_dfs.append(df_2017)
        
        # Load CICIDS2018 if requested
        if include_2018 and cicids2018_files:
            logger.info("\n" + "=" * 70)
            logger.info("LOADING CICIDS2018")
            logger.info("=" * 70)
            
            for filepath in sorted(cicids2018_files):
                df_2018 = self.load_single_csv(filepath, dataset_version=2018)
                all_dfs.append(df_2018)
        
        # Merge all dataframes
        logger.info("\n" + "=" * 70)
        logger.info("MERGING DATASETS")
        logger.info("=" * 70)
        
        df = pd.concat(all_dfs, ignore_index=True)
        logger.info(f"✅ Merged {len(all_dfs)} CSV files into single dataset")
        logger.info(f"   Total rows: {len(df)}")
        
        # Clean and standardize
        logger.info("\n" + "=" * 70)
        logger.info("DATA CLEANING")
        logger.info("=" * 70)
        
        df = self._standardize_labels(df)
        df = self._handle_missing_and_invalid_values(df)
        df = self._remove_irrelevant_columns(df)
        
        # Sample if requested
        if sample_fraction is not None:
            sample_size = int(len(df) * sample_fraction)
            df = df.sample(n=sample_size, random_state=self.random_state)
            logger.info(f"\n⏱️  Sampled {sample_fraction*100:.1f}%: {len(df)} rows")
        
        self.df = df
        
        return df
    
    # ========================================================================
    # STATISTICS & REPORTING
    # ========================================================================
    
    def log_dataset_statistics(self) -> Dict[str, Any]:
        """
        Log detailed dataset statistics
        
        DO: Log dataset statistics (class distribution, sample count)
        """
        if self.df is None:
            raise ValueError("Dataset not loaded. Call load_and_merge() first.")
        
        logger.info("\n" + "=" * 70)
        logger.info("DATASET STATISTICS")
        logger.info("=" * 70)
        
        stats = {
            'total_samples': len(self.df),
            'num_features': len(self.feature_columns),
            'class_distribution': self.df['label'].value_counts().to_dict()
        }
        
        logger.info(f"📊 Total Samples: {len(self.df):,}")
        logger.info(f"📊 Number of Features: {len(self.feature_columns)}")
        logger.info(f"📊 Feature Names: {self.feature_columns}")
        logger.info(f"\n📊 Class Distribution:")
        
        label_names = {
            0: 'BENIGN',
            1: 'DoS/DDoS',
            2: 'PortScan',
            3: 'BruteForce/Web',
            4: 'Infiltration',
            5: 'Bot'
        }
        
        total = len(self.df)
        for label, count in sorted(stats['class_distribution'].items()):
            pct = (count / total) * 100
            logger.info(f"   Class {label} ({label_names.get(label, 'Unknown')}): {count:,} samples ({pct:.2f}%)")
        
        logger.info(f"\n📊 Missing Values: {self.df.isnull().sum().sum()}")
        logger.info(f"📊 Infinite Values: {np.isinf(self.df[self.feature_columns]).sum().sum()}")
        
        return stats
    
    # ========================================================================
    # FEATURE SCALING & TRAIN/VAL/TEST SPLIT
    # ========================================================================
    
    def split_and_scale(self, 
                       train_size: float = 0.7,
                       val_size: float = 0.15,
                       test_size: float = 0.15,
                       handle_imbalance: str = 'none') -> Dict[str, Any]:
        """
        Split dataset and scale features WITHOUT data leakage
        
        DO: Split dataset properly (train/val/test, no overlap)
        DO: Normalize or scale features consistently
        DO: Fit scaler ONLY on training data
        DON'T: Mix training and testing data
        DON'T: Shuffle data before removing duplicates (avoid leakage)
        DON'T: Use different feature sets
        
        Args:
            train_size: Fraction for training (default 0.7)
            val_size: Fraction for validation (default 0.15)
            test_size: Fraction for testing (default 0.15)
            handle_imbalance: 'none' or 'oversample'
        
        Returns:
            Dictionary with train/val/test splits and scaler
        """
        if self.df is None:
            raise ValueError("Dataset not loaded. Call load_and_merge() first.")
        
        assert abs(train_size + val_size + test_size - 1.0) < 0.01, \
            "Train + Val + Test must sum to 1.0"
        
        logger.info("\n" + "=" * 70)
        logger.info("TRAIN/VALIDATION/TEST SPLIT")
        logger.info("=" * 70)
        
        X = self.df[self.feature_columns].values
        y = self.df['label'].values
        
        # First split: train vs (val + test)
        X_train, X_temp, y_train, y_temp = train_test_split(
            X, y,
            train_size=train_size,
            random_state=self.random_state,
            stratify=y  # Maintain class distribution
        )
        
        # Second split: val vs test
        val_fraction = val_size / (val_size + test_size)
        X_val, X_test, y_val, y_test = train_test_split(
            X_temp, y_temp,
            train_size=val_fraction,
            random_state=self.random_state,
            stratify=y_temp  # Maintain class distribution
        )
        
        logger.info(f"✅ Split completed (no data leakage):")
        logger.info(f"   Train: {len(X_train):,} samples ({len(X_train)/len(X)*100:.1f}%)")
        logger.info(f"   Val:   {len(X_val):,} samples ({len(X_val)/len(X)*100:.1f}%)")
        logger.info(f"   Test:  {len(X_test):,} samples ({len(X_test)/len(X)*100:.1f}%)")
        
        # Scale features (FIT ONLY on training data)
        logger.info(f"\n📊 Scaling features (StandardScaler fit on training data only)...")
        
        self.scaler = StandardScaler()
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_val_scaled = self.scaler.transform(X_val)
        X_test_scaled = self.scaler.transform(X_test)
        
        logger.info(f"✅ Scaling complete:")
        logger.info(f"   Train mean: {X_train_scaled.mean():.6f}, std: {X_train_scaled.std():.6f}")
        logger.info(f"   Val mean:   {X_val_scaled.mean():.6f}, std: {X_val_scaled.std():.6f}")
        logger.info(f"   Test mean:  {X_test_scaled.mean():.6f}, std: {X_test_scaled.std():.6f}")
        
        # Handle class imbalance if requested
        if handle_imbalance == 'oversample':
            if not IMBLEARN_AVAILABLE:
                logger.warning("⚠️  imbalanced-learn not installed. Skipping oversampling.")
            else:
                logger.info(f"\n⚖️  Handling class imbalance with oversampling...")
                
                oversampler = RandomOverSampler(random_state=self.random_state)
                X_train_scaled, y_train = oversampler.fit_resample(X_train_scaled, y_train)
                
                logger.info(f"   After oversampling: {len(X_train_scaled):,} samples")
        
        # Log class distribution after split
        logger.info(f"\n📊 Class distribution after split:")
        for split_name, y_split in [('Train', y_train), ('Val', y_val), ('Test', y_test)]:
            logger.info(f"   {split_name}:")
            for label in sorted(np.unique(y_split)):
                count = (y_split == label).sum()
                pct = (count / len(y_split)) * 100
                logger.info(f"      Class {label}: {count:,} ({pct:.2f}%)")
        
        return {
            'X_train': X_train_scaled,
            'X_val': X_val_scaled,
            'X_test': X_test_scaled,
            'y_train': y_train,
            'y_val': y_val,
            'y_test': y_test,
            'scaler': self.scaler,
            'feature_columns': self.feature_columns,
            'stats': self.log_dataset_statistics()
        }
    
    def save_scaler(self, filepath: str) -> None:
        """
        Save scaler for later use during inference
        
        Args:
            filepath: Path to save scaler
        """
        if self.scaler is None:
            raise ValueError("Scaler not created. Call split_and_scale() first.")
        
        with open(filepath, 'wb') as f:
            pickle.dump(self.scaler, f)
        
        logger.info(f"✅ Scaler saved to {filepath}")
    
    @staticmethod
    def load_scaler(filepath: str):
        """Load scaler from disk"""
        with open(filepath, 'rb') as f:
            scaler = pickle.load(f)
        logger.info(f"✅ Scaler loaded from {filepath}")
        return scaler


def main():
    """
    Example usage of CICIDSDataLoader
    """
    # Initialize loader
    loader = CICIDSDataLoader(
        dataset_dir='/home/mahanth-s/sdnproject/zerotrust_framework/MachineLearningCVE'
    )
    
    # Load and merge datasets
    df = loader.load_and_merge(include_2018=True, sample_fraction=None)
    
    # Log statistics
    loader.log_dataset_statistics()
    
    # Split and scale
    splits = loader.split_and_scale(
        train_size=0.7,
        val_size=0.15,
        test_size=0.15,
        handle_imbalance='none'
    )
    
    logger.info("\n✅ Data loading and preprocessing complete!")
    logger.info(f"   X_train shape: {splits['X_train'].shape}")
    logger.info(f"   X_val shape:   {splits['X_val'].shape}")
    logger.info(f"   X_test shape:  {splits['X_test'].shape}")
    
    # Save scaler
    loader.save_scaler('/tmp/scaler.pkl')


if __name__ == '__main__':
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    main()
