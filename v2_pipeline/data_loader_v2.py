import pandas as pd
import numpy as np
import logging
import sys
import glob
import gc
from pathlib import Path
from typing import List, Tuple, Dict, Any

# Force flush on logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)

class V2DataLoader:
    """
    Standardized, Memory-Optimized Data Loader for CICIDS 2017/2018.
    Enforces a strict 20-feature schema and reduces memory footprint.
    """
    
    CANONICAL_FEATURES = [
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Fwd Packet Length Mean",
        "Bwd Packet Length Mean",
        "Flow IAT Mean",
        "Flow IAT Std",
        "Fwd IAT Mean",
        "Bwd IAT Mean",
        "SYN Flag Count",
        "ACK Flag Count",
        "PSH Flag Count",
        "URG Flag Count",
        "Packet Length Mean",
        "Packet Length Std",
        "Active Mean",
        "Idle Mean",
        "Subflow Fwd Packets",
        "Fwd IAT Total",
        "Bwd IAT Total",
        "Fwd IAT Max",
        "Bwd IAT Max",
        "Flow IAT Max",
        "Flow IAT Min",
        "Fwd Packets/s",
        "Bwd Packets/s",
        "Max Packet Length",
        "Min Packet Length",
        "Init_Win_bytes_forward",
        "Init_Win_bytes_backward",
        "act_data_pkt_fwd",
        "min_seg_size_forward",
        "Fwd Header Length",
        "Bwd Header Length",
        "Average Packet Size",
        "Fwd Packet Length Std",
        "Bwd Packet Length Std",
        "Down/Up Ratio"
    ]
    
    FEATURE_ALIASES = {
        'Tot Fwd Pkts': 'Total Fwd Packets',
        'Tot Bwd Pkts': 'Total Backward Packets',
        'Flow Byts/s': 'Flow Bytes/s',
        'Flow Pkts/s': 'Flow Packets/s',
        'Fwd Pkt Len Mean': 'Fwd Packet Length Mean',
        'Bwd Pkt Len Mean': 'Bwd Packet Length Mean',
        'Pkt Len Mean': 'Packet Length Mean',
        'Pkt Len Std': 'Packet Length Std',
        'Fwd Pkts/s': 'Fwd Packets/s',
        'Bwd Pkts/s': 'Bwd Packets/s',
        'SYN Flag Cnt': 'SYN Flag Count',
        'ACK Flag Cnt': 'ACK Flag Count',
        'PSH Flag Cnt': 'PSH Flag Count',
        'URG Flag Cnt': 'URG Flag Count',
        'Subflow Fwd Pkts': 'Subflow Fwd Packets',
        'Fwd IAT Tot': 'Fwd IAT Total',
        'Bwd IAT Tot': 'Bwd IAT Total',
        'Fwd Pkt Len Std': 'Fwd Packet Length Std',
        'Bwd Pkt Len Std': 'Bwd Packet Length Std',
        'Fwd Header Len': 'Fwd Header Length',
        'Bwd Header Len': 'Bwd Header Length',
        'Pkt Len Max': 'Max Packet Length',
        'Pkt Len Min': 'Min Packet Length',
        'Init Fwd Win Byts': 'Init_Win_bytes_forward',
        'Init Bwd Win Byts': 'Init_Win_bytes_backward',
        'Fwd Act Data Pkts': 'act_data_pkt_fwd',
        'Fwd Seg Size Min': 'min_seg_size_forward',
        'Pkt Size Avg': 'Average Packet Size'
    }

    def __init__(self, dataset_root: str = "MachineLearningCSV"):
        self.dataset_root = Path(dataset_root)
        self.cve_path = self.dataset_root / "MachineLearningCVE" # 2017
        self.cicids18_path = self.dataset_root / "CICIDS2018_ML" # 2018

    def _clean_and_minify(self, df: pd.DataFrame) -> pd.DataFrame:
        """Strip spaces, apply aliases, handle NaNs/Infs, and downcast to float32."""
        # 1. Column normalization
        df.columns = [col.strip() for col in df.columns]
        df = df.rename(columns=self.FEATURE_ALIASES)
        df = df.loc[:, ~df.columns.duplicated()]
        
        # 1.5 Filter out header repeats (found in some CICIDS files)
        if not df.empty:
            first_col = df.columns[0]
            df = df[df[first_col] != first_col]
        
        # 2. Filtering to canonical features (+ Label)
        available_cols = [c for c in self.CANONICAL_FEATURES if c in df.columns]
        if "Label" in df.columns:
            df = df[available_cols + ["Label"]]
        else:
            df = df[available_cols]
            
        # 3. FORCE NUMERIC (Strict Coercion)
        # This handles strings, large values, and non-standard infs in one go
        for col in available_cols:
            df[col] = pd.to_numeric(df[col], errors='coerce')
            
        # 4. Handle NaNs and Infs
        df.replace([np.inf, -np.inf], np.nan, inplace=True)
        df.dropna(inplace=True)
        
        # 5. Downcast to float32
        df[available_cols] = df[available_cols].astype(np.float32)
        
        return df

    def load_all_csvs(self, sample_size: int = None) -> pd.DataFrame:
        """Loads and concatenates all relevant CSVs with per-file optimization."""
        all_dfs = []
        
        cve_files = sorted(glob.glob(str(self.cve_path / "*.csv")))
        cic18_files = sorted(glob.glob(str(self.cicids18_path / "*.csv")))
        all_files = cve_files + cic18_files
        
        logger.info(f"🚀 Starting optimized loading of {len(all_files)} files...")
        
        for file_path in all_files:
            logger.info(f"Processing {Path(file_path).name}...")
            sys.stdout.flush()
            try:
                # Load with minimal initial memory footprint
                df = pd.read_csv(file_path, low_memory=True, nrows=sample_size, on_bad_lines='skip')
                
                # Apply per-file cleaning and downsizing
                df = self._clean_and_minify(df)
                
                if not df.empty:
                    all_dfs.append(df)
                    logger.info(f"  Done. Rows: {len(df):,}")
                else:
                    logger.warning(f"  File {Path(file_path).name} resulted in empty dataframe after cleaning.")
                
                # Cleanup reference for next loop
                del df
                gc.collect()
            except Exception as e:
                logger.error(f"❌ Failed to load {file_path}: {e}")
        
        if not all_dfs:
            raise ValueError("No data loaded. Check dataset paths.")
            
        logger.info(f"Merging {len(all_dfs)} dataframes into master pool...")
        combined_df = pd.concat(all_dfs, ignore_index=True, copy=False)
        
        # Final cleanup
        del all_dfs
        gc.collect()
        
        logger.info(f"Master pool ready: {len(combined_df):,} samples.")
        return combined_df
