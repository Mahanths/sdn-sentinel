import pandas as pd
import numpy as np
import logging
from typing import Tuple
from v2_pipeline.utils.label_mapping import normalize_label

logger = logging.getLogger(__name__)

def preprocess_v2(df: pd.DataFrame, feature_list: list) -> Tuple[pd.DataFrame, pd.Series]:
    """
    Final preprocessing and label mapping.
    Assumes NaN/Inf cleaning already done by DataLoader.
    """
    logger.info("Applying final label mapping and feature extraction...")
    
    # 1. Feature selection (ensure order)
    X = df[feature_list]
    
    # 2. Label Mapping
    if "Label" in df.columns:
        logger.info("Mapping raw labels to canonical classes...")
        y = df["Label"].apply(normalize_label)
        # Convert to category for memory efficiency
        y = y.astype('category')
    else:
        logger.warning("No 'Label' column found. Returning empty y.")
        y = pd.Series(dtype='object')
        
    return X, y
