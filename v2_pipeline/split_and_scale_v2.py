import pandas as pd
import numpy as np
import logging
import joblib
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from typing import Tuple, Dict

logger = logging.getLogger(__name__)

def split_and_scale_v2(X: pd.DataFrame, y: pd.Series, output_dir: str = "models_v2") -> Dict:
    """
    Performs 70/15/15 stratified split and scales features.
    Saves scaler fit on training data.
    """
    logger.info("Starting Split and Scale (V2)...")
    
    # Create output dir if not exists
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    
    # 1. Stratified Split (70% train, 30% temp)
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, train_size=0.70, random_state=42, stratify=y
    )
    
    # 2. Split temp into validation and test (15% each of total)
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, train_size=0.50, random_state=42, stratify=y_temp
    )
    
    logger.info(f"Split sizes: Train={len(X_train)}, Val={len(X_val)}, Test={len(X_test)}")
    
    # 3. Scaling (ONLY on X_train)
    scaler = StandardScaler()
    logger.info("Fitting StandardScaler on training data only...")
    X_train_scaled = scaler.fit_transform(X_train)
    
    # Transform val and test
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)
    
    # 4. Save Scaler
    scaler_path = Path(output_dir) / "scaler_v2.pkl"
    joblib.dump(scaler, scaler_path)
    logger.info(f"Saved scaler to {scaler_path}")
    
    return {
        "X_train": X_train_scaled,
        "X_val": X_val_scaled,
        "X_test": X_test_scaled,
        "y_train": y_train,
        "y_val": y_val,
        "y_test": y_test,
        "scaler": scaler
    }
