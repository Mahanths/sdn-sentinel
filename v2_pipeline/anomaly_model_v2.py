import pandas as pd
import numpy as np
import logging
import joblib
from pathlib import Path
from sklearn.ensemble import IsolationForest
from typing import Tuple

logger = logging.getLogger(__name__)

class V2AnomalyDetector:
    """
    Two-stage Stage 1: Isolation Forest for Anomaly Detection.
    Trained strictly on benign traffic.
    """
    
    def __init__(self, n_estimators: int = 200, contamination: str = 'auto', random_state: int = 42):
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
            n_jobs=-1
        )
        self.is_fitted = False

    def train(self, X_train_scaled: np.ndarray, y_train: pd.Series, output_dir: str = "models_v2"):
        """Trains Isolation Forest on benign samples only."""
        logger.info("Training Isolation Forest (V2)...")
        
        # Filter for Benign samples
        benign_mask = (y_train == "Benign")
        X_benign = X_train_scaled[benign_mask]
        
        if len(X_benign) == 0:
            raise ValueError("No benign samples found for training Isolation Forest!")
            
        logger.info(f"Training on {len(X_benign)} benign samples.")
        self.model.fit(X_benign)
        self.is_fitted = True
        
        # Save model
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        model_path = Path(output_dir) / "isolation_forest_v2.pkl"
        joblib.dump(self.model, model_path)
        logger.info(f"Saved Isolation Forest to {model_path}")

    def get_anomaly_scores(self, X_scaled: np.ndarray) -> np.ndarray:
        """Returns anomaly scores in range [0, 1]."""
        if not self.is_fitted:
            raise ValueError("Model not fitted.")
            
        # -score_samples returns the raw anomaly score (higher is more anomalous)
        # Note: scikit-learn's score_samples returns NEGATIVE of the anomaly score by default
        # but the user usually wants higher = more anomalous.
        raw_scores = -self.model.score_samples(X_scaled)
        
        # Normalize to [0, 1] for XGBoost stability if needed, 
        # or just return as is (XGBoost handles it).
        # Standardize to [0,1] based on common ranges for easier interpretation.
        min_s = raw_scores.min()
        max_s = raw_scores.max()
        if max_s - min_s > 0:
            norm_scores = (raw_scores - min_s) / (max_s - min_s)
        else:
            norm_scores = raw_scores
            
        return norm_scores.reshape(-1, 1)

    @classmethod
    def load(cls, model_path: str):
        detector = cls()
        detector.model = joblib.load(model_path)
        detector.is_fitted = True
        return detector
