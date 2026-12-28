import pandas as pd
import numpy as np
import logging
import joblib
import pickle
from pathlib import Path
from xgboost import XGBClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.utils.class_weight import compute_class_weight
from typing import Dict, Any

logger = logging.getLogger(__name__)

class V2Classifier:
    """
    Two-stage Stage 2: XGBoost for Attack Classification.
    Trained on 21 features (20 original + 1 anomaly_score).
    """
    
    def __init__(self, n_estimators: int = 500, max_depth: int = 10, learning_rate: float = 0.05, random_state: int = 42):
        self.model = XGBClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=learning_rate,
            random_state=random_state,
            n_jobs=-1,
            eval_metric='mlogloss'
        )
        self.label_encoder = LabelEncoder()
        self.is_fitted = False

    def train(self, X_train_combined: np.ndarray, y_train: pd.Series, output_dir: str = "models_v2"):
        """Trains XGBoost on the combined feature set."""
        logger.info("Training XGBoost Classifier (V2 - High Precision)...")
        
        # 1. Encode Labels
        y_encoded = self.label_encoder.fit_transform(y_train)
        classes = self.label_encoder.classes_
        logger.info(f"Encoding classes: {classes}")
        
        # 2. Handle Imbalance + Boost Benign (Precision priority)
        class_weights = compute_class_weight(
            class_weight='balanced',
            classes=np.unique(y_encoded),
            y=y_encoded
        )
        
        # Apply manual boost to Benign class (usually index of "Benign")
        try:
            benign_idx = list(self.label_encoder.classes_).index("Benign")
            class_weights[benign_idx] *= 1.5
            logger.info(f"Boosted Benign class weight at index {benign_idx} to {class_weights[benign_idx]:.2f}")
        except ValueError:
            logger.warning("Benign class not found in labels, skipping weight boost.")

        weights = {i: w for i, w in enumerate(class_weights)}
        sample_weights = np.array([weights[y] for y in y_encoded])
        
        # 3. Fit Model
        logger.info(f"Fitting XGBoost on {len(X_train_combined)} samples...")
        self.model.fit(X_train_combined, y_encoded, sample_weight=sample_weights)
        self.is_fitted = True
        
        # 4. Save Model and Encoder
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        
        model_path = output_path / "xgboost_model_v2.pkl"
        joblib.dump(self.model, model_path)
        
        le_path = output_path / "label_encoder_v2.pkl"
        with open(le_path, 'wb') as f:
            pickle.dump(self.label_encoder, f)
            
        logger.info(f"Saved XGBoost model to {model_path} and LabelEncoder to {le_path}")

    def predict(self, X_combined: np.ndarray) -> np.ndarray:
        """Returns predicted class labels."""
        if not self.is_fitted:
            raise ValueError("Model not fitted.")
        preds_encoded = self.model.predict(X_combined)
        return self.label_encoder.inverse_transform(preds_encoded)

    def predict_proba(self, X_combined: np.ndarray) -> np.ndarray:
        """Returns prediction probabilities."""
        if not self.is_fitted:
            raise ValueError("Model not fitted.")
        return self.model.predict_proba(X_combined)

    @classmethod
    def load(cls, model_path: str, le_path: str):
        classifier = cls()
        classifier.model = joblib.load(model_path)
        with open(le_path, 'rb') as f:
            classifier.label_encoder = pickle.load(f)
        classifier.is_fitted = True
        return classifier
