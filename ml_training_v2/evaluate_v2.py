"""
Evaluation v2 - Test and compare v2 models (20 features) vs v1 (8 features)
"""

import numpy as np
import pickle
import json
import logging
from pathlib import Path
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

from ml_training_v2.label_mapping import normalize_label

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class EvaluatorV2:
    """Evaluate v2 models on test set"""
    
    def __init__(self, model_dir: str = 'ml_training_v2/models_v2'):
        self.model_dir = Path(model_dir)
        self.scaler = None
        self.anomaly_detector = None
        self.classifier = None
        self.feature_list = None
        self.label_encoder = None
        
        self._load_models()
    
    def _load_models(self):
        """Load all trained models"""
        logger.info("="*100)
        logger.info("LOADING V2 MODELS")
        logger.info("="*100)
        
        # Load scaler
        scaler_path = self.model_dir / 'scaler_v2.pkl'
        with open(scaler_path, 'rb') as f:
            self.scaler = pickle.load(f)
        logger.info(f"✅ Scaler loaded: {self.scaler.n_features_in_} features")
        
        # Load Isolation Forest
        if_path = self.model_dir / 'isolation_forest_v2.pkl'
        with open(if_path, 'rb') as f:
            self.anomaly_detector = pickle.load(f)
        logger.info(f"✅ Isolation Forest loaded")
        
        # Load XGBoost
        xgb_path = self.model_dir / 'xgboost_model_v2.pkl'
        with open(xgb_path, 'rb') as f:
            self.classifier = pickle.load(f)
        logger.info(f"✅ XGBoost classifier loaded")
        
        # Load feature list
        feature_list_path = self.model_dir / 'feature_list_v2.json'
        with open(feature_list_path, 'r') as f:
            self.feature_list = json.load(f)
        logger.info(f"✅ Feature list loaded: {len(self.feature_list)} features")

        # Load label encoder (optional but recommended)
        le_path = self.model_dir / 'label_encoder_v2.pkl'
        if le_path.exists():
            with open(le_path, 'rb') as f:
                self.label_encoder = pickle.load(f)
            logger.info(f"✅ Label encoder loaded: {len(self.label_encoder.classes_)} classes")
        else:
            logger.warning("⚠️  label_encoder_v2.pkl not found; class-name decoding disabled")

    def _encode_labels(self, y_test: np.ndarray) -> np.ndarray:
        """Encode labels for evaluation using the same mapping as training."""
        y_arr = np.asarray(y_test)
        if np.issubdtype(y_arr.dtype, np.integer):
            return y_arr.astype(int)

        y_series = pd.Series(y_arr).astype(str).str.strip()
        y_norm = y_series.apply(lambda v: normalize_label(v, fallback_label='Other'))

        if self.label_encoder is None:
            raise ValueError("label_encoder_v2.pkl is required for string-label evaluation")

        unknown = sorted(set(y_norm.unique()) - set(self.label_encoder.classes_))
        if unknown:
            # Keep evaluation robust: map anything unknown to Other when possible.
            if 'Other' in set(self.label_encoder.classes_):
                y_norm = y_norm.where(y_norm.isin(set(self.label_encoder.classes_)), 'Other')
            else:
                raise ValueError(f"Unknown labels after normalization: {unknown}")

        return self.label_encoder.transform(y_norm)
    
    def evaluate(self, X_test: np.ndarray, y_test: np.ndarray) -> dict:
        """
        Evaluate on test set
        
        Args:
            X_test: Test features (already combined with anomaly scores)
            y_test: Test labels
        
        Returns:
            Dictionary of metrics
        """
        logger.info("\n" + "="*100)
        logger.info("EVALUATING V2 MODEL ON TEST SET")
        logger.info("="*100)
        logger.info(f"Test set size: {len(X_test):,} samples\n")
        
        # Encode/normalize labels if caller provided raw string labels.
        y_true = self._encode_labels(y_test)

        # Make predictions
        y_pred = self.classifier.predict(X_test)
        
        # Compute metrics
        accuracy = accuracy_score(y_true, y_pred)
        precision = precision_score(y_true, y_pred, average='weighted', zero_division=0)
        recall = recall_score(y_true, y_pred, average='weighted', zero_division=0)
        f1 = f1_score(y_true, y_pred, average='weighted', zero_division=0)
        cm = confusion_matrix(y_true, y_pred)
        class_report = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
        
        # Log results
        logger.info("TEST SET METRICS:")
        logger.info("="*100)
        logger.info(f"Accuracy:  {accuracy*100:6.2f}%")
        logger.info(f"Precision: {precision*100:6.2f}%")
        logger.info(f"Recall:    {recall*100:6.2f}%")
        logger.info(f"F1-Score:  {f1*100:6.2f}%")
        
        logger.info(f"\nConfusion Matrix:\n{cm}")
        
        logger.info(f"\nDetailed Classification Report:")
        for class_id in sorted(set(y_true)):
            if str(class_id) in class_report:
                report = class_report[str(class_id)]
                logger.info(f"  Class {class_id}: Precision={report['precision']:.4f}, "
                           f"Recall={report['recall']:.4f}, F1={report['f1-score']:.4f}")
        
        return {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1_score': f1,
            'confusion_matrix': cm,
            'classification_report': class_report,
        }
    
    def predict_single(self, features: np.ndarray) -> dict:
        """
        Make prediction on single sample
        
        Args:
            features: Feature array (20 features) - will be scaled and anomaly score added
        
        Returns:
            dict with prediction, confidence, anomaly score
        """
        # Scale features
        features_scaled = self.scaler.transform(features.reshape(1, -1))
        
        # Compute anomaly score
        anomaly_score = -self.anomaly_detector.score_samples(features_scaled)[0]
        
        # Combine
        features_combined = np.column_stack([features_scaled, [[anomaly_score]]])
        
        # Predict
        pred = self.classifier.predict(features_combined)[0]
        proba = self.classifier.predict_proba(features_combined)[0]
        confidence = proba[int(pred)]

        pred_label = str(pred)
        probabilities = {str(i): float(p) for i, p in enumerate(proba)}
        if self.label_encoder is not None and int(pred) < len(self.label_encoder.classes_):
            pred_label = str(self.label_encoder.inverse_transform([int(pred)])[0])
            probabilities = {
                str(cls): float(p)
                for cls, p in zip(self.label_encoder.classes_, proba)
            }
        
        return {
            'prediction': int(pred),
            'prediction_label': pred_label,
            'confidence': float(confidence),
            'anomaly_score': float(anomaly_score),
            'probabilities': probabilities,
        }


def inference_function_v2(features: np.ndarray, 
                         scaler_path: str = 'ml_training_v2/models_v2/scaler_v2.pkl',
                         if_path: str = 'ml_training_v2/models_v2/isolation_forest_v2.pkl',
                         xgb_path: str = 'ml_training_v2/models_v2/xgboost_model_v2.pkl') -> dict:
    """
    Standalone inference function for v2 models
    
    Args:
        features: 20-feature array (must be in correct order)
        scaler_path: Path to scaler pickle
        if_path: Path to Isolation Forest pickle
        xgb_path: Path to XGBoost classifier pickle
    
    Returns:
        Prediction dictionary with:
        - prediction: class label (0-5)
        - confidence: probability of prediction
        - anomaly_score: from Isolation Forest
    """
    # Load models
    with open(scaler_path, 'rb') as f:
        scaler = pickle.load(f)
    
    with open(if_path, 'rb') as f:
        isolation_forest = pickle.load(f)
    
    with open(xgb_path, 'rb') as f:
        classifier = pickle.load(f)
    
    # Process features
    features = np.array(features).reshape(1, -1).astype(np.float32)
    
    # Scale
    features_scaled = scaler.transform(features)
    
    # Anomaly score
    anomaly_score = -isolation_forest.score_samples(features_scaled)[0]
    
    # Combine
    features_combined = np.column_stack([features_scaled, [[anomaly_score]]])
    
    # Predict
    prediction = classifier.predict(features_combined)[0]
    probabilities = classifier.predict_proba(features_combined)[0]
    confidence = probabilities[int(prediction)]
    
    return {
        'prediction': int(prediction),
        'confidence': float(confidence),
        'anomaly_score': float(anomaly_score),
        'all_probabilities': [float(p) for p in probabilities],
        'recommendation': 'block' if anomaly_score > 0.7 else 'allow'
    }


def main():
    """Example usage"""
    logger.info("\n✓ Evaluation module loaded")
    logger.info("Use EvaluatorV2 class or inference_function_v2 for predictions")
    
    # Example: Print available functions
    print("""
    ╔════════════════════════════════════════════════════════════╗
    ║             V2 MODEL INFERENCE FUNCTIONS                   ║
    ╚════════════════════════════════════════════════════════════╝
    
    1. Class-based inference:
       evaluator = EvaluatorV2()
       result = evaluator.predict_single(features)
    
    2. Standalone function:
       result = inference_function_v2(features)
    
    Returns:
    {
        'prediction': 0-5,
        'confidence': 0.0-1.0,
        'anomaly_score': 0.0-1.0,
        'recommendation': 'allow'/'block'
    }
    """)


if __name__ == '__main__':
    main()
