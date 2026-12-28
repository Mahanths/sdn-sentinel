"""
Two-Stage Machine Learning Pipeline
Stage 1: Isolation Forest (Unsupervised Anomaly Detection)
Stage 2: XGBoost (Supervised Attack Classification)
"""

import numpy as np
import logging
from typing import Dict, Tuple, Any, Optional
import pickle
from pathlib import Path
from datetime import datetime

from sklearn.ensemble import IsolationForest
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

try:
    from zerotrust_framework.constants import (
        IF_N_ESTIMATORS, IF_CONTAMINATION, IF_ANOMALY_THRESHOLD,
        XGB_MAX_DEPTH, XGB_LEARNING_RATE, XGB_N_ESTIMATORS, XGB_SCALE_POS_WEIGHT,
        XGB_MALICIOUS_THRESHOLD, ATTACK_TYPES
    )
except ImportError:
    # Fallback for local testing
    from constants import (
        IF_N_ESTIMATORS, IF_CONTAMINATION, IF_ANOMALY_THRESHOLD,
        XGB_MAX_DEPTH, XGB_LEARNING_RATE, XGB_N_ESTIMATORS, XGB_SCALE_POS_WEIGHT,
        XGB_MALICIOUS_THRESHOLD, ATTACK_TYPES
    )

logger = logging.getLogger(__name__)


class AnomalyDetector:
    """
    Stage 1: Isolation Forest for unsupervised anomaly detection
    
    Efficiently detects unknown and zero-day attacks with low latency
    """
    
    def __init__(self, n_estimators: int = IF_N_ESTIMATORS,
                 contamination: float = IF_CONTAMINATION):
        """
        Initialize anomaly detector
        
        Args:
            n_estimators: Number of trees
            contamination: Expected fraction of anomalies (0-1)
        """
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=42,
            n_jobs=-1  # Use all CPU cores
        )
        self.is_trained = False
        self.training_metrics = {}
        
        logger.info(f"✅ Anomaly detector initialized ({n_estimators} estimators)")
    
    def train(self, X_train: np.ndarray) -> None:
        """
        Train Isolation Forest on normal traffic
        
        Args:
            X_train: Training features (n_samples, n_features)
        """
        logger.info(f"Training Isolation Forest on {len(X_train)} samples...")
        
        self.model.fit(X_train)
        self.is_trained = True
        
        logger.info("✅ Anomaly detector trained")
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """
        Predict anomaly labels
        
        Args:
            X: Features (n_samples, n_features)
        
        Returns:
            Array of predictions (-1 = anomaly, 1 = normal)
        """
        if not self.is_trained:
            raise ValueError("Model not trained. Call train() first.")
        
        return self.model.predict(X)
    
    def anomaly_score(self, X: np.ndarray) -> np.ndarray:
        """
        Get anomaly scores for each sample
        
        Higher score = more anomalous
        
        Args:
            X: Features (n_samples, n_features)
        
        Returns:
            Array of anomaly scores in range [0, 1]
        """
        if not self.is_trained:
            raise ValueError("Model not trained. Call train() first.")
        
        # Get raw scores (negative, lower is more anomalous)
        raw_scores = self.model.score_samples(X)
        
        # Convert to [0, 1] range (0 = normal, 1 = anomalous)
        # score_samples returns values in [-inf, 0], we invert to [0, 1]
        anomaly_scores = -raw_scores
        anomaly_scores = np.clip(anomaly_scores, 0, 1)
        
        return anomaly_scores
    
    def evaluate(self, X_test: np.ndarray, y_test: np.ndarray) -> Dict[str, float]:
        """
        Evaluate detector on test data
        
        Args:
            X_test: Test features
            y_test: Test labels (0 = benign, 1 = attack)
        
        Returns:
            Dictionary of metrics
        """
        logger.info("Evaluating anomaly detector...")
        
        # Predictions (-1 = anomaly, 1 = normal)
        preds = self.model.predict(X_test)
        
        # Convert to binary (0 = normal, 1 = anomaly)
        preds_binary = (preds == -1).astype(int)
        
        # Get anomaly scores
        scores = self.anomaly_score(X_test)
        
        # Calculate metrics
        accuracy = accuracy_score(y_test, preds_binary)
        precision = precision_score(y_test, preds_binary, zero_division=0)
        recall = recall_score(y_test, preds_binary, zero_division=0)
        f1 = f1_score(y_test, preds_binary, zero_division=0)
        roc_auc = roc_auc_score(y_test, scores)
        
        metrics = {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1_score': f1,
            'roc_auc': roc_auc
        }
        
        logger.info(f"   Accuracy:  {accuracy:.4f}")
        logger.info(f"   Precision: {precision:.4f}")
        logger.info(f"   Recall:    {recall:.4f}")
        logger.info(f"   F1:        {f1:.4f}")
        logger.info(f"   ROC-AUC:   {roc_auc:.4f}")
        
        self.training_metrics = metrics
        return metrics
    
    def save(self, filepath: str) -> None:
        """Save model to disk"""
        with open(filepath, 'wb') as f:
            pickle.dump(self.model, f)
        logger.info(f"✅ Anomaly detector saved to {filepath}")
    
    def load(self, filepath: str) -> None:
        """Load model from disk"""
        with open(filepath, 'rb') as f:
            self.model = pickle.load(f)
        self.is_trained = True
        logger.info(f"✅ Anomaly detector loaded from {filepath}")


class AttackClassifier:
    """
    Stage 2: XGBoost for supervised attack classification
    
    Triggered only when anomaly score exceeds threshold
    Classifies attack types with high accuracy
    """
    
    def __init__(self, max_depth: int = XGB_MAX_DEPTH,
                 learning_rate: float = XGB_LEARNING_RATE,
                 n_estimators: int = XGB_N_ESTIMATORS):
        """
        Initialize attack classifier
        
        Args:
            max_depth: Tree depth
            learning_rate: Learning rate
            n_estimators: Number of boosting rounds
        """
        self.model = XGBClassifier(
            max_depth=max_depth,
            learning_rate=learning_rate,
            n_estimators=n_estimators,
            scale_pos_weight=XGB_SCALE_POS_WEIGHT,  # Handle class imbalance
            random_state=42,
            n_jobs=-1
        )
        self.is_trained = False
        self.training_metrics = {}
        
        logger.info(f"✅ Attack classifier initialized")
    
    def train(self, X_train: np.ndarray, y_train: np.ndarray) -> None:
        """
        Train XGBoost classifier
        
        Args:
            X_train: Training features (n_samples, n_features)
            y_train: Training labels (0 = benign, 1 = attack)
        """
        logger.info(f"Training XGBoost on {len(X_train)} samples...")
        
        self.model.fit(
            X_train, y_train,
            verbose=False
        )
        
        self.is_trained = True
        logger.info("✅ Attack classifier trained")
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """
        Predict attack labels
        
        Args:
            X: Features (n_samples, n_features)
        
        Returns:
            Array of predictions (0 = benign, 1 = attack)
        """
        if not self.is_trained:
            raise ValueError("Model not trained. Call train() first.")
        
        return self.model.predict(X)
    
    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """
        Get probability estimates
        
        Args:
            X: Features (n_samples, n_features)
        
        Returns:
            Array of probabilities shape (n_samples, 2)
            [:, 0] = probability of benign
            [:, 1] = probability of attack
        """
        if not self.is_trained:
            raise ValueError("Model not trained. Call train() first.")
        
        return self.model.predict_proba(X)
    
    def evaluate(self, X_test: np.ndarray, y_test: np.ndarray) -> Dict[str, float]:
        """
        Evaluate classifier on test data
        
        Args:
            X_test: Test features
            y_test: Test labels
        
        Returns:
            Dictionary of metrics
        """
        logger.info("Evaluating attack classifier...")
        
        # Predictions
        preds = self.model.predict(X_test)
        
        # Probabilities
        probs = self.model.predict_proba(X_test)[:, 1]
        
        # Calculate metrics
        accuracy = accuracy_score(y_test, preds)
        precision = precision_score(y_test, preds, zero_division=0)
        recall = recall_score(y_test, preds, zero_division=0)
        f1 = f1_score(y_test, preds, zero_division=0)
        roc_auc = roc_auc_score(y_test, probs)
        
        metrics = {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1_score': f1,
            'roc_auc': roc_auc
        }
        
        logger.info(f"   Accuracy:  {accuracy:.4f}")
        logger.info(f"   Precision: {precision:.4f}")
        logger.info(f"   Recall:    {recall:.4f}")
        logger.info(f"   F1:        {f1:.4f}")
        logger.info(f"   ROC-AUC:   {roc_auc:.4f}")
        
        self.training_metrics = metrics
        return metrics
    
    def save(self, filepath: str) -> None:
        """Save model to disk"""
        with open(filepath, 'wb') as f:
            pickle.dump(self.model, f)
        logger.info(f"✅ Attack classifier saved to {filepath}")
    
    def load(self, filepath: str) -> None:
        """Load model from disk"""
        with open(filepath, 'rb') as f:
            self.model = pickle.load(f)
        self.is_trained = True
        logger.info(f"✅ Attack classifier loaded from {filepath}")


class TwoStagePipeline:
    """
    Two-Stage ML Pipeline
    
    Stage 1: Isolation Forest filters traffic
    Stage 2: XGBoost classifies anomalies
    
    Provides:
    - Efficient filtering (reduces computation)
    - Fine-grained classification (captures attack types)
    - Combined output (anomaly + malicious scores)
    """
    
    def __init__(self, feature_count: int = 15):
        """Initialize two-stage pipeline"""
        self.feature_count = feature_count
        self.anomaly_detector = AnomalyDetector()
        self.attack_classifier = AttackClassifier()
        self.threshold = IF_ANOMALY_THRESHOLD
        
        logger.info("✅ Two-stage pipeline initialized")
    
    def train(self, X_train: np.ndarray, y_train: np.ndarray) -> None:
        """
        Train both models
        
        Args:
            X_train: Training features
            y_train: Training labels
        """
        logger.info("\n" + "="*70)
        logger.info("TRAINING TWO-STAGE PIPELINE")
        logger.info("="*70)
        
        # Train anomaly detector
        logger.info("\n[STAGE 1] Training Isolation Forest...")
        self.anomaly_detector.train(X_train)
        
        # Train attack classifier
        logger.info("\n[STAGE 2] Training XGBoost Classifier...")
        self.attack_classifier.train(X_train, y_train)
        
        logger.info("\n✅ Pipeline training complete")
    
    def predict(self, X: np.ndarray) -> Dict[str, Any]:
        """
        Make predictions using two-stage pipeline
        
        Args:
            X: Features (n_samples, n_features)
        
        Returns:
            Dictionary with predictions from both stages
            {
                'anomaly_score': float (0-1),
                'is_anomaly': bool,
                'malicious_probability': float (0-1),
                'is_attack': bool,
                'confidence': float
            }
        """
        if isinstance(X, list):
            X = np.array(X).reshape(1, -1)
        if len(X.shape) == 1:
            X = X.reshape(1, -1)
        
        results = []
        
        for sample in X:
            sample = sample.reshape(1, -1)
            
            # Stage 1: Anomaly detection
            anomaly_score = float(self.anomaly_detector.anomaly_score(sample)[0])
            is_anomaly = anomaly_score >= self.threshold
            
            # Stage 2: Classification (triggered if anomaly detected)
            if is_anomaly:
                malicious_prob = float(self.attack_classifier.predict_proba(sample)[0, 1])
            else:
                malicious_prob = 0.0
            
            # Combined confidence
            confidence = (anomaly_score + malicious_prob) / 2.0
            
            result = {
                'anomaly_score': anomaly_score,
                'is_anomaly': is_anomaly,
                'malicious_probability': malicious_prob,
                'is_attack': malicious_prob >= XGB_MALICIOUS_THRESHOLD,
                'confidence': confidence,
                'threat_level': int(confidence * 100)  # 0-100 scale
            }
            
            results.append(result)
        
        # Return single result or list
        return results[0] if len(results) == 1 else results
    
    def predict_batch(self, X: np.ndarray) -> list:
        """
        Batch prediction (optimized for multiple samples)
        
        Args:
            X: Features (n_samples, n_features)
        
        Returns:
            List of prediction dictionaries
        """
        return self.predict(X)
    
    def evaluate(self, X_test: np.ndarray, y_test: np.ndarray) -> Dict[str, Any]:
        """
        Evaluate full pipeline
        
        Args:
            X_test: Test features
            y_test: Test labels
        
        Returns:
            Dictionary with metrics from both stages
        """
        logger.info("\n" + "="*70)
        logger.info("EVALUATING TWO-STAGE PIPELINE")
        logger.info("="*70)
        
        # Stage 1 evaluation
        logger.info("\n[STAGE 1] Evaluating Isolation Forest...")
        if_metrics = self.anomaly_detector.evaluate(X_test, y_test)
        
        # Stage 2 evaluation
        logger.info("\n[STAGE 2] Evaluating XGBoost Classifier...")
        xgb_metrics = self.attack_classifier.evaluate(X_test, y_test)
        
        # Ensemble evaluation
        logger.info("\n[ENSEMBLE] Pipeline Performance...")
        predictions = self.predict(X_test)
        ensemble_preds = np.array([p['is_attack'] for p in predictions]).astype(int)
        ensemble_probs = np.array([p['confidence'] for p in predictions])
        
        ensemble_accuracy = accuracy_score(y_test, ensemble_preds)
        ensemble_precision = precision_score(y_test, ensemble_preds, zero_division=0)
        ensemble_recall = recall_score(y_test, ensemble_preds, zero_division=0)
        ensemble_f1 = f1_score(y_test, ensemble_preds, zero_division=0)
        ensemble_auc = roc_auc_score(y_test, ensemble_probs)
        
        logger.info(f"   Accuracy:  {ensemble_accuracy:.4f}")
        logger.info(f"   Precision: {ensemble_precision:.4f}")
        logger.info(f"   Recall:    {ensemble_recall:.4f}")
        logger.info(f"   F1:        {ensemble_f1:.4f}")
        logger.info(f"   ROC-AUC:   {ensemble_auc:.4f}")
        
        return {
            'isolation_forest': if_metrics,
            'xgboost': xgb_metrics,
            'ensemble': {
                'accuracy': ensemble_accuracy,
                'precision': ensemble_precision,
                'recall': ensemble_recall,
                'f1_score': ensemble_f1,
                'roc_auc': ensemble_auc
            }
        }
    
    def save_models(self, model_dir: str) -> None:
        """Save both models to disk"""
        Path(model_dir).mkdir(parents=True, exist_ok=True)
        
        if_path = Path(model_dir) / 'isolation_forest_latest.pkl'
        xgb_path = Path(model_dir) / 'xgboost_latest.pkl'
        
        self.anomaly_detector.save(str(if_path))
        self.attack_classifier.save(str(xgb_path))
        
        # Save metadata
        metadata = {
            'timestamp': datetime.utcnow().isoformat(),
            'feature_count': self.feature_count,
            'if_metrics': self.anomaly_detector.training_metrics,
            'xgb_metrics': self.attack_classifier.training_metrics,
            'version': '1.0.0'
        }
        
        import json
        with open(Path(model_dir) / 'metadata.json', 'w') as f:
            json.dump(metadata, f, indent=2)
        
        logger.info(f"✅ Both models saved to {model_dir}")
    
    def load_models(self, model_dir: str) -> None:
        """Load both models from disk"""
        if_path = Path(model_dir) / 'isolation_forest_latest.pkl'
        xgb_path = Path(model_dir) / 'xgboost_latest.pkl'
        
        self.anomaly_detector.load(str(if_path))
        self.attack_classifier.load(str(xgb_path))
        
        logger.info(f"✅ Both models loaded from {model_dir}")

