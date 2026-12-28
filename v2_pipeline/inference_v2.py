import json
import joblib
import pickle
import numpy as np
import pandas as pd
import logging
import traceback
from pathlib import Path
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class V2InferenceEngine:
    """
    Production Inference Engine for V2 Models (40 features + 1 derived anomaly score).
    Strictly aligns with training pipeline logic.
    """
    
    def __init__(self, models_dir: str = "models_v2"):
        self.models_dir = Path(models_dir)
        # Identity of the anomaly column used during XGBoost training
        self.ANOMALY_COL = "isolation_forest_score" 
        self._load_artifacts()

    def _load_artifacts(self):
        """Loads all V2 artifacts and prepares imputation means."""
        logger.info(f"Loading V2 artifacts from {self.models_dir}...")
        
        # 1. Feature List (40 raw features)
        with open(self.models_dir / "feature_list_v2.json", "r") as f:
            self.feature_list = json.load(f)
        
        # 2. Scaler
        self.scaler = joblib.load(self.models_dir / "scaler_v2.pkl")
        
        # 3. Anomaly Detector (Stage 1)
        self.iso_forest = joblib.load(self.models_dir / "isolation_forest_v2.pkl")
        
        # 4. Classifier (Stage 2)
        self.xgb_classifier = joblib.load(self.models_dir / "xgboost_model_v2.pkl")
        
        # 5. Label Encoder
        with open(self.models_dir / "label_encoder_v2.pkl", "rb") as f:
            self.label_encoder = pickle.load(f)

        # 6. Load Model Metadata (Thresholds and Normalization bounds)
        try:
            with open(self.models_dir / "model_metadata.json", "r") as f:
                self.metadata = json.load(f)
                
                # Version validation
                model_ver = self.metadata.get("model_version")
                feat_ver = self.metadata.get("feature_version")
                if model_ver != "v2.1" or feat_ver != "40_features_v2":
                    logger.error(f"Version mismatch! Expected v2.1/40_features_v2, got {model_ver}/{feat_ver}")
                    raise ValueError(f"Incompatible model metadata: {model_ver}/{feat_ver}")
                
                self._if_score_min = self.metadata.get("if_min", -1.0)
                self._if_score_max = self.metadata.get("if_max", 1.0)
                self.threshold = self.metadata.get("threshold", 0.5)
        except Exception as e:
            logger.error(f"Could not load model_metadata.json: {e}")
            raise e
            
        logger.info(f"V2 artifacts loaded. Base features: {len(self.feature_list)}")

    def _get_fallback(self, label="Error", reason=None):
        """Guarantee full schema in fallback responses."""
        res = {
            "prediction": label,
            "prediction_label": label,
            "confidence": 0.0,
            "isolation_forest_score": 0.0,
            "xgboost_prob": 0.5,
            "ensemble_confidence": 0.0,
            "anomaly_score": 0.0,
            "is_anomaly": False,
            "threat_level": 0
        }
        if reason:
            res["rejected"] = True
            res["reason"] = reason
        return res

    def predict(self, features_dict: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main inference entry point. 
        Enforces strict 41-feature vector alignment.
        """
        try:
            # 1. Mandatory Feature Validation (Phase 1 Stabilization)
            raw_vals = list(features_dict.values())
            
            # Print feature stats for debugging
            logger.info(f"DEBUG: Features count: {len(features_dict)} | Type: {type(features_dict)}")

            # Bug 4 Fix: Relax length check to allow reindexing/imputation
            if len(features_dict) < 20:
                logger.warning(f"Rejected: Insufficient feature length {len(features_dict)}")
                return self._get_fallback("Rejected", "insufficient_features")
                
            if all(v == 0 for v in raw_vals):
                logger.warning("Rejected: All-zero feature vector")
                return self._get_fallback("Rejected", "invalid_features")

            # Check for NaN or Inf
            if any(pd.isna(raw_vals)) or any(np.isinf(raw_vals)):
                logger.warning("Rejected: NaN or Inf detected in features")
                return self._get_fallback("Rejected", "invalid_features")

            # 2. Convert to DataFrame and Reindex (Enforce 40-feature order)
            df = pd.DataFrame([features_dict])
            df = df.reindex(columns=self.feature_list)
            
            # 3. Imbalance/Missing Handling: Fill with 0 (matches training fillna(0))
            df = df.fillna(0)
            
            # 4. Scaling
            X_scaled = self.scaler.transform(df)
            X_scaled_df = pd.DataFrame(X_scaled, columns=self.feature_list)
            
            # 5. Anomaly Score Generation (Stage 1)
            # PATCH: Training used -score_samples() normalized to [0,1] (HIGH=anomalous).
            # Runtime now uses the exact if_min and if_max bounds generated during training.
            raw_negated = -self.iso_forest.score_samples(X_scaled_df)
            
            normalized_anomaly_score = float(
                np.clip((raw_negated[0] - self._if_score_min) / 
                        (self._if_score_max - self._if_score_min + 1e-8), 0.0, 1.0)
            )
            is_anomaly = bool(normalized_anomaly_score > self.threshold)
            
            logger.info(f"IF Score Trace -> Raw: {raw_negated[0]:.4f} | Normalized: {normalized_anomaly_score:.4f} | Threshold: {self.threshold} | is_anomaly: {is_anomaly}")
            
            # Append normalized score to the scaled feature vector (matches training)
            X_scaled_df[self.ANOMALY_COL] = normalized_anomaly_score
            
            # 6. Final Validation (41 features)
            if X_scaled_df.shape[1] != 41:
                raise ValueError(f"Final vector mismatch: Expected 41 features, got {X_scaled_df.shape[1]}")
            
            logger.info(f"Inference Vector: {X_scaled_df.shape[1]} features | Normalized Anomaly Score: {normalized_anomaly_score:.4f} (raw_negated={raw_negated[0]:.4f})")

            # 7. Predict with XGBoost (Stage 2)
            prediction_encoded = self.xgb_classifier.predict(X_scaled_df)[0]
            prediction_label = self.label_encoder.inverse_transform([prediction_encoded])[0]
            
            # 8. Extract Confidence
            probs = self.xgb_classifier.predict_proba(X_scaled_df)[0]
            confidence = float(np.max(probs))
            
            # Extract flow_id if available (or use a placeholder)
            flow_id = features_dict.get("flow_id", "Unknown")
            
            # Comprehensive logging block for debugging
            logger.info(
                f"\n--- INFERENCE TRACE ({flow_id}) ---\n"
                f"Raw IF score        : {raw_negated[0]:.4f}\n"
                f"Training if_min     : {self._if_score_min:.4f}\n"
                f"Training if_max     : {self._if_score_max:.4f}\n"
                f"Normalized IF score : {normalized_anomaly_score:.4f}\n"
                f"Threshold           : {self.threshold}\n"
                f"is_anomaly          : {is_anomaly}\n"
                f"predicted_class     : {prediction_encoded} ({prediction_label})\n"
                f"confidence          : {confidence:.4f}\n"
                f"-----------------------------------"
            )
            
            return {
                "prediction": str(prediction_label),
                "prediction_label": str(prediction_label),
                "confidence": confidence,
                "isolation_forest_score": float(normalized_anomaly_score),
                "xgboost_prob": float(confidence),
                "ensemble_confidence": float(confidence),
                "anomaly_score": float(normalized_anomaly_score),
                "is_anomaly": is_anomaly,
                "threat_level": int(max(normalized_anomaly_score, confidence) * 100) if prediction_label != "Benign" else int(normalized_anomaly_score * 100)
            }
        except Exception as e:
            # Bug 4: Log before return
            logger.error(f"❌ [INFERENCE FAILURE] {e}")
            logger.error(traceback.format_exc())
            return self._get_fallback(reason=str(e))


    def predict_batch(self, flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Optimized batch inference for multiple flows.
        """
        if not flows:
            return []
            
        try:
            # 1. Bulk Conversion to DataFrame (40 features)
            df = pd.DataFrame(flows)
            df = df.reindex(columns=self.feature_list)
            # PATCH: Fill with 0 to match training pipeline fillna(0)
            df = df.fillna(0)
            
            # 2. Bulk Scaling
            X_scaled = self.scaler.transform(df)
            X_scaled_df = pd.DataFrame(X_scaled, columns=self.feature_list)
            
            # 3. Bulk Anomaly Score Generation (Stage 1)
            # PATCH: Use exact training bounds for normalization
            raw_negated_batch = -self.iso_forest.score_samples(X_scaled_df)
            anomaly_scores = np.clip(
                (raw_negated_batch - self._if_score_min) / 
                (self._if_score_max - self._if_score_min + 1e-8), 0.0, 1.0
            )
            
            # 4. Append Normalized Anomaly Score to Feature Vector
            X_scaled_df[self.ANOMALY_COL] = anomaly_scores
            
            # 6. Bulk Classification (Stage 2)
            preds_encoded = self.xgb_classifier.predict(X_scaled_df)
            probs = self.xgb_classifier.predict_proba(X_scaled_df)
            labels = self.label_encoder.inverse_transform(preds_encoded)
            
            # 7. Build Result Set
            results = []
            for i in range(len(flows)):
                conf = float(np.max(probs[i]))
                if_score = float(anomaly_scores[i])
                results.append({
                    "prediction": str(labels[i]),
                    "prediction_label": str(labels[i]),
                    "confidence": conf,
                    "isolation_forest_score": if_score,
                    "xgboost_prob": conf,
                    "ensemble_confidence": conf,
                    "anomaly_score": if_score,
                    "is_anomaly": bool(if_score > self.threshold),
                    "threat_level": int(max(if_score, conf) * 100) if labels[i] != "Benign" else int(if_score * 100)
                })
            
            return results
        except Exception as e:
            # Bug 4: Log before return
            logger.error(f"❌ [BATCH INFERENCE FAILURE] {e}")
            logger.error(traceback.format_exc())
            return [self._get_fallback(reason=str(e))] * len(flows)

