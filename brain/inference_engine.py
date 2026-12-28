import os
import json
import logging
import joblib
import pandas as pd
import numpy as np
import xgboost as xgb

# Import Phase 7 Preprocessor
import sys
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from ml_training_v2.preprocessing.pipeline import SDNPreprocessor
from brain.dataset_exporter import exporter

logger = logging.getLogger(__name__)

class SentinelInferenceEngine:
    def __init__(self, base_dir="/home/mahanth-s/sdnproject/ml_training_v2"):
        self.base_dir = base_dir
        self.preprocessor_dir = os.path.join(base_dir, "preprocessor")
        self.models_dir = os.path.join(base_dir, "models")
        
        self.preprocessor = None
        self.iso_forest = None
        self.score_scaler = None
        self.xgb_model = None
        
        self.prep_version = "unknown"
        self.feature_list_version = "unknown"
        self.model_version = "v2"
        self.training_timestamp = "unknown"
        self.is_loaded = False
        
    @property
    def feature_list(self):
        """
        Phase 9 interface compatibility: Expose the embedded preprocessor's feature list.
        This allows drop-in replacement for V2InferenceEngine.
        """
        if self.preprocessor and hasattr(self.preprocessor, "feature_list"):
            return self.preprocessor.feature_list
        return []
        
    def load_models(self):
        """Loads all Phase 7 and Phase 8 artifacts securely into memory."""
        logger.info("[ML-ENGINE] Bootstrapping SentinelInferenceEngine...")
        try:
            # 1. Load Preprocessor
            self.preprocessor = SDNPreprocessor(metadata_dir=self.preprocessor_dir)
            self.preprocessor.load()
            
            # 2. Load Isolation Forest & Scaler
            iso_path = os.path.join(self.models_dir, "isolation_forest.pkl")
            scaler_path = os.path.join(self.models_dir, "iso_score_scaler.pkl")
            self.iso_forest = joblib.load(iso_path)
            self.score_scaler = joblib.load(scaler_path)
            
            # 3. Load XGBoost
            xgb_path = os.path.join(self.models_dir, "xgboost_model.json")
            self.xgb_model = xgb.XGBClassifier()
            self.xgb_model.load_model(xgb_path)
            
            # 4. Load Metadata
            meta_path = os.path.join(self.models_dir, "training_metadata.json")
            if os.path.exists(meta_path):
                with open(meta_path, "r") as f:
                    meta = json.load(f)
                    self.prep_version = meta.get("preprocessing_version", "v3")
                    self.training_timestamp = meta.get("timestamp", "unknown")
            
            self.is_loaded = True
            logger.info("[ML-ENGINE] All models loaded successfully. Ready for inference.")
            return True
            
        except Exception as e:
            logger.error(f"[ML-ENGINE] CRITICAL FAILURE loading models: {e}")
            self.is_loaded = False
            return False


    def predict_vector(self, feature_dict: dict, flow_id: str = "unknown", src_ip=None, dst_ip=None, src_port=None, dst_port=None, protocol=None) -> dict:
        """
        Phase 5 Fast-Path: Accepts a dictionary of features.
        Builds the 1-row DataFrame strictly using feature_list_v2.json ordering and applies pre-fitted preprocessing.
        """
        import numpy as np
        import math
        import time
        start_time = time.time()
        if not self.is_loaded:
            return {"error": "Models not loaded"}
            
        # 1. Reconstruct dict using the exact feature order from preprocessor
        flow_dict = {}
        feature_array = []
        for feat in self.preprocessor.feature_list:
            if feat not in feature_dict:
                return {"error": f"Feature freeze violation: missing {feat}"}
            
            val = feature_dict[feat]
            if not isinstance(val, (int, float)):
                return {"error": f"Feature freeze violation: Non-numeric feature {feat} ({type(val)})"}
            if math.isnan(val) or math.isinf(val):
                return {"error": f"Feature freeze violation: NaN or Infinity detected in {feat}"}
                
            flow_dict[feat] = val
            feature_array.append(val)
            
        if len(feature_array) != 40:
            return {"error": f"Feature freeze violation: Expected 40 features, got {len(feature_array)}"}
            
        try:
            df = __import__('pandas').DataFrame([flow_dict], columns=self.preprocessor.feature_list)
            
            X = self.preprocessor.transform(df)
            
            # 3. Isolation Forest Anomaly Score
            raw_score = -self.iso_forest.score_samples(X)
            norm_score = self.score_scaler.transform(raw_score.reshape(-1, 1))[0][0]
            
            # 4. Augment to 41 features
            X_aug = np.hstack([X, np.array([[norm_score]])])
            
            logger.info(f"[ML-ENGINE] 40->41 Augmentation: X_shape={X.shape}, norm_score={norm_score}, X_aug_shape={X_aug.shape}")
            logger.info(f"[ML-ENGINE] PREPROCESSOR EXPECTED NAMES: {self.preprocessor.feature_list[:5]}... (first 5)")
            logger.info(f"[ML-ENGINE] RAW 40-feature values: {feature_array}")
            logger.info(f"[ML-ENGINE] PREPROCESSED 40-feature values: {X[0].tolist()[:5]}... (first 5)")
            logger.info(f"[ML-ENGINE] 41-feature values: {X_aug[0].tolist()[-3:]} (last 3, including injected score)")

            
            # 5. XGBoost Prediction
            attack_prob = float(self.xgb_model.predict_proba(X_aug)[0][1])
            
            pred_class = 1 if attack_prob >= 0.5 else 0
            prediction = "Attack" if pred_class == 1 else "Normal"
            raw_confidence = attack_prob if pred_class == 1 else 1.0 - attack_prob
            
            # Phase 10: Centralized Confidence Normalization
            n_score = float(norm_score)
            if math.isnan(n_score) or math.isinf(n_score):
                logger.warning(f"⚠️ [ML-ENGINE] Invalid norm_score {n_score}. Defaulting to 0.0.")
                n_score = 0.0
            
            if n_score > 1.0 or n_score < 0.0:
                logger.warning(f"⚠️ [ML-ENGINE] Normalized anomaly score exceeded expected range [0,1]. Raw={raw_score[0]:.4f} Norm={n_score:.4f}")
            
            # Safe bounding
            n_score = max(0.0, min(1.0, n_score))
            adjusted_conf = raw_confidence * (1.0 - n_score)
            
            if math.isnan(adjusted_conf) or math.isinf(adjusted_conf):
                logger.warning(f"⚠️ [ML-ENGINE] Invalid adjusted_conf {adjusted_conf}. Defaulting to 0.0.")
                adjusted_conf = 0.0
                
            confidence = max(0.0, min(0.99, round(adjusted_conf, 4)))

            
            latency = (time.time() - start_time) * 1000
            
            logger.info(f"INFERENCE_TRACE | flow_id={flow_id} | model_version=v2 | features={len(feature_array)} | class={prediction} | confidence={confidence:.4f} | latency={latency:.2f}ms")
            
            export_kwargs = {
                "features": feature_array,
                "flow_id": flow_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "prediction": prediction,
                "confidence": confidence,
                "trust_score": 0.0 
            }
            exporter.export(**export_kwargs)
            
            return {
                "predicted_class": pred_class,
                "prediction": prediction,
                "confidence": confidence,
                "anomaly_score": float(norm_score),
                "outlier": bool(norm_score > 0.8)
            }
        except Exception as e:
            logger.error(f"INFERENCE_TRACE | flow_id={flow_id} | error={str(e)}", exc_info=True)
            return {"error": str(e)}

    def predict_flow(self, flow_dict: dict) -> dict:
        """
        Synchronous Inference: One flow in -> One prediction out.
        Takes a dictionary of raw CICFlowMeter features.
        """
        import math
        
        if not self.is_loaded:
            return {"error": "Models not loaded"}
            
        # 1a. Feature Freeze Enforcement
        if len(flow_dict) != 40:
            return {"error": f"Feature freeze violation: Expected 40 features, got {len(flow_dict)}"}
            
        for key, val in flow_dict.items():
            if not isinstance(val, (int, float)):
                return {"error": f"Feature freeze violation: Non-numeric feature '{key}' ({type(val)})"}
            if math.isnan(val) or math.isinf(val):
                return {"error": f"Feature freeze violation: NaN or Infinity detected for feature '{key}'"}
            
        try:
            # 1. Wrap into 1-row DataFrame
            df = pd.DataFrame([flow_dict])
            
            # 2. Preprocess (Outputs exact 40-feature float64 matrix)
            X = self.preprocessor.transform(df)
            
            # 3. Isolation Forest Anomaly Score
            raw_score = -self.iso_forest.score_samples(X)
            norm_score = self.score_scaler.transform(raw_score.reshape(-1, 1))[0][0]
            
            # 4. Augment to 41 features
            X_aug = np.hstack([X, np.array([[norm_score]])])
            
            # 5. XGBoost Prediction
            prob = self.xgb_model.predict_proba(X_aug)[0]
            
            # prob[0] = Benign, prob[1] = Attack
            attack_prob = float(prob[1])
            is_attack = attack_prob >= 0.5
            
            raw_confidence = attack_prob if is_attack else float(prob[0])
            
            # Phase 10: Centralized Confidence Normalization
            n_score = float(norm_score)
            if math.isnan(n_score) or math.isinf(n_score):
                logger.warning(f"⚠️ [ML-ENGINE] Invalid norm_score {n_score}. Defaulting to 0.0.")
                n_score = 0.0
                
            if n_score > 1.0 or n_score < 0.0:
                logger.warning(f"⚠️ [ML-ENGINE] Normalized anomaly score exceeded expected range [0,1]. Raw={raw_score[0]:.4f} Norm={n_score:.4f}")
            
            # Safe bounding
            n_score = max(0.0, min(1.0, n_score))
            adjusted_conf = raw_confidence * (1.0 - n_score)
            
            if math.isnan(adjusted_conf) or math.isinf(adjusted_conf):
                logger.warning(f"⚠️ [ML-ENGINE] Invalid adjusted_conf {adjusted_conf}. Defaulting to 0.0.")
                adjusted_conf = 0.0
                
            confidence = max(0.0, min(0.99, round(adjusted_conf, 4)))
            
            return {
                "is_attack": is_attack,
                "confidence": confidence,
                "attack_probability": attack_prob,
                "anomaly_score": float(norm_score),
                "model_version": self.model_version,
                "preprocessing_version": self.prep_version
            }
            
        except Exception as e:
            logger.error(f"[ML-ENGINE] Inference Error: {e}")
            return {"error": str(e)}

    def calculate_trust_penalty(self, confidence: float, is_attack: bool) -> float:
        """
        Applies a graduated penalty to the Trust Score based on attack confidence.
        """
        if not is_attack:
            return 0.0
            
        if confidence >= 0.99:
            return -3.0
        elif confidence >= 0.95:
            return -2.0
        elif confidence >= 0.80:
            return -1.0
        else:
            return -0.5

    def predict_batch(self, flow_features_list: list) -> list:
        """
        Processes a batch of flows synchronously (one-by-one).
        Returns a list of prediction dictionaries compatible with api_server.py
        """
        results = []
        for features in flow_features_list:
            if isinstance(features, dict):
                res = self.predict_flow(features)
            else:
                res = self.predict_vector(features, "batch")
                
            if "error" in res:
                logger.error(f"[ML-ENGINE] Batch Predict Error: {res['error']}")
                results.append({"prediction": "Error", "confidence": 0.0, "anomaly_score": 0.0})
            else:
                is_attack = res.get("is_attack", res.get("prediction") == "Attack")
                label = "Attack" if is_attack else "Benign"
                results.append({
                    "prediction": label,
                    "confidence": res["confidence"],
                    "anomaly_score": res["anomaly_score"],
                    "is_attack": is_attack,
                    "xgboost_prob": res.get("attack_probability", res.get("confidence", 0.0))
                })
        return results
