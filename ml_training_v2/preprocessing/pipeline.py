import os
import json
import joblib
import pandas as pd
import numpy as np
import hashlib
from sklearn.preprocessing import StandardScaler, RobustScaler

class SDNPreprocessor:
    def __init__(self, metadata_dir, feature_list_path=None, evaluation_matrix_path=None):
        self.metadata_dir = metadata_dir
        self.feature_list = []
        self.scaling_map = {}
        self.feature_medians = {}
        self.version = "v3"
        self.robust_scaler = RobustScaler()
        self.standard_scaler = StandardScaler()
        self.fitted = False
        
        # Load rules if providing paths (for training/fitting)
        if feature_list_path and evaluation_matrix_path:
            with open(feature_list_path, 'r') as f:
                self.feature_list = json.load(f)["features"]
                
            with open(evaluation_matrix_path, 'r') as f:
                matrix = json.load(f)
                for item in matrix:
                    if item["Feature"] in self.feature_list:
                        self.scaling_map[item["Feature"]] = item["Scaling"]
                        
    def _sanitize(self, df, fitting=False):
        assert list(df.columns) != [], "Input dataframe has no columns!"
        
        missing_cols = [col for col in self.feature_list if col not in df.columns]
        if missing_cols:
            print(f"WARNING: Missing {len(missing_cols)} expected features: {missing_cols}. Imputing with fitted medians.")
            for col in missing_cols:
                df[col] = np.nan
                
        X = df[self.feature_list].copy()
        
        for col in X.columns:
            X[col] = pd.to_numeric(X[col], errors='coerce')
        X = X.replace([np.inf, -np.inf], np.nan)
        
        if fitting:
            self.feature_medians = X.median(numeric_only=True).fillna(0.0).to_dict()
            
        if self.feature_medians:
            for col, med_val in self.feature_medians.items():
                if X[col].isna().any():
                    X[col] = X[col].fillna(med_val)
        else:
            X = X.fillna(0.0) # Absolute fallback
            
        return X

    def fit(self, df):
        X = self._sanitize(df, fitting=True)
        
        robust_cols = [c for c in self.feature_list if "RobustScaler" in self.scaling_map.get(c, "")]
        std_cols = [c for c in self.feature_list if "StandardScaler" in self.scaling_map.get(c, "")]
        log_cols = [c for c in self.feature_list if "log1p" in self.scaling_map.get(c, "")]
        
        if log_cols:
            X_log = X[log_cols].copy()
            # Feature-specific physically non-negative clipping
            clipped = (X_log < 0).sum()
            if clipped.sum() > 0:
                print(f"WARNING: Negative values detected in strictly non-negative features. Clipping to 0 for log1p.")
            X_log[X_log < 0] = 0.0
            X_log = np.log1p(X_log)
            X[log_cols] = X_log
            
        if robust_cols:
            self.robust_scaler.fit(X[robust_cols])
            
        if std_cols:
            self.standard_scaler.fit(X[std_cols])
            
        self.fitted = True

    def transform(self, df):
        if not self.fitted:
            raise ValueError("Preprocessor is not fitted. Call fit() or load() first.")
            
        X = self._sanitize(df, fitting=False)
        
        robust_cols = [c for c in self.feature_list if "RobustScaler" in self.scaling_map.get(c, "")]
        std_cols = [c for c in self.feature_list if "StandardScaler" in self.scaling_map.get(c, "")]
        log_cols = [c for c in self.feature_list if "log1p" in self.scaling_map.get(c, "")]
        
        if log_cols:
            X_log = X[log_cols].copy()
            X_log[X_log < 0] = 0.0
            X_log = np.log1p(X_log)
            X[log_cols] = X_log
            
        if robust_cols:
            X[robust_cols] = self.robust_scaler.transform(X[robust_cols])
            
        if std_cols:
            X[std_cols] = self.standard_scaler.transform(X[std_cols])
            
        # Enforce float32/float64 consistency as requested
        return X.astype(np.float64).values

    def save(self):
        os.makedirs(self.metadata_dir, exist_ok=True)
        joblib.dump(self.robust_scaler, os.path.join(self.metadata_dir, "robust_scaler.pkl"))
        joblib.dump(self.standard_scaler, os.path.join(self.metadata_dir, "standard_scaler.pkl"))
        
        metadata = {
            "version": self.version,
            "feature_order": self.feature_list,
            "scaling_map": self.scaling_map,
            "feature_medians": self.feature_medians,
            "nan_policy": "impute_fitted_median",
            "inf_policy": "replace_nan_then_impute_fitted_median",
            "log1p_negative_policy": "clip_to_zero_for_non_negative_features"
        }
        
        metadata_str = json.dumps(metadata, sort_keys=True)
        metadata["checksum_sha256"] = hashlib.sha256(metadata_str.encode('utf-8')).hexdigest()
        
        with open(os.path.join(self.metadata_dir, "preprocessing_metadata.json"), 'w') as f:
            json.dump(metadata, f, indent=4)
            
        with open(os.path.join(self.metadata_dir, "feature_list_v3.json"), 'w') as f:
            json.dump({"features": self.feature_list}, f, indent=4)
            
    def load(self):
        self.robust_scaler = joblib.load(os.path.join(self.metadata_dir, "robust_scaler.pkl"))
        self.standard_scaler = joblib.load(os.path.join(self.metadata_dir, "standard_scaler.pkl"))
        
        with open(os.path.join(self.metadata_dir, "preprocessing_metadata.json"), 'r') as f:
            metadata = json.load(f)
            self.feature_list = metadata["feature_order"]
            self.scaling_map = metadata["scaling_map"]
            self.feature_medians = metadata["feature_medians"]
            
        self.fitted = True
