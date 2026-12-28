"""
Ultra-Lightweight Incremental Training Pipeline
- 25K micro-batches for minimal RAM usage
- Process files one at a time
- Immediate garbage collection after each batch
- Minimal in-memory data retention
"""

import logging
import sys
import json
import pickle
import gc
import numpy as np
import pandas as pd
from pathlib import Path
from datetime import datetime
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from sklearn.model_selection import train_test_split

# Import custom modules
from .two_stage_pipeline import AnomalyDetector, AttackClassifier

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('lightweight_training.log')
    ]
)
logger = logging.getLogger(__name__)


class LightweightMLTrainingPipeline:
    """Ultra-memory-efficient training with 25K micro-batches"""
    
    def __init__(self, dataset_dir='MachineLearningCVE', output_dir='training_models'):
        self.dataset_dir = Path(dataset_dir)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True, parents=True)
        
        self.BATCH_SIZE = 25000  # Micro-batches
        self.scaler = StandardScaler()
        self.anomaly_detector = AnomalyDetector(n_estimators=200, contamination=0.1)
        self.attack_classifier = AttackClassifier(max_depth=6, learning_rate=0.1, n_estimators=100)
        
        self.X_all = []  # Will hold only processed batches
        self.y_all = []
        self.total_rows = 0
        self.benign_count = 0
        self.attack_count = 0
    
    def discover_cicids_files(self):
        """Find all CICIDS CSV files"""
        cicids2017_files = sorted(self.dataset_dir.glob('*ISCX.csv'))
        cicids2018_files = sorted(self.dataset_dir.glob('2018/*.csv'))
        
        logger.info(f"\n📂 Found {len(cicids2017_files)} CICIDS2017 files")
        logger.info(f"📂 Found {len(cicids2018_files)} CICIDS2018 files")
        
        return cicids2017_files, cicids2018_files
    
    def get_column_mapping(self, version='2017'):
        """Get column mapping for version"""
        if version == '2017':
            return {
                ' Flow Duration': 'flow_duration', ' Total Fwd Packets': 'total_fwd_packets',
                ' Total Backward Packets': 'total_bwd_packets', ' Total Length of Fwd Packets': 'total_fwd_len',
                ' Total Length of Bwd Packets': 'total_bwd_len', ' Fwd Packet Length Max': 'fwd_max',
                ' Fwd Packet Length Min': 'fwd_min', ' Fwd Packet Length Mean': 'fwd_mean',
                ' Fwd Packet Length Std': 'fwd_std', ' Bwd Packet Length Max': 'bwd_max',
                ' Bwd Packet Length Min': 'bwd_min', ' Bwd Packet Length Mean': 'bwd_mean',
                ' Bwd Packet Length Std': 'bwd_std', ' Flow Bytes/s': 'flow_bytes_s',
                ' Flow Packets/s': 'flow_packets_s', ' Flow IAT Mean': 'flow_iat_mean',
                ' Flow IAT Std': 'flow_iat_std', ' Flow IAT Max': 'flow_iat_max',
                ' Flow IAT Min': 'flow_iat_min', ' Fwd IAT Total': 'fwd_iat_total',
                ' Fwd IAT Mean': 'fwd_iat_mean', ' Fwd IAT Std': 'fwd_iat_std',
                ' Fwd IAT Max': 'fwd_iat_max', ' Fwd IAT Min': 'fwd_iat_min',
                ' Bwd IAT Total': 'bwd_iat_total', ' Bwd IAT Mean': 'bwd_iat_mean',
                ' Bwd IAT Std': 'bwd_iat_std', ' Bwd IAT Max': 'bwd_iat_max',
                ' Bwd IAT Min': 'bwd_iat_min', ' Fwd PSH Flags': 'fwd_psh',
                ' Bwd PSH Flags': 'bwd_psh', ' Fwd URG Flags': 'fwd_urg',
                ' Bwd URG Flags': 'bwd_urg', ' Fwd Header Length': 'fwd_header_len',
                ' Bwd Header Length': 'bwd_header_len', ' Fwd Packets/s': 'fwd_packets_s',
                ' Bwd Packets/s': 'bwd_packets_s', ' Min Packet Length': 'min_pkt_len',
                ' Max Packet Length': 'max_pkt_len', ' Packet Length Mean': 'pkt_len_mean',
                ' Packet Length Std': 'pkt_len_std', ' Packet Length Variance': 'pkt_len_var',
                ' FIN Flag Count': 'fin_count', ' SYN Flag Count': 'syn_count',
                ' RST Flag Count': 'rst_count', ' PSH Flag Count': 'psh_count',
                ' ACK Flag Count': 'ack_count', ' URG Flag Count': 'urg_count',
                ' CWE Flag Count': 'cwe_count', ' ECE Flag Count': 'ece_count',
                ' Down/Up Ratio': 'down_up_ratio', ' Average Packet Size': 'avg_pkt_size',
                ' Avg Fwd Segment Size': 'avg_fwd_seg_size', ' Avg Bwd Segment Size': 'avg_bwd_seg_size',
                ' Fwd Avg Bytes/Bulk': 'fwd_avg_bulk_rate', ' Fwd Avg Packets/Bulk': 'fwd_avg_bulk_packets',
                ' Fwd Avg Bulk Rate': 'fwd_bulk_rate_total', ' Bwd Avg Bytes/Bulk': 'bwd_avg_bulk_rate',
                ' Bwd Avg Packets/Bulk': 'bwd_avg_bulk_packets', ' Bwd Avg Bulk Rate': 'bwd_bulk_rate_total',
                ' Subflow Fwd Packets': 'subflow_fwd_pkts', ' Subflow Fwd Bytes': 'subflow_fwd_bytes',
                ' Subflow Bwd Packets': 'subflow_bwd_pkts', ' Subflow Bwd Bytes': 'subflow_bwd_bytes',
                ' Init_Win_bytes_forward': 'init_win_bytes_fwd', ' Init_Win_bytes_backward': 'init_win_bytes_bwd',
                ' act_data_pkt_fwd': 'act_data_pkt_fwd', ' min_seg_size_forward': 'min_seg_size_fwd',
                ' Active Mean': 'active_mean', ' Active Std': 'active_std',
                ' Active Max': 'active_max', ' Active Min': 'active_min',
                ' Idle Mean': 'idle_mean', ' Idle Std': 'idle_std',
                ' Idle Max': 'idle_max', ' Idle Min': 'idle_min',
                ' Label': 'label'
            }
        else:
            return {
                'Flow Duration': 'flow_duration', 'Total Fwd Packets': 'total_fwd_packets',
                'Total Backward Packets': 'total_bwd_packets', 'Total Length of Fwd Packets': 'total_fwd_len',
                'Total Length of Bwd Packets': 'total_bwd_len', 'Fwd Packet Length Max': 'fwd_max',
                'Fwd Packet Length Min': 'fwd_min', 'Fwd Packet Length Mean': 'fwd_mean',
                'Fwd Packet Length Std': 'fwd_std', 'Bwd Packet Length Max': 'bwd_max',
                'Bwd Packet Length Min': 'bwd_min', 'Bwd Packet Length Mean': 'bwd_mean',
                'Bwd Packet Length Std': 'bwd_std', 'Flow Bytes/s': 'flow_bytes_s',
                'Flow Packets/s': 'flow_packets_s', 'Flow IAT Mean': 'flow_iat_mean',
                'Flow IAT Std': 'flow_iat_std', 'Flow IAT Max': 'flow_iat_max',
                'Flow IAT Min': 'flow_iat_min', 'Fwd IAT Total': 'fwd_iat_total',
                'Fwd IAT Mean': 'fwd_iat_mean', 'Fwd IAT Std': 'fwd_iat_std',
                'Fwd IAT Max': 'fwd_iat_max', 'Fwd IAT Min': 'fwd_iat_min',
                'Bwd IAT Total': 'bwd_iat_total', 'Bwd IAT Mean': 'bwd_iat_mean',
                'Bwd IAT Std': 'bwd_iat_std', 'Bwd IAT Max': 'bwd_iat_max',
                'Bwd IAT Min': 'bwd_iat_min', 'Fwd PSH Flags': 'fwd_psh',
                'Bwd PSH Flags': 'bwd_psh', 'Fwd URG Flags': 'fwd_urg',
                'Bwd URG Flags': 'bwd_urg', 'Fwd Header Length': 'fwd_header_len',
                'Bwd Header Length': 'bwd_header_len', 'Fwd Packets/s': 'fwd_packets_s',
                'Bwd Packets/s': 'bwd_packets_s', 'Min Packet Length': 'min_pkt_len',
                'Max Packet Length': 'max_pkt_len', 'Packet Length Mean': 'pkt_len_mean',
                'Packet Length Std': 'pkt_len_std', 'Packet Length Variance': 'pkt_len_var',
                'FIN Flag Count': 'fin_count', 'SYN Flag Count': 'syn_count',
                'RST Flag Count': 'rst_count', 'PSH Flag Count': 'psh_count',
                'ACK Flag Count': 'ack_count', 'URG Flag Count': 'urg_count',
                'CWE Flag Count': 'cwe_count', 'ECE Flag Count': 'ece_count',
                'Down/Up Ratio': 'down_up_ratio', 'Average Packet Size': 'avg_pkt_size',
                'Avg Fwd Segment Size': 'avg_fwd_seg_size', 'Avg Bwd Segment Size': 'avg_bwd_seg_size',
                'Fwd Avg Bytes/Bulk': 'fwd_avg_bulk_rate', 'Fwd Avg Packets/Bulk': 'fwd_avg_bulk_packets',
                'Fwd Avg Bulk Rate': 'fwd_bulk_rate_total', 'Bwd Avg Bytes/Bulk': 'bwd_avg_bulk_rate',
                'Bwd Avg Packets/Bulk': 'bwd_avg_bulk_packets', 'Bwd Avg Bulk Rate': 'bwd_bulk_rate_total',
                'Subflow Fwd Packets': 'subflow_fwd_pkts', 'Subflow Fwd Bytes': 'subflow_fwd_bytes',
                'Subflow Bwd Packets': 'subflow_bwd_pkts', 'Subflow Bwd Bytes': 'subflow_bwd_bytes',
                'Init_Win_bytes_forward': 'init_win_bytes_fwd', 'Init_Win_bytes_backward': 'init_win_bytes_bwd',
                'act_data_pkt_fwd': 'act_data_pkt_fwd', 'min_seg_size_forward': 'min_seg_size_fwd',
                'Active Mean': 'active_mean', 'Active Std': 'active_std',
                'Active Max': 'active_max', 'Active Min': 'active_min',
                'Idle Mean': 'idle_mean', 'Idle Std': 'idle_std',
                'Idle Max': 'idle_max', 'Idle Min': 'idle_min',
                'Label': 'label'
            }
    
    def process_batch(self, batch, version):
        """Process single batch with minimal RAM footprint"""
        try:
            # Rename columns
            batch = batch.rename(columns=self.get_column_mapping(version))
            
            # Handle missing/inf values
            batch = batch.replace([np.inf, -np.inf], np.nan).fillna(0)
            
            # Standardize labels
            label_map = {
                'BENIGN': 0, 'DoS Hulk': 1, 'DoS GoldenEye': 1, 'DoS Slowhttptest': 1,
                'DoS Slowloris': 1, 'DDoS': 1, 'PortScan': 2,
                'FTP-Patator': 3, 'SSH-Patator': 3, 'Web Attack – Brute Force': 3,
                'Web Attack – XSS': 3, 'Web Attack – Sql Injection': 3,
                'Infiltration': 4, 'Bot': 5
            }
            
            if 'label' in batch.columns:
                batch['label'] = batch['label'].map(label_map).fillna(batch['label'])
            else:
                return None
            
            # Drop irrelevant columns
            cols_drop = ['source_ip', 'dst_ip', 'src_ip', 'flow_id', 'timestamp', 'Unnamed: 0']
            batch = batch.drop(columns=[c for c in cols_drop if c in batch.columns], errors='ignore')
            
            # Select only numeric columns
            batch = batch.select_dtypes(include=[np.number])
            
            return batch
            
        except Exception as e:
            logger.warning(f"Batch processing error: {e}")
            return None
    
    def process_file(self, filepath, file_idx, total_files, version):
        """Process single file in micro-batches"""
        logger.info(f"\n[{file_idx}/{total_files}] {filepath.name}")
        
        try:
            for batch_num, chunk in enumerate(pd.read_csv(filepath, low_memory=False, chunksize=self.BATCH_SIZE), 1):
                processed = self.process_batch(chunk, version)
                
                if processed is None or processed.empty:
                    continue
                
                y = processed['label'].values
                X = processed.drop(columns=['label']).values
                
                self.X_all.append(X)
                self.y_all.append(y)
                self.total_rows += len(X)
                self.benign_count += np.sum(y == 0)
                self.attack_count += np.sum(y != 0)
                
                logger.info(f"   Batch {batch_num}: {len(X):,} rows → Total: {self.total_rows:,} rows")
                
                # Aggressive memory cleanup
                del processed, chunk, X, y
                gc.collect()
                
        except Exception as e:
            logger.error(f"   ❌ Error: {e}")
    
    def run_training(self):
        """Run ultra-lightweight pipeline"""
        logger.info("\n" + "=" * 80)
        logger.info("🚀 ULTRA-LIGHTWEIGHT ML TRAINING (25K MICRO-BATCHES)")
        logger.info("=" * 80)
        logger.info("Memory strategy: Process → Clean → Repeat")
        
        cicids2017_files, cicids2018_files = self.discover_cicids_files()
        all_files = [(f, '2017') for f in cicids2017_files] + [(f, '2018') for f in cicids2018_files]
        
        # STEP 1: Load all files
        logger.info("\n" + "=" * 80)
        logger.info("STEP 1️⃣: LOADING ALL FILES (25K MICRO-BATCHES)")
        logger.info("=" * 80)
        
        for idx, (filepath, version) in enumerate(all_files, 1):
            self.process_file(filepath, idx, len(all_files), version)
        
        logger.info(f"\n✅ LOADING COMPLETE")
        logger.info(f"   Total: {self.total_rows:,} flows")
        logger.info(f"   Benign: {self.benign_count:,}")
        logger.info(f"   Attacks: {self.attack_count:,}")
        
        # Concatenate all data
        X = np.vstack(self.X_all)
        y = np.concatenate(self.y_all)
        
        del self.X_all, self.y_all
        gc.collect()
        
        # STEP 2: Split data
        logger.info("\n" + "=" * 80)
        logger.info("STEP 2️⃣: SPLIT DATA (70/15/15)")
        logger.info("=" * 80)
        
        X_temp, X_test, y_temp, y_test = train_test_split(
            X, y, test_size=0.15, random_state=42, stratify=y
        )
        X_train, X_val, y_train, y_val = train_test_split(
            X_temp, y_temp, test_size=0.1765, random_state=42, stratify=y_temp
        )
        
        del X, y, X_temp, y_temp
        gc.collect()
        
        logger.info(f"   Train: {len(X_train):,}")
        logger.info(f"   Val:   {len(X_val):,}")
        logger.info(f"   Test:  {len(X_test):,}")
        
        # STEP 3: Scale
        logger.info("\n" + "=" * 80)
        logger.info("STEP 3️⃣: FEATURE SCALING")
        logger.info("=" * 80)
        
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_val_scaled = self.scaler.transform(X_val)
        X_test_scaled = self.scaler.transform(X_test)
        
        logger.info("   ✅ Scaler fitted and applied")
        
        # STEP 4: Train IF on benign ONLY
        logger.info("\n" + "=" * 80)
        logger.info("STEP 4️⃣: TRAIN ISOLATION FOREST (BENIGN ONLY)")
        logger.info("=" * 80)
        
        benign_mask = (y_train == 0)
        X_train_benign = X_train_scaled[benign_mask]
        
        logger.info(f"   Benign (USED): {len(X_train_benign):,}")
        logger.info(f"   Attacks (EXCLUDED): {len(X_train_scaled) - len(X_train_benign):,}")
        
        self.anomaly_detector.train(X_train_benign)
        logger.info("   ✅ Isolation Forest trained")
        
        # STEP 5: Generate anomaly scores
        logger.info("\n" + "=" * 80)
        logger.info("STEP 5️⃣: GENERATE ANOMALY SCORES")
        logger.info("=" * 80)
        
        anomaly_train = self.anomaly_detector.anomaly_score(X_train_scaled)
        anomaly_val = self.anomaly_detector.anomaly_score(X_val_scaled)
        anomaly_test = self.anomaly_detector.anomaly_score(X_test_scaled)
        
        X_train_aug = np.hstack([X_train_scaled, anomaly_train.reshape(-1, 1)])
        X_val_aug = np.hstack([X_val_scaled, anomaly_val.reshape(-1, 1)])
        X_test_aug = np.hstack([X_test_scaled, anomaly_test.reshape(-1, 1)])
        
        del X_train_scaled, X_val_scaled, X_test_scaled
        del anomaly_train, anomaly_val, anomaly_test
        gc.collect()
        
        logger.info("   ✅ Features augmented")
        
        # STEP 6: Train XGBoost
        logger.info("\n" + "=" * 80)
        logger.info("STEP 6️⃣: TRAIN XGBOOST (FULL DATASET)")
        logger.info("=" * 80)
        
        self.attack_classifier.train(X_train_aug, y_train)
        logger.info("   ✅ XGBoost trained")
        
        # STEP 7: Evaluate
        logger.info("\n" + "=" * 80)
        logger.info("STEP 7️⃣: EVALUATE ON TEST SET")
        logger.info("=" * 80)
        
        y_pred = self.attack_classifier.predict(X_test_aug)
        
        accuracy = accuracy_score(y_test, y_pred)
        precision = precision_score(y_test, y_pred, average='weighted', zero_division=0)
        recall = recall_score(y_test, y_pred, average='weighted', zero_division=0)
        f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)
        
        logger.info(f"\n📊 METRICS:")
        logger.info(f"   Accuracy:  {accuracy:.4f}")
        logger.info(f"   Precision: {precision:.4f}")
        logger.info(f"   Recall:    {recall:.4f}")
        logger.info(f"   F1-Score:  {f1:.4f}")
        
        # STEP 8: Save models
        logger.info("\n" + "=" * 80)
        logger.info("STEP 8️⃣: SAVE MODELS")
        logger.info("=" * 80)
        
        with open(self.output_dir / 'isolation_forest.pkl', 'wb') as f:
            pickle.dump(self.anomaly_detector, f)
        with open(self.output_dir / 'xgboost_classifier.pkl', 'wb') as f:
            pickle.dump(self.attack_classifier, f)
        with open(self.output_dir / 'scaler.pkl', 'wb') as f:
            pickle.dump(self.scaler, f)
        
        logger.info(f"   ✅ Models saved to {self.output_dir}")
        
        # Save summary
        summary = {
            'timestamp': datetime.now().isoformat(),
            'total_samples': self.total_rows,
            'benign_samples': int(self.benign_count),
            'attack_samples': int(self.attack_count),
            'train_samples': len(X_train),
            'val_samples': len(X_val),
            'test_samples': len(X_test),
            'features': X_train_aug.shape[1],
            'metrics': {
                'accuracy': float(accuracy),
                'precision': float(precision),
                'recall': float(recall),
                'f1_score': float(f1)
            }
        }
        
        with open(self.output_dir / 'training_summary.json', 'w') as f:
            json.dump(summary, f, indent=2)
        
        logger.info(f"\n✅ ✅ ✅ TRAINING COMPLETE! ✅ ✅ ✅")
        logger.info(f"   Summary: {self.output_dir / 'training_summary.json'}")
        logger.info("\n" + "=" * 80)


if __name__ == '__main__':
    pipeline = LightweightMLTrainingPipeline(
        dataset_dir='MachineLearningCVE',
        output_dir='training_models'
    )
    pipeline.run_training()
