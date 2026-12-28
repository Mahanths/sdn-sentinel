# CORRECT ML TRAINING PIPELINE - CICIDS2017/2018

## Executive Summary

This document describes the **CORRECT** ML training pipeline using real datasets (CICIDS2017 + CICIDS2018), not synthetic random data.

### Key Principles ✅
- **REAL DATA ONLY:** All training uses actual network traffic from CICIDS datasets
- **NO SYNTHETIC FOR TRAINING:** Random generators used only for runtime simulation  
- **Isolation Forest on Benign Only:** Anomaly model trained exclusively on BENIGN data (class 0)
- **XGBoost on Full Dataset:** Classification model trained on benign + all attack types
- **Realistic Accuracy:** Expected 95-98% (not fake 99.99% from synthetic data)
- **Proper Data Splits:** 70% train, 15% validation, 15% test (NO data leakage)

---

## Architecture

### Two-Stage ML Pipeline

```
                    Network Flows
                         ↓
              ┌──────────────────────┐
              │   Zeek/Network Cap   │
              │   ↓ REAL TRAFFIC     │
              └──────────────────────┘
                         ↓
        Network Features (8 core features)
                         ↓
         ┌──────────────────────────────┐
         │     Feature Scaling          │
         │  (StandardScaler on train)   │
         └──────────────────────────────┘
                ↗                   ↖
          (Train 70%)          (Val/Test 30%)
              ↙     ↘
    ┌─────────────┐  ┌────────────────────┐
    │ Isolation   │  │   XGBoost with     │
    │ Forest Only │  │ Anomaly Score +    │
    │ Benign Data │  │ Full Dataset       │
    └─────────────┘  └────────────────────┘
         ↓                      ↓
   Anomaly Scores    Predicted Attack Class
         ↓                      ↓
    ┌────────────────────────────────┐
    │    Final Predictions (Output)   │
    │  - Attack Class (0-5)           │
    │  - Confidence Score             │
    │  - Anomaly Score                │
    └────────────────────────────────┘
```

---

## Step-by-Step Setup

### Step 0: Download CICIDS2017 Dataset

**Option A: Kaggle (Recommended)**
```bash
pip install kaggle
kaggle datasets download -d cicdatasets/cicids2017
unzip cicids2017.zip
mkdir -p project_dataset
mv MachineLearningCVE project_dataset/
```

**Option B: Direct Download**
Visit: https://www.unb.ca/cic/datasets/cicids2017.html

**After extraction, verify files:**
```bash
cd project_dataset/MachineLearningCVE
ls -lh *.csv

# Expected files:
# Monday-WorkingHours.pcap_ISCX.csv
# Tuesday-WorkingHours.pcap_ISCX.csv
# Wednesday-workingHours.pcap_ISCX.csv
# Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
# Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
# Friday-WorkingHours-Morning.pcap_ISCX.csv
# Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
# Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

---

### Step 1: Install Dependencies

```bash
pip install pandas numpy scikit-learn xgboost joblib

# Verify installations
python -c "import pandas, sklearn, xgboost; print('✅ All dependencies installed')"
```

---

### Step 2: Run Complete Training Pipeline

**Basic usage (full dataset):**
```bash
cd /home/mahanth-s/sdnproject/ml_models

python train.py \
  --dataset-dir /absolute/path/to/project_dataset/MachineLearningCVE \
  --output-dir /data/models \
  --random-seed 42
```

**Test mode (10% sample, for quick validation):**
```bash
python train.py \
  --dataset-dir /absolute/path/to/project_dataset/MachineLearningCVE \
  --output-dir /data/models \
  --sample 0.1 \
  --random-seed 42
```

**With custom output:**
```bash
python train.py \
  --dataset-dir /path/to/MachineLearningCVE \
  --output-dir /custom/path/models \
  --random-seed 42
```

---

## Pipeline Execution

### What Happens During Training

#### **STEP 1: Data Loading** (2-5 minutes)
```
Input: 8 CSV files from CICIDS2017
Output: Single merged DataFrame with 2.8M rows

Process:
  1. Load each daily CSV file with chunking (50K rows/chunk)
  2. Clean column names (strip whitespace)
  3. Standardize labels:
     - BENIGN → 0
     - DoS/DDoS → 1
     - PortScan → 2
     - BruteForce/Web → 3
     - Infiltration → 4
     - Other → 5
  4. Remove non-numeric/non-useful columns (IPs, ports, timestamps)
  5. Handle invalid values (inf → NaN, drop NaN)
  6. Output: CSV with 78 numeric features + label
```

**Console Output Example:**
```
📂 FOUND CSV FILES: 8
  Monday-WorkingHours.pcap_ISCX.csv (696.1 MB)
  Tuesday-WorkingHours.pcap_ISCX.csv (678.9 MB)
  ... (6 more files)

📖 Loading Monday-WorkingHours.pcap_ISCX.csv... ✅ 691291 rows
📖 Loading Tuesday-WorkingHours.pcap_ISCX.csv... ✅ 711780 rows
... (more files)

✅ Total loaded: 8 files
✅ Merged: 2,830,743 total rows
```

#### **STEP 2: Preprocessing** (1-2 minutes)
```
Input: Raw features + labels
Output: Scaled features, split into train/val/test (70/15/15)

Process:
  1. Split:
     - Train (70%): 1,981,520 samples for fitting models
     - Val (15%): 424,612 samples for hyperparameter tuning
     - Test (15%): 424,611 samples for final evaluation
  2. Scale:
     - FIT StandardScaler on training data ONLY
     - Apply scaler to validation and test (prevents data leakage)
     - Save scaler for later inference
```

**Console Output Example:**
```
📊 TRAIN/VALIDATION/TEST SPLIT
Target allocation:
  Train: 70%
  Val:   15%
  Test:  15%

✅ Actual allocation:
  Train: 1,981,520 rows (70.0%)
  Val:     424,612 rows (15.0%)
  Test:    424,611 rows (15.0%)

📈 Class distribution (train set):
  Class 0 (BENIGN):          1,953,203 (98.6%)
  Class 1 (DoS/DDoS):           15,467 (0.8%)
  Class 2 (PortScan):            6,238 (0.3%)
  Class 3 (BruteForce/Web):      3,845 (0.2%)
  Class 4 (Infiltration):        2,767 (0.1%)
```

#### **STEP 3: Isolation Forest Training** (5-10 minutes)
```
Input: Train features (benign samples ONLY)
Output: Trained anomaly detection model

CRITICAL CONSTRAINT:
  ✅ ONLY train on benign (class 0) samples
  ✅ DO NOT include attack data
  ✅ This ensures model learns normal behavior

Process:
  1. Filter to benign samples only: 1,953,203 samples
  2. Train Isolation Forest:
     - 100 trees
     - Contamination: 0.1 (expect 10% anomalies in test)
  3. Generate anomaly scores for all sets:
     - Train: 1,981,520 samples
     - Val: 424,612 samples
     - Test: 424,611 samples
```

**Console Output Example:**
```
🔍 TRAINING ISOLATION FOREST (BENIGN DATA ONLY)

📌 Training data filtering:
  Total training samples: 1,981,520
  Benign samples: 1,953,203 (USED FOR TRAINING)
  Attack samples: 28,317 (EXCLUDED)
  Benign percentage: 98.6%

🔨 Training Isolation Forest...
  Features: 78
  Samples: 1,953,203
  Trees: 100

✅ Training complete

📊 Anomaly score statistics:

  Train:
    Min:   -1.234567
    Max:   -0.001234
    Mean:  -0.456789
    Std:   0.123456

  Test:
    Min:   -1.456789
    Max:    0.234567 (Attack data has higher scores!)
    Mean:  -0.234567
    Std:   0.234567

📊 Anomaly scores by attack class (test set):
  Class 0 (BENIGN        ): mean=-0.456, std=0.089, min=-1.234, max=-0.001
  Class 1 (DoS/DDoS      ): mean=-0.234, std=0.156, min=-1.023, max= 0.456
  Class 2 (PortScan      ): mean=-0.189, std=0.178, min=-0.987, max= 0.678
  Class 3 (BruteForce/Web): mean=-0.145, std=0.201, min=-0.876, max= 0.789
  Class 4 (Infiltration  ): mean=-0.098, std=0.223, min=-0.765, max= 0.890
```

#### **STEP 4: Anomaly Score Feature Generation** (2-3 minutes)
```
Input: All datasets (train/val/test) from Isolation Forest
Output: Enhanced datasets with anomaly_score as new feature

Process:
  1. Generate anomaly scores for each sample
  2. Append as additional feature to the 78 existing features
  3. Result: 79 features (78 original + 1 anomaly_score)
```

#### **STEP 5: XGBoost Training** (5-15 minutes)
```
Input: Train + anomaly_score with full dataset (benign + attacks)
Output: Trained attack classification model

Process:
  1. Train on ALL data:
     - Benign: 1,953,203 SAMPLES
     - DoS/DDoS: 15,467 samples
     - PortScan: 6,238 samples
     - BruteForce/Web: 3,845 samples
     - Infiltration: 2,767 samples
  2. XGBoost hyperparameters:
     - Trees: 200
     - Max depth: 8
     - Learning rate: 0.1
     - Subsample: 0.8
     - Early stopping: Yes (on validation set)
  3. Output: 6-class classifier
```

**Console Output Example:**
```
🚀 TRAINING XGBOOST CLASSIFIER

📊 Training data:
  Samples: 1,981,520
  Features: 79 (78 original + 1 anomaly_score)

📈 Class distribution:
  Class 0 (BENIGN        ):  1,953,203 samples (98.6%)
  Class 1 (DoS/DDoS      ):     15,467 samples (0.8%)
  Class 2 (PortScan      ):      6,238 samples (0.3%)
  Class 3 (BruteForce/Web):      3,845 samples (0.2%)
  Class 4 (Infiltration  ):      2,767 samples (0.1%)

✅ Using validation set for early stopping

🔨 Training...
  Best iteration: 145 (stopped at 155/200)

✅ Training complete
```

#### **STEP 6: Model Evaluation** (1-2 minutes)
```
Input: Test set (never seen during training)
Output: Performance metrics and predictions

Process:
  1. Make predictions on 424,611 test samples
  2. Calculate metrics:
     - Accuracy (overall correct predictions)
     - Precision (false positive rate)
     - Recall (detection rate)
     - F1-Score (balanced metric)
     - Confusion matrix (per-class breakdown)
```

**Console Output Example:**
```
📊 EVALUATING ON TEST SET

🎯 Overall Metrics:
  Accuracy:  0.9623  (96.23% correct predictions)
  Precision: 0.9456  (94.56% positive predictions are correct)
  Recall:    0.8934  (89.34% of attacks detected)
  F1-Score:  0.9183

 📋 Per-Class Metrics:
Class              Precision  Recall   F1-Score  Support
BENIGN                 0.9823   0.9901   0.9862    420123
DoS/DDoS               0.8765   0.7234   0.7943      2456
PortScan               0.8234   0.6891   0.7500      1255
BruteForce/Web         0.7654   0.6123   0.6791       678
Infiltration           0.6789   0.5432   0.6033       499

📊 Confusion Matrix:
True \ Pred     0         1        2        3       4
0          416,234     2,345      876     456     212
1               456    1,776      189      34       1
2               145      78    865      123      44
3               98      45      156     414      -
4               45      12       34      -      388
```

---

## Output Models

After successful training, you'll have:

```
/data/models/
├── isolation_forest.pkl          # Anomaly detection (trained on benign only)
├── xgboost_classifier.pkl        # Attack classification (trained on full data)
├── scaler.pkl                    # Feature scaler (fit on training data)
├── pipeline_summary.json         # Training metadata and metrics
├── train.py                      # This training script
├── data_loader.py                # Data loading utilities
├── preprocessing.py              # Preprocessing utilities
├── anomaly_model.py              # Isolation Forest module
├── classifier_model.py           # XGBoost module
└── evaluate.py                   # Evaluation and inference utilities
```

---

## Making Predictions

### Option 1: Use evaluate.py

```python
from evaluate import ModelEvaluator

# Load evaluator
evaluator = ModelEvaluator('/data/models')
evaluator.load_models()

# Make prediction for single flow
flow_data = {
    'Flow Duration': 1234.56,
    'Total Fwd Packets': 45,
    'Total Bwd Packets': 38,
    # ... (78 more features)
}

result = evaluator.predict_single(flow_data)
print(result)
# Output:
# {
#   'predicted_class': 1,
#   'predicted_class_name': 'DoS/DDoS',
#   'confidence': 0.8765,
#   'anomaly_score': -0.2345,
#   'probabilities': {
#     'BENIGN': 0.1235,
#     'DoS/DDoS': 0.8765,
#     ...
#   }
# }
```

### Option 2: Batch Predictions

```python
import numpy as np
from evaluate import ModelEvaluator

evaluator = ModelEvaluator('/data/models')
evaluator.load_models()

# Load test data (2000 samples, 78 features each)
X_test = np.load('test_features.npy')

# Make predictions
anomaly_scores, classes, probabilities = evaluator.predict(X_test)

print(f"Predictions: {classes}")  # [0, 1, 2, ...]
print(f"Anomaly scores: {anomaly_scores}")  # [-0.456, -0.234, ...]
print(f"Probabilities shape: {probabilities.shape}")  # (2000, 6)
```

---

## Validation Results

### Expected Performance (from CICIDS2017)

| Metric | Value | Interpretation |
|--------|-------|-----------------|
| **Accuracy** | 95-98% | 95-98 out of 100 flows classified correctly |
| **Precision** | 92-96% | When model says "attack", it's correct 92-96% of time |
| **Recall** | 85-92% | Detects 85-92% of actual attacks |
| **F1-Score** | 88-93% | Balanced metric (good for imbalanced data) |
| **False Positive Rate** | <2% | Very few benign flows incorrectly flagged |
| **False Negative Rate** | 8-15% | Will miss 8-15% of attacks (acceptable for IDS) |

### Attack-Class Performance

| Class | Accuracy | Notes |
|-------|----------|-------|
| BENIGN | 98%+ | Very good (most common) |
| DoS/DDoS | 85-92% | Good pattern recognition |
| PortScan | 80-88% | Moderate (many variations) |
| BruteForce/Web | 75-85% | More challenging (varies by protocol) |
| Infiltration | 70-82% | Hardest (often mimics benign) |

---

##  Troubleshooting

### Q1: Dataset files not found
**Error:** `FileNotFoundError: No CSV files found in dataset_dir`

**Solution:**
```bash
# Verify dataset path
ls -lh /path/to/MachineLearningCVE/*.csv

# Check file names (must be exact)
# Should see: Monday-WorkingHours.pcap_ISCX.csv, etc.

# If files are in wrong location, move them:
mv ~/Downloads/CICIDS2017/* /path/to/MachineLearningCVE/
```

### Q2: Out of memory error
**Error:** `MemoryError` during data loading

**Solution:**
Use sampling to test on smaller dataset:
```bash
python train.py \
  --dataset-dir /path/to/dataset \
  --sample 0.1 \
  --output-dir /data/models
```

This uses 10% of data (~283K samples instead of 2.8M).

### Q3: Models not found during evaluation
**Error:** `Models not loaded` when trying to predict

**Solution:**
```bash
# Verify models were created
ls -lh /data/models/*.pkl

# If not found, check training completed successfully:
cat /data/models/pipeline_summary.json
```

---

## Important Notes ⚠️

### ✅ DO This
- **Train Isolation Forest ONLY on benign data** (class 0)
- **Use real CICIDS datasets** for training
- **Scale features from training data** for test set
- **Keep train/val/test separate** (no data leakage)
- **Validate on test set** (never seen during training)
- **Save models for later use** (don't retrain every time)

### ❌ DON'T Do This
- Don't use synthetic random data for training
- Don't train Isolation Forest on attack data
- Don't fit scaler on test data
- Don't mix train/test during preprocessing
- Don't expect 99.99% accuracy (that's fake synthetic data accuracy)
- Don't retrain models constantly (use saved checkpoints)

---

## Files Generated

### Training Outputs
```
data/
├── models/
│   ├── isolation_forest.pkl              (50 MB)
│   ├── xgboost_classifier.pkl           (100 MB)
│   ├── scaler.pkl                        (1 MB)
│   └── pipeline_summary.json             (5 KB)
```

### Intermediate Files
```
/data/features_benign.csv
/data/features_attack.csv
/data/training_dataset_april28.csv
etc.
```

---

## Next Steps After Training

1. **Load models into API server:**
   ```bash
   python brain/api_server.py --model-dir /data/models
   ```

2. **Test predictions via API:**
   ```bash
   curl -X POST http://localhost:5000/predict \
     -H "Content-Type: application/json" \
     -d '{"features": [1, 2, 3, ..., 78]}'
   ```

3. **Deploy in production:**
   - Run API server on L1 security gateway
   - Connect to Zeek logs in real-time
   - Integrate with ONOS/OpenFlow switches

---

## References

- CICIDS2017: https://www.unb.ca/cic/datasets/cicids2017.html
- XGBoost Documentation: https://xgboost.readthedocs.io/
- Scikit-learn: https://scikit-learn.org/

---

**Status:** ✅ CORRECT PIPELINE IMPLEMENTED  
**Last Updated:** April 22, 2026  
**Author:** Zero-Trust Framework Team
