# ML Module API Reference

Complete documentation for the 6-module ML training pipeline.

---

## Module 1: data_loader.py

### Purpose
Load CICIDS2017/2018 CSV files, clean them, and merge into single dataset.

### Class: CICIDSDataLoader

```python
from data_loader import CICIDSDataLoader

loader = CICIDSDataLoader(dataset_dir='/path/to/MachineLearningCVE')
```

#### Methods

##### `__init__(dataset_dir)`
Initialize loader with dataset directory.

**Parameters:**
- `dataset_dir` (str): Path to folder containing CICIDS CSV files

**Example:**
```python
loader = CICIDSDataLoader('/home/user/CICIDS2017/MachineLearningCVE')
```

---

##### `list_csv_files()`
List all CSV files in dataset directory.

**Returns:**
- `list[str]`: List of absolute file paths

**Example:**
```python
files = loader.list_csv_files()
# Output: ['/path/Monday-WorkingHours.pcap_ISCX.csv', ...]
print(f"Found {len(files)} files")
```

---

##### `load_csv_file(filepath, chunksize=50000)`
Load single CSV file with memory-efficient chunking.

**Parameters:**
- `filepath` (str): Path to CSV file
- `chunksize` (int, default=50000): Rows per chunk for memory efficiency

**Returns:**
- `pd.DataFrame`: Loaded data

**Example:**
```python
df = loader.load_csv_file('/path/Monday-WorkingHours.pcap_ISCX.csv')
print(f"Loaded {len(df)} rows")
```

---

##### `clean_column_names(df)`
Standardize column names (strip whitespace, lowercase).

**Parameters:**
- `df` (pd.DataFrame): Input dataframe

**Returns:**
- `pd.DataFrame`: DataFrame with cleaned column names

**Example:**
```python
df = loader.clean_column_names(df)
# ' Flow Duration ' → 'flow_duration'
# 'Total Fwd Packets ' → 'total_fwd_packets'
```

---

##### `standardize_labels(df)`
Map attack labels to standardized 6 classes.

**Label Mapping:**
| Original Label | Class | Value |
|---|---|---|
| BENIGN | BENIGN | 0 |
| DoS Hulk, DoS Slowhttptest, DoS Slowloris, DoS GoldenEye | DoS/DDoS | 1 |
| PortScan | PortScan | 2 |
| FTP-Patator, SSH-Patator, Infiltration, Web Attack | Brute Force/Web | 3 |
| Infiltration, Botnet | Infiltration | 4 |
| All others | Other | 5 |

**Parameters:**
- `df` (pd.DataFrame): Input dataframe with `Label` column

**Returns:**
- `pd.DataFrame`: DataFrame with new `label` column (0-5)

**Example:**
```python
df = loader.standardize_labels(df)
print(df['label'].value_counts())
# 0    1953203
# 1      15467
# 2       6238
# ...
```

---

##### `remove_non_numeric_features(df)`
Keep only numeric features (drop IPs, ports, timestamps, strings).

**Parameters:**
- `df` (pd.DataFrame): Input dataframe

**Returns:**
- `pd.DataFrame`: DataFrame with only numeric columns + label

**Example:**
```python
df = loader.remove_non_numeric_features(df)
print(f"Features: {df.shape[1]}")  # ~78 numeric + label
```

---

##### `handle_invalid_values(df)`
Replace inf with NaN, drop rows with NaN.

**Parameters:**
- `df` (pd.DataFrame): Input dataframe

**Returns:**
- `pd.DataFrame`: Cleaned dataframe

**Example:**
```python
df_clean = loader.handle_invalid_values(df)
print(f"Rows after cleaning: {len(df_clean)}")
```

---

##### `load_and_merge(sample_fraction=None)`
Complete pipeline: Load all files, clean, standardize, merge.

**Parameters:**
- `sample_fraction` (float, optional): Fraction of data to use (e.g., 0.1 for 10%)

**Returns:**
- `pd.DataFrame`: Merged, cleaned dataset ready for preprocessing

**Example:**
```python
# Full dataset (2.8M rows)
df = loader.load_and_merge()

# Or 10% sample for testing (280K rows)
df_sample = loader.load_and_merge(sample_fraction=0.1)
```

---

##### `save_processed_data(output_path)`
Save cleaned/merged data to CSV.

**Parameters:**
- `output_path` (str): Path where to save CSV

**Returns:**
- None (saves to disk)

**Example:**
```python
loader.save_processed_data('/data/cicids_merged.csv')
```

---

## Module 2: preprocessing.py

### Purpose
Split data into train/val/test and scale features without data leakage.

### Class: DataPreprocessor

```python
from preprocessing import DataPreprocessor

preprocessor = DataPreprocessor(data_path='/data/cicids_merged.csv')
```

#### Methods

##### `__init__(data_path, random_state=42)`
Initialize preprocessor with data file.

**Parameters:**
- `data_path` (str): Path to merged CSV (output from data_loader)
- `random_state` (int): Random seed for reproducibility

**Example:**
```python
preprocessor = DataPreprocessor(
    data_path='/data/cicids_merged.csv',
    random_state=42
)
```

---

##### `train_test_split(X, y, train_size=0.7, val_size=0.15, test_size=0.15)`
Split data into train/validation/test with stratification.

**Parameters:**
- `X` (np.ndarray): Feature matrix
- `y` (np.ndarray): Labels
- `train_size` (float): Fraction for training (default 0.7)
- `val_size` (float): Fraction for validation (default 0.15)
- `test_size` (float): Fraction for testing (default 0.15)

**Returns:**
- `tuple`: (X_train, X_val, X_test, y_train, y_val, y_test)

**Example:**
```python
X_train, X_val, X_test, y_train, y_val, y_test = \
    preprocessor.train_test_split(X, y)

print(f"Train: {X_train.shape[0]} samples")
print(f"Val:   {X_val.shape[0]} samples")
print(f"Test:  {X_test.shape[0]} samples")
```

---

##### `scale_features(X_train, X_val, X_test)`
Scale features using StandardScaler fit ONLY on training data.

**CRITICAL:** Scaler is fit ONLY on X_train to prevent data leakage from validation/test statistics.

**Parameters:**
- `X_train` (np.ndarray): Training features
- `X_val` (np.ndarray): Validation features
- `X_test` (np.ndarray): Test features

**Returns:**
- `tuple`: (X_train_scaled, X_val_scaled, X_test_scaled)

**Example:**
```python
X_train_sc, X_val_sc, X_test_sc = \
    preprocessor.scale_features(X_train, X_val, X_test)

print(f"Train mean: {X_train_sc.mean()}")  # ≈ 0
print(f"Train std:  {X_train_sc.std()}")   # ≈ 1
```

---

##### `save_scaler(output_path)`
Save StandardScaler for later use (e.g., inference on new data).

**Parameters:**
- `output_path` (str): Path to save scaler

**Returns:**
- None (saves to disk)

**Example:**
```python
preprocessor.save_scaler('/data/models/scaler.pkl')
```

---

##### `load_and_preprocess(data_path, sample_fraction=None, verbose=True)`
Static method: Complete pipeline from CSV to scaled splits.

**Parameters:**
- `data_path` (str): Path to merged CSV
- `sample_fraction` (float, optional): Use fraction of data
- `verbose` (bool): Print progress messages

**Returns:**
- `dict`: Contains X_train, X_val, X_test, y_train, y_val, y_test, preprocessor

**Example:**
```python
result = DataPreprocessor.load_and_preprocess(
    data_path='/data/cicids_merged.csv',
    sample_fraction=0.1,  # Use 10% for testing
    verbose=True
)

X_train_scaled = result['X_train']
y_train = result['y_train']
preprocessor = result['preprocessor']
```

---

## Module 3: anomaly_model.py

### Purpose
Train Isolation Forest on benign data ONLY to detect anomalies.

### Class: AnomalyDetectionModel

```python
from anomaly_model import AnomalyDetectionModel

model = AnomalyDetectionModel(contamination=0.1, random_state=42)
```

#### Methods

##### `__init__(contamination=0.1, random_state=42, n_estimators=100)`
Initialize Isolation Forest model.

**Parameters:**
- `contamination` (float): Expected fraction of anomalies (default 0.1)
- `random_state` (int): Random seed for reproducibility
- `n_estimators` (int): Number of trees (default 100)

**Example:**
```python
anomaly_model = AnomalyDetectionModel(
    contamination=0.1,
    random_state=42,
    n_estimators=100
)
```

---

##### `train_on_benign_only(X_train, y_train)`
Train Isolation Forest ONLY on benign samples (class 0).

**CRITICAL CONSTRAINT:** Does NOT train on attack data (classes 1-5).

**Parameters:**
- `X_train` (np.ndarray): Training features
- `y_train` (np.ndarray): Training labels (0-5)

**Returns:**
- None (trains in-place)

**Example:**
```python
anomaly_model.train_on_benign_only(X_train_scaled, y_train)

# Internally:
# benign_mask = (y_train == 0)
# X_benign = X_train[benign_mask]  # Only benign
# self.model.fit(X_benign)  # Train ONLY on benign
```

---

##### `get_anomaly_scores(X)`
Generate anomaly scores for samples (-1 to 0 range).

**Parameters:**
- `X` (np.ndarray): Feature matrix

**Returns:**
- `np.ndarray`: Anomaly scores (1D array)
  - Closer to -1: Normal
  - Closer to 0: Anomaly
  - Positive: Strong anomaly

**Example:**
```python
scores = anomaly_model.get_anomaly_scores(X_test_scaled)

print(f"Benign scores (mean):  {scores[y_test == 0].mean()}")  # ~ -0.45
print(f"Attack scores (mean):  {scores[y_test > 0].mean()}")   # ~ -0.15 (higher)
```

---

##### `get_anomaly_predictions(X)`
Generate binary anomaly predictions (-1 for normal, 1 for anomaly).

**Parameters:**
- `X` (np.ndarray): Feature matrix

**Returns:**
- `np.ndarray`: Predictions (1D array, values: -1 or 1)

**Example:**
```python
preds = anomaly_model.get_anomaly_predictions(X_test_scaled)

anomalies = preds == 1
normal = preds == -1

print(f"Flagged as anomalies: {anomalies.sum()}")
print(f"Flagged as normal: {normal.sum()}")
```

---

##### `generate_scores_for_training(X_train, y_train, X_val, y_val, X_test, y_test)`
Create anomaly scores and augment datasets for XGBoost training.

**Parameters:**
- `X_train`, `X_val`, `X_test` (np.ndarray): Feature matrices
- `y_train`, `y_val`, `y_test` (np.ndarray): Labels

**Returns:**
- `dict`: Contains augmented datasets:
  - `X_train_augmented`: Features + anomaly_score column
  - `X_val_augmented`: Features + anomaly_score column
  - `X_test_augmented`: Features + anomaly_score column
  - `anomaly_feature_name`: Name of new feature ('anomaly_score')

**Example:**
```python
result = anomaly_model.generate_scores_for_training(
    X_train_scaled, y_train,
    X_val_scaled, y_val,
    X_test_scaled, y_test
)

print(f"Original features: {X_train_scaled.shape[1]}")  # 78
print(f"Augmented features: {result['X_train_augmented'].shape[1]}")  # 79
```

---

##### `save_model(output_path)`
Serialize Isolation Forest model to disk.

**Parameters:**
- `output_path` (str): Path to save model

**Returns:**
- None (saves to disk)

**Example:**
```python
anomaly_model.save_model('/data/models/isolation_forest.pkl')
```

---

##### `load_model(input_path)` (static method)
Load Isolation Forest model from disk.

**Parameters:**
- `input_path` (str): Path to saved model

**Returns:**
- `AnomalyDetectionModel`: Loaded model

**Example:**
```python
loaded_model = AnomalyDetectionModel.load_model(
    '/data/models/isolation_forest.pkl'
)

scores = loaded_model.get_anomaly_scores(X_new)
```

---

## Module 4: classifier_model.py

### Purpose
Train XGBoost on full dataset (benign + attacks) for attack classification.

### Class: ClassificationModel

```python
from classifier_model import ClassificationModel

classifier = ClassificationModel(
    max_depth=8,
    learning_rate=0.1,
    n_estimators=200,
    random_state=42
)
```

#### Methods

##### `__init__(max_depth=8, learning_rate=0.1, n_estimators=200, random_state=42)`
Initialize XGBoost classifier.

**Parameters:**
- `max_depth` (int): Tree depth (default 8)
- `learning_rate` (float): Learning rate (default 0.1)
- `n_estimators` (int): Boosting rounds (default 200)
- `random_state` (int): Random seed

**Example:**
```python
classifier = ClassificationModel(
    max_depth=8,
    learning_rate=0.1,
    n_estimators=200,
    random_state=42
)
```

---

##### `train(X_train, y_train, X_val=None, y_val=None, verbose=True)`
Train XGBoost on FULL dataset (benign + all attacks).

**Parameters:**
- `X_train` (np.ndarray): Training features (with anomaly_score)
- `y_train` (np.ndarray): Training labels (0-5)
- `X_val` (np.ndarray, optional): Validation features
- `y_val` (np.ndarray, optional): Validation labels
- `verbose` (bool): Print progress

**Returns:**
- None (trains in-place)

**Example:**
```python
classifier.train(
    X_train_augmented, y_train,
    X_val=X_val_augmented, y_val=y_val,
    verbose=True
)

# Internally uses early stopping on validation set
```

---

##### `predict(X)`
Make class predictions.

**Parameters:**
- `X` (np.ndarray): Features

**Returns:**
- `np.ndarray`: Predicted classes (0-5)

**Example:**
```python
predictions = classifier.predict(X_test_augmented)

print(f"Predicted classes: {numpy.unique(predictions)}")
print(f"Distribution: {numpy.bincount(predictions)}")
```

---

##### `predict_proba(X)`
Get prediction probabilities for all 6 classes.

**Parameters:**
- `X` (np.ndarray): Features

**Returns:**
- `np.ndarray`: Probabilities (shape: N × 6)

**Example:**
```python
proba = classifier.predict_proba(X_test_augmented)

# Get confidence for top prediction
max_confidence = proba.max(axis=1)
print(f"Mean confidence: {max_confidence.mean()}")  # 0.88-0.95
```

---

##### `evaluate(X_test, y_test, dataset_name="Test")`
Full evaluation on test set (accuracy, precision, recall, confusion matrix).

**Parameters:**
- `X_test` (np.ndarray): Test features
- `y_test` (np.ndarray): Test labels
- `dataset_name` (str): Name for output messages

**Returns:**
- `dict`: Metrics including accuracy, precision_per_class, recall_per_class, etc.

**Example:**
```python
metrics = classifier.evaluate(X_test_augmented, y_test)

print(f"Accuracy: {metrics['accuracy']:.4f}")
print(f"Precision: {metrics['precision_per_class']}")
print(f"Recall: {metrics['recall_per_class']}")
```

---

##### `save_model(output_path)`
Serialize XGBoost model to disk.

**Parameters:**
- `output_path` (str): Path to save model

**Returns:**
- None (saves to disk)

**Example:**
```python
classifier.save_model('/data/models/xgboost_classifier.pkl')
```

---

##### `load_model(input_path)` (static method)
Load XGBoost model from disk.

**Parameters:**
- `input_path` (str): Path to saved model

**Returns:**
- `ClassificationModel`: Loaded model

**Example:**
```python
loaded_classifier = ClassificationModel.load_model(
    '/data/models/xgboost_classifier.pkl'
)

predictions = loaded_classifier.predict(X_new)
```

---

##### `get_feature_importance()`
Extract feature importance from trained XGBoost.

**Returns:**
- `dict`: Maps feature names to importance scores

**Example:**
```python
importance = classifier.get_feature_importance()

# Top 10 features
top_features = sorted(importance.items(), key=lambda x: x[1], reverse=True)[:10]

for feature, score in top_features:
    print(f"{feature}: {score:.4f}")
```

---

## Module 5: train.py

### Purpose
Orchestrate complete 6-step training pipeline.

### Class: MLPipeline

```python
from train import MLPipeline

pipeline = MLPipeline(
    dataset_dir='/path/to/MachineLearningCVE',
    output_dir='/data/models'
)
```

#### Usage

##### Command Line
```bash
# Full dataset (2.8M samples)
python train.py \
  --dataset-dir /path/to/MachineLearningCVE \
  --output-dir /data/models \
  --random-seed 42

# 10% sample for testing (280K samples)
python train.py \
  --dataset-dir /path/to/MachineLearningCVE \
  --output-dir /data/models \
  --sample 0.1 \
  --random-seed 42
```

##### Arguments
- `--dataset-dir` (required): Path to CICIDS MachineLearningCVE directory
- `--output-dir` (default: /data/models): Output directory for models
- `--sample` (default: None): Fraction of data (0-1)
- `--random-seed` (default: 42): Random seed for reproducibility

---

#### Methods

##### `run_full_pipeline(sample_fraction=None)`
Execute complete 6-step training pipeline.

**Parameters:**
- `sample_fraction` (float, optional): Use fraction of data

**Returns:**
- `dict`: Summary with model paths and metrics

**Steps:**
1. Load data from CICIDS CSVs
2. Preprocess and split (70/15/15)
3. Train Isolation Forest (benign only)
4. Generate anomaly scores
5. Train XGBoost (full dataset)
6. Evaluate on test set

**Example:**
```python
pipeline = MLPipeline(
    dataset_dir='/path/to/MachineLearningCVE',
    output_dir='/data/models'
)

summary = pipeline.run_full_pipeline(sample_fraction=0.1)

print(summary['metrics']['test_accuracy'])
```

---

## Module 6: evaluate.py

### Purpose
Load trained models and make predictions on new data.

### Class: ModelEvaluator

```python
from evaluate import ModelEvaluator

evaluator = ModelEvaluator('/data/models')
evaluator.load_models()
```

#### Methods

##### `__init__(models_dir)`
Initialize evaluator with directory containing saved models.

**Parameters:**
- `models_dir` (str): Path containing isolation_forest.pkl, xgboost_classifier.pkl, scaler.pkl

**Example:**
```python
evaluator = ModelEvaluator('/data/models')
```

---

##### `load_models()`
Load all three models from disk.

**Parameters:**
- None

**Returns:**
- None (loads in-place)

**Example:**
```python
evaluator.load_models()
# Now ready to make predictions
```

---

##### `predict(X)`
Make predictions for multiple samples.

**Parameters:**
- `X` (np.ndarray): Feature matrix (N × 78 or N × 79)

**Returns:**
- `tuple`: (anomaly_scores, predicted_classes, probabilities)

**Example:**
```python
anomaly_scores, classes, proba = evaluator.predict(X_batch)

print(f"Classes: {classes}")        # [0, 1, 2, ...]
print(f"Anomaly scores: {anomaly_scores}")  # [-0.456, ...]
print(f"Probabilities shape: {proba.shape}")  # (N, 6)
```

---

##### `predict_single(flow_data)`
Make prediction for single network flow.

**Parameters:**
- `flow_data` (dict): Dictionary with 78 feature values

**Returns:**
- `dict`: Prediction result

**Result Dictionary:**
```python
{
    'predicted_class': 1,           # 0-5
    'predicted_class_name': 'DoS/DDoS',  # Human readable
    'confidence': 0.8765,           # Probability of predicted class
    'anomaly_score': -0.2345,       # Isolation Forest score
    'probabilities': {              # All class probabilities
        'BENIGN': 0.1235,
        'DoS/DDoS': 0.8765,
        'PortScan': 0.0000,
        'BruteForce/Web': 0.0000,
        'Infiltration': 0.0000,
        'Other': 0.0000
    }
}
```

**Example:**
```python
result = evaluator.predict_single({
    'flow_duration': 1234.56,
    'total_fwd_packets': 45,
    'total_bwd_packets': 38,
    # ... (75 more features)
})

print(f"Predicted: {result['predicted_class_name']}")
print(f"Confidence: {result['confidence']:.2%}")
print(f"Anomaly score: {result['anomaly_score']:.4f}")
```

---

##### `evaluate(X_test, y_test)`
Full evaluation on test set.

**Parameters:**
- `X_test` (np.ndarray): Test features
- `y_test` (np.ndarray): Test labels

**Returns:**
- `dict`: Metrics and scores

**Example:**
```python
metrics = evaluator.evaluate(X_test_augmented, y_test)

print(f"Accuracy: {metrics['accuracy']:.4f}")
print(f"Precision: {metrics['precision']:.4f}")
print(f"Recall: {metrics['recall']:.4f}")
print(f"F1-Score: {metrics['f1_score']:.4f}")
```

---

## Complete Example: End-to-End Usage

```python
#!/usr/bin/env python3
"""
Complete ML pipeline example
"""

from data_loader import CICIDSDataLoader
from preprocessing import DataPreprocessor
from anomaly_model import AnomalyDetectionModel
from classifier_model import ClassificationModel
from evaluate import ModelEvaluator

# STEP 1: Load and merge CICIDS datasets
print("=" * 60)
print("STEP 1: LOADING DATA")
print("=" * 60)

loader = CICIDSDataLoader('/path/to/MachineLearningCVE')
df = loader.load_and_merge(sample_fraction=0.1)  # 10% for testing
print(f"✅ Loaded {len(df)} samples")

# STEP 2: Preprocess and split
print("\n" + "=" * 60)
print("STEP 2: PREPROCESSING")
print("=" * 60)

preprocessor = DataPreprocessor()
X_train, X_val, X_test = preprocessor.train_test_split(
    df.drop(columns=['label']),
    df['label']
)
X_train_sc, X_val_sc, X_test_sc = preprocessor.scale_features(
    X_train, X_val, X_test
)
preprocessor.save_scaler('/data/models/scaler.pkl')
print(f"✅ Train: {X_train_sc.shape[0]}, Val: {X_val_sc.shape[0]}, Test: {X_test_sc.shape[0]}")

# STEP 3: Train Isolation Forest
print("\n" + "=" * 60)
print("STEP 3: TRAINING ISOLATION FOREST")
print("=" * 60)

anomaly_model = AnomalyDetectionModel()
anomaly_model.train_on_benign_only(X_train_sc, y_train)  # ONLY benign!
anomaly_model.save_model('/data/models/isolation_forest.pkl')
print("✅ Isolation Forest trained on benign data ONLY")

# STEP 4: Generate anomaly scores
print("\n" + "=" * 60)
print("STEP 4: GENERATING ANOMALY SCORES")
print("=" * 60)

result = anomaly_model.generate_scores_for_training(
    X_train_sc, y_train, X_val_sc, y_val, X_test_sc, y_test
)
X_train_aug = result['X_train_augmented']
X_val_aug = result['X_val_augmented']
X_test_aug = result['X_test_augmented']
print(f"✅ Augmented features from {X_train_sc.shape[1]} to {X_train_aug.shape[1]}")

# STEP 5: Train XGBoost
print("\n" + "=" * 60)
print("STEP 5: TRAINING XGBOOST")
print("=" * 60)

classifier = ClassificationModel(
    max_depth=8,
    learning_rate=0.1,
    n_estimators=200
)
classifier.train(X_train_aug, y_train, X_val_aug, y_val)
classifier.save_model('/data/models/xgboost_classifier.pkl')
print("✅ XGBoost trained on FULL dataset (benign + attacks)")

# STEP 6: Evaluate
print("\n" + "=" * 60)
print("STEP 6: EVALUATION")
print("=" * 60)

metrics = classifier.evaluate(X_test_aug, y_test)
print(f"✅ Accuracy: {metrics['accuracy']:.4f}")
print(f"✅ Precision: {metrics['precision']:.4f}")
print(f"✅ Recall: {metrics['recall']:.4f}")
print(f"✅ F1-Score: {metrics['f1_score']:.4f}")

# STEP 7: Test inference
print("\n" + "=" * 60)
print("STEP 7: INFERENCE TEST")
print("=" * 60)

evaluator = ModelEvaluator('/data/models')
evaluator.load_models()

# Make a prediction
result = evaluator.predict_single({
    # ... 78 features here
})
print(f"✅ Predicted: {result['predicted_class_name']} (confidence: {result['confidence']:.2%})")
```

---

**Status:** ✅ COMPLETE API REFERENCE  
**Last Updated:** April 22, 2026
