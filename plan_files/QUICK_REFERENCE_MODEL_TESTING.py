#!/usr/bin/env python3
"""
Quick Reference: V1 vs V2 Model Testing
Simple examples to load and use both models
"""

import pickle
import numpy as np
from pathlib import Path

# ============================================================
# EXAMPLE 1: Load V1 Model (8 Features)
# ============================================================

print("\n" + "="*70)
print("EXAMPLE 1: Load and Use V1 Model (8 Features)")
print("="*70)

try:
    # Load V1 models
    v1_dir = Path('zerotrust_framework/training_models')
    
    with open(v1_dir / 'scaler.pkl', 'rb') as f:
        scaler_v1 = pickle.load(f)
    
    with open(v1_dir / 'isolation_forest.pkl', 'rb') as f:
        iso_forest_v1 = pickle.load(f)
    
    with open(v1_dir / 'xgboost_classifier.pkl', 'rb') as f:
        xgb_v1 = pickle.load(f)
    
    print("✅ V1 models loaded successfully")
    
    # Example features (8 values)
    sample_v1 = np.array([60.5, 442, 158, 0.19, 0.43, 9.2, 16.8, 1.4])
    print(f"\nSample (8 features): {sample_v1}")
    
    # Predict
    sample_scaled = scaler_v1.transform([sample_v1])
    anomaly_score = -iso_forest_v1.score_samples(sample_scaled)[0]
    
    combined = np.column_stack([sample_scaled, [anomaly_score]])
    prediction = xgb_v1.predict(combined)[0]
    confidence = xgb_v1.predict_proba(combined)[0].max()
    
    print(f"\nV1 Prediction:")
    print(f"  Class: {prediction} ({'Benign' if prediction == 0 else 'Attack'})")
    print(f"  Confidence: {confidence:.4f}")
    print(f"  Anomaly Score: {anomaly_score:.4f}")

except Exception as e:
    print(f"❌ Error loading V1: {e}")


# ============================================================
# EXAMPLE 2: Load V2 Model (20 Features)
# ============================================================

print("\n" + "="*70)
print("EXAMPLE 2: Load and Use V2 Model (20 Features)")
print("="*70)

try:
    # Load V2 models
    v2_dir = Path('ml_training_v2/models_v2')
    
    with open(v2_dir / 'scaler_v2.pkl', 'rb') as f:
        scaler_v2 = pickle.load(f)
    
    with open(v2_dir / 'isolation_forest_v2.pkl', 'rb') as f:
        iso_forest_v2 = pickle.load(f)
    
    with open(v2_dir / 'xgboost_model_v2.pkl', 'rb') as f:
        xgb_v2 = pickle.load(f)
    
    print("✅ V2 models loaded successfully")
    
    # Example features (20 values)
    # First 8 are base features, 9-20 are engineered
    sample_v2 = np.array([
        60.5, 442, 158, 0.19, 0.43,         # 5 base features
        9.2, 16.8, 1.4,                      # 3 more base features
        0.021, 221, 79, 132, 176,           # 5 engineered features
        44, 22, 13.0, 7.6, 1.2, 0.6, 309   # 5 more engineered features
    ])
    print(f"\nSample (20 features): {sample_v2}")
    
    # Predict
    sample_scaled = scaler_v2.transform([sample_v2])
    anomaly_score = -iso_forest_v2.score_samples(sample_scaled)[0]
    
    # Normalize anomaly score
    anomaly_score_norm = (anomaly_score - 0) / (1.0 - 0 + 1e-8)
    
    combined = np.column_stack([sample_scaled, [anomaly_score_norm]])
    prediction = xgb_v2.predict(combined)[0]
    confidence = xgb_v2.predict_proba(combined)[0].max()
    
    print(f"\nV2 Prediction:")
    print(f"  Class: {prediction} ({'Benign' if prediction == 0 else 'Attack'})")
    print(f"  Confidence: {confidence:.4f}")
    print(f"  Anomaly Score (normalized): {anomaly_score_norm:.4f}")

except Exception as e:
    print(f"❌ Error loading V2: {e}")


# ============================================================
# EXAMPLE 3: Model Comparison
# ============================================================

print("\n" + "="*70)
print("EXAMPLE 3: Predict with Both Models (Comparison)")
print("="*70)

try:
    # Use same 8 features for both
    test_8features = np.array([60.5, 442, 158, 0.19, 0.43, 9.2, 16.8, 1.4])
    
    # V1 prediction
    v1_scaled = scaler_v1.transform([test_8features])
    v1_anomaly = -iso_forest_v1.score_samples(v1_scaled)[0]
    v1_combined = np.column_stack([v1_scaled, [v1_anomaly]])
    v1_pred = xgb_v1.predict(v1_combined)[0]
    v1_conf = xgb_v1.predict_proba(v1_combined)[0].max()
    
    # V2 prediction (expand to 20 features)
    test_20features = np.array([
        *test_8features,  # First 8
        0.021, 221, 79, 132, 176, 44, 22, 13.0, 7.6, 1.2, 0.6, 309  # 12 engineered
    ])
    
    v2_scaled = scaler_v2.transform([test_20features])
    v2_anomaly = -iso_forest_v2.score_samples(v2_scaled)[0]
    v2_anomaly_norm = (v2_anomaly - 0) / (1.0 - 0 + 1e-8)
    v2_combined = np.column_stack([v2_scaled, [v2_anomaly_norm]])
    v2_pred = xgb_v2.predict(v2_combined)[0]
    v2_conf = xgb_v2.predict_proba(v2_combined)[0].max()
    
    print("\nComparison Results:")
    print(f"{'Model':<10} {'Prediction':<15} {'Confidence':<12} {'Anomaly Score':<15}")
    print("-" * 60)
    print(f"{'V1':<10} {'BENIGN' if v1_pred == 0 else 'ATTACK':<15} {v1_conf:.6f}       {v1_anomaly:.6f}")
    print(f"{'V2':<10} {'BENIGN' if v2_pred == 0 else 'ATTACK':<15} {v2_conf:.6f}       {v2_anomaly_norm:.6f}")
    
    # Agreement check
    agreement = "✅ AGREE" if v1_pred == v2_pred else "⚠️  DISAGREE"
    print(f"\nAgreement: {agreement}")
    print(f"Decision: {'BENIGN' if v1_pred == 0 and v2_pred == 0 else 'ATTACK'}")

except Exception as e:
    print(f"❌ Error in comparison: {e}")


# ============================================================
# EXAMPLE 4: Batch Predictions
# ============================================================

print("\n" + "="*70)
print("EXAMPLE 4: Batch Prediction with V2")
print("="*70)

try:
    # Generate 3 sample flows
    batch_samples = np.array([
        [60.5, 442, 158, 0.19, 0.43, 9.2, 16.8, 1.4, 0.021, 221, 79, 132, 176, 44, 22, 13.0, 7.6, 1.2, 0.6, 309],  # Benign
        [120.2, 850, 450, 0.5, 1.2, 15.0, 25.0, 2.1, 0.05, 425, 225, 300, 400, 100, 50, 20.0, 12.0, 3.0, 1.5, 600],  # Attack
        [45.3, 300, 100, 0.15, 0.35, 8.0, 12.0, 1.0, 0.01, 150, 50, 100, 150, 30, 15, 10.0, 5.0, 0.8, 0.4, 200],   # Benign
    ])
    
    # Predict
    scaled_batch = scaler_v2.transform(batch_samples)
    anomaly_batch = -iso_forest_v2.score_samples(scaled_batch)
    anomaly_batch_norm = (anomaly_batch - 0) / (1.0 - 0 + 1e-8)
    
    combined_batch = np.column_stack([scaled_batch, anomaly_batch_norm])
    predictions = xgb_v2.predict(combined_batch)
    confidences = xgb_v2.predict_proba(combined_batch).max(axis=1)
    
    print("\nBatch Predictions:")
    print(f"{'Flow':<10} {'Prediction':<15} {'Confidence':<12} {'Action':<15}")
    print("-" * 60)
    
    for i, (pred, conf) in enumerate(zip(predictions, confidences)):
        action = "BLOCK" if pred == 1 else "ALLOW"
        class_name = "ATTACK" if pred == 1 else "BENIGN"
        print(f"Flow-{i+1:<5} {class_name:<15} {conf:.6f}       {action}")
    
    print(f"\nTotal samples: {len(predictions)}")
    print(f"Attacks detected: {(predictions == 1).sum()}")
    print(f"Benign flows: {(predictions == 0).sum()}")

except Exception as e:
    print(f"❌ Error in batch prediction: {e}")


# ============================================================
# EXAMPLE 5: Thresholding & Confidence-based Actions
# ============================================================

print("\n" + "="*70)
print("EXAMPLE 5: Advanced Thresholding")
print("="*70)

try:
    high_confidence_threshold = 0.95
    low_confidence_threshold = 0.70
    
    sample = np.array([60.5, 442, 158, 0.19, 0.43, 9.2, 16.8, 1.4, 
                       0.021, 221, 79, 132, 176, 44, 22, 13.0, 7.6, 1.2, 0.6, 309])
    
    scaled = scaler_v2.transform([sample])
    anomaly = -iso_forest_v2.score_samples(scaled)[0]
    anomaly_norm = (anomaly - 0) / (1.0 - 0 + 1e-8)
    
    combined = np.column_stack([scaled, [anomaly_norm]])
    pred = xgb_v2.predict(combined)[0]
    conf = xgb_v2.predict_proba(combined)[0].max()
    
    print(f"\nPrediction: {pred} ({'BENIGN' if pred == 0 else 'ATTACK'})")
    print(f"Confidence: {conf:.6f}")
    print(f"Anomaly Score: {anomaly_norm:.6f}")
    
    # Decision logic
    if pred == 1:  # Attack
        if conf >= high_confidence_threshold:
            action = "🚨 IMMEDIATE BLOCK - High confidence attack"
        elif conf >= low_confidence_threshold:
            action = "⚠️  ALERT & LOG - Medium confidence attack"
        else:
            action = "📝 LOG ONLY - Low confidence attack"
    else:  # Benign
        if conf >= high_confidence_threshold:
            action = "✅ ALLOW - High confidence benign"
        elif conf >= low_confidence_threshold:
            action = "✓ ALLOW - Medium confidence benign"
        else:
            action = "📝 LOG - Low confidence benign (review)"
    
    print(f"\nRecommended Action: {action}")

except Exception as e:
    print(f"❌ Error in thresholding: {e}")


print("\n" + "="*70)
print("✅ All Examples Complete")
print("="*70 + "\n")
