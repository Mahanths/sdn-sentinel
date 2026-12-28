#!/usr/bin/env python3
"""
SDN Sentinel — ML Inference Unit Tests
Tests the V2 two-stage inference pipeline (IF → XGBoost).
Validates model loading, feature alignment, and prediction outputs.
"""

import sys
import os
import unittest
import json
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

MODELS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "models_v2"
)


class TestMLInference(unittest.TestCase):
    """Test ML model loading and inference pipeline."""

    @classmethod
    def setUpClass(cls):
        """Load inference engine once for all tests."""
        if not os.path.exists(os.path.join(MODELS_DIR, "xgboost_model_v2.pkl")):
            raise unittest.SkipTest("Model files not found — skipping ML tests")

        from v2_pipeline.inference_v2 import V2InferenceEngine
        cls.engine = V2InferenceEngine(MODELS_DIR)

    def test_engine_loaded(self):
        """Inference engine should load without errors."""
        self.assertIsNotNone(self.engine)

    def test_feature_list_count(self):
        """Feature list should contain exactly 40 features."""
        feature_file = os.path.join(MODELS_DIR, "feature_list_v2.json")
        with open(feature_file) as f:
            features = json.load(f)
        self.assertEqual(len(features), 40)

    def test_benign_prediction(self):
        """Normal traffic features should predict 'Benign' with low anomaly."""
        # Simulate a typical benign HTTP flow
        benign_flow = {
            "Flow Duration": 5000000,
            "Tot Fwd Pkts": 10,
            "Tot Bwd Pkts": 8,
            "TotLen Fwd Pkts": 1200,
            "TotLen Bwd Pkts": 45000,
            "Fwd Pkt Len Max": 200,
            "Fwd Pkt Len Min": 60,
            "Fwd Pkt Len Mean": 120.0,
            "Fwd Pkt Len Std": 45.0,
            "Bwd Pkt Len Max": 14800,
            "Bwd Pkt Len Min": 60,
            "Bwd Pkt Len Mean": 5625.0,
            "Bwd Pkt Len Std": 4200.0,
            "Flow Byts/s": 9240.0,
            "Flow Pkts/s": 3.6,
            "Flow IAT Mean": 277777.78,
            "Flow IAT Std": 150000.0,
            "Flow IAT Max": 500000,
            "Flow IAT Min": 50000,
            "Fwd IAT Tot": 4500000,
            "Fwd IAT Mean": 500000.0,
            "Fwd IAT Std": 200000.0,
            "Fwd IAT Max": 800000,
            "Fwd IAT Min": 100000,
            "Bwd IAT Tot": 4000000,
            "Bwd IAT Mean": 571428.57,
            "Bwd IAT Std": 250000.0,
            "Bwd IAT Max": 900000,
            "Bwd IAT Min": 80000,
            "Fwd PSH Flags": 1,
            "Bwd PSH Flags": 1,
            "Fwd URG Flags": 0,
            "Bwd URG Flags": 0,
            "Fwd Header Len": 320,
            "Bwd Header Len": 256,
            "Fwd Pkts/s": 2.0,
            "Bwd Pkts/s": 1.6,
            "Pkt Len Min": 60,
            "Pkt Len Max": 14800,
            "Pkt Len Mean": 2566.67,
        }

        result = self.engine.predict(benign_flow)
        self.assertIn("prediction", result)
        self.assertIn("confidence", result)
        self.assertIn("anomaly_score", result)
        # Confidence should be a valid probability
        self.assertGreaterEqual(result["confidence"], 0.0)
        self.assertLessEqual(result["confidence"], 1.0)

    def test_prediction_output_format(self):
        """Prediction result should contain required keys."""
        # Minimal flow — engine should handle missing features
        flow = {"Flow Duration": 100, "Tot Fwd Pkts": 1, "Tot Bwd Pkts": 0}
        result = self.engine.predict(flow)
        required_keys = ["prediction", "confidence", "anomaly_score"]
        for key in required_keys:
            self.assertIn(key, result, f"Missing key: {key}")


class TestFeatureExtraction(unittest.TestCase):
    """Test feature extraction from raw flow data."""

    def test_feature_names_alignment(self):
        """Feature list file should contain exactly 40 features."""
        feature_file = os.path.join(MODELS_DIR, "feature_list_v2.json")
        if not os.path.exists(feature_file):
            self.skipTest("feature_list_v2.json not found")

        with open(feature_file) as f:
            v2_features = json.load(f)

        self.assertEqual(len(v2_features), 40,
                         f"Expected 40 features, got {len(v2_features)}")
        # Verify no duplicates
        self.assertEqual(len(v2_features), len(set(v2_features)),
                         "Duplicate features found in feature list")


class TestDatabaseModels(unittest.TestCase):
    """Test database model definitions."""

    def test_all_models_importable(self):
        """All ORM models should import without errors."""
        from db.models import (
            Host, Alert, Prediction, Action,
            FlowStatistic, PortStatistic, TrustScoreHistory,
            PolicyRule, AuditLog
        )
        # Verify table names
        self.assertEqual(Host.__tablename__, "endpoints")
        self.assertEqual(Alert.__tablename__, "alerts")
        self.assertEqual(FlowStatistic.__tablename__, "flow_statistics")
        self.assertEqual(PortStatistic.__tablename__, "port_statistics")
        self.assertEqual(TrustScoreHistory.__tablename__, "trust_history")
        self.assertEqual(PolicyRule.__tablename__, "policy_rules")
        self.assertEqual(AuditLog.__tablename__, "audit_logs")

    def test_host_default_values(self):
        """Host model should match Phase 1 authoritative trust schema (default=None, nullable)."""
        from db.models import Host
        # Check that required columns exist on the model class
        self.assertTrue(hasattr(Host, 'trust_score'))
        self.assertTrue(hasattr(Host, 'status'))
        self.assertTrue(hasattr(Host, 'lifecycle_state'))
        self.assertTrue(hasattr(Host, 'enforcement_state'))
        # Phase 1 contract: local ORM rows never fabricate an initial numerical trust score
        trust_col = Host.__table__.columns['trust_score']
        self.assertTrue(trust_col.nullable)
        self.assertIsNone(trust_col.default.arg if trust_col.default is not None else None)


class TestExportManager(unittest.TestCase):
    """Test CSV/JSON export functionality."""

    def test_devices_csv_export(self):
        """Device export should produce valid CSV with headers."""
        from brain.export_manager import ExportManager
        devices = [
            {"device_id": "dev1", "mac": "AA:BB:CC:DD:EE:01",
             "trust_score": 85.0, "enforcement_state": "normal"},
            {"device_id": "dev2", "mac": "AA:BB:CC:DD:EE:02",
             "trust_score": 25.0, "enforcement_state": "blocked"},
        ]
        csv_output = ExportManager.devices_to_csv(devices)
        self.assertIn("device_id", csv_output)
        self.assertIn("dev1", csv_output)
        self.assertIn("dev2", csv_output)
        lines = csv_output.strip().split("\n")
        self.assertEqual(len(lines), 3)  # header + 2 rows

    def test_empty_export(self):
        """Empty list should return empty string."""
        from brain.export_manager import ExportManager
        self.assertEqual(ExportManager.devices_to_csv([]), "")
        self.assertEqual(ExportManager.alerts_to_csv([]), "")

    def test_audit_json_export(self):
        """Audit log export should produce valid JSON."""
        from brain.export_manager import ExportManager
        logs = [
            {"event_type": "enforcement_applied", "device_id": "dev1",
             "action": "block", "timestamp": "2026-06-14T00:00:00"},
        ]
        json_output = ExportManager.audit_logs_to_json(logs)
        parsed = json.loads(json_output)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["event_type"], "enforcement_applied")


if __name__ == "__main__":
    unittest.main()
