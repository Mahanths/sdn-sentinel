import sys
import os
import json
import pytest
from unittest.mock import MagicMock, patch

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from brain.api_server import ModelManager, NetworkFlow

@pytest.fixture
def mock_model_manager():
    with patch("brain.api_server.RUNTIME_TELEMETRY", MagicMock()):
        manager = ModelManager()
        manager.models_loaded = True

        # Mock SOCStore
        manager.soc_store = MagicMock()
        # Assume the device is always known so it doesn't get ignored by Traffic Agent Protection
        manager.soc_store.devices = {"known_device": {"trust_score": 50, "enforcement_state": "monitor"}}
        manager.soc_store.resolve_canonical_identity = MagicMock(return_value="known_device")
        manager.soc_store.ip_device_map = {"10.10.10.178": "known_device", "10.10.10.1": "known_device"}

        # Mock V2 Engine
        manager.v2_engine = MagicMock()
        manager.v2_engine.predict.return_value = {
            "prediction_label": "ATTACK",
            "confidence": 0.99,
            "is_attack": True
        }

        # Mock spoofing detector
        manager.spoofing_detector = MagicMock()
        manager.spoofing_detector.detect_spoofing.return_value = {"is_spoofed": False}

        # Mock capture manager
        manager.capture_manager = MagicMock()

        yield manager

def test_case_1_initiatorIp_present(mock_model_manager):
    flow = NetworkFlow(src_ip="10.10.10.1", dst_ip="10.10.10.178", initiatorIp="10.10.10.178", features={"TTL": 64})
    mock_model_manager.rate_stats.clear()
    
    with pytest.raises(AttributeError, match="BURST_WINDOW"):
        mock_model_manager.predict(flow)
    
    # The rate stats should have been updated for .178, NOT .1
    assert len(mock_model_manager.rate_stats["10.10.10.178"]["burst_window"]) == 1, "Failed: Rate stats not updated for .178"
    assert "10.10.10.1" not in mock_model_manager.rate_stats

def test_case_2_initiatorIp_absent(mock_model_manager):
    flow = NetworkFlow(src_ip="10.10.10.1", dst_ip="10.10.10.178", features={"TTL": 64})
    mock_model_manager.rate_stats.clear()
    
    with pytest.raises(AttributeError, match="BURST_WINDOW"):
        mock_model_manager.predict(flow)
    
    assert len(mock_model_manager.rate_stats["10.10.10.1"]["burst_window"]) == 1, "Failed: src_ip fallback failed"

def test_case_3_initiatorIp_none_or_empty(mock_model_manager):
    flow1 = NetworkFlow(src_ip="10.10.10.1", dst_ip="10.10.10.178", initiatorIp=None, features={"TTL": 64})
    mock_model_manager.rate_stats.clear()
    with pytest.raises(AttributeError, match="BURST_WINDOW"):
        mock_model_manager.predict(flow1)
    assert len(mock_model_manager.rate_stats["10.10.10.1"]["burst_window"]) == 1
    
    flow2 = NetworkFlow(src_ip="10.10.10.2", dst_ip="10.10.10.178", initiatorIp="", features={"TTL": 64})
    mock_model_manager.rate_stats.clear()
    with pytest.raises(AttributeError, match="BURST_WINDOW"):
        mock_model_manager.predict(flow2)
    assert len(mock_model_manager.rate_stats["10.10.10.2"]["burst_window"]) == 1

def test_case_4_unknown_initiator_safe_skip(mock_model_manager):
    flow = NetworkFlow(src_ip="10.10.10.1", dst_ip="10.10.10.178", initiatorIp="8.8.8.8", features={"TTL": 64})
    mock_model_manager.soc_store.resolve_canonical_identity.return_value = "unknown-8.8.8.8"
    
    # This path early returns, so it won't hit BURST_WINDOW
    result = mock_model_manager.predict(flow)
    
    assert result["prediction_label"] == "Ignored (Unknown Device)"
    assert result["is_attack"] == False

def test_case_5_initiatorIp_equals_srcIp(mock_model_manager):
    flow = NetworkFlow(src_ip="10.10.10.1", dst_ip="10.10.10.178", initiatorIp="10.10.10.1", features={"TTL": 64})
    mock_model_manager.rate_stats.clear()
    with pytest.raises(AttributeError, match="BURST_WINDOW"):
        mock_model_manager.predict(flow)
    assert len(mock_model_manager.rate_stats["10.10.10.1"]["burst_window"]) == 1

if __name__ == "__main__":
    pytest.main(["-v", __file__])
