import logging
from typing import Dict, Any, Tuple, Optional

logger = logging.getLogger(__name__)

class FlowValidator:
    """
    Phase 1: Flow Pipeline Stabilization
    Validates incoming network flow telemetry BEFORE inference to prevent
    malformed data from polluting the ML engine or trust scores.
    """

    EXPECTED_FEATURE_COUNT = 40

    @classmethod
    def validate_flow(cls, features: Dict[str, float], src_ip: str, dst_ip: str) -> Tuple[bool, str]:
        """
        Validates the extracted feature vector.
        Returns: (is_valid: bool, rejection_reason: str)
        """
        if not features:
            return False, "Empty feature dictionary"

        # 1. Check feature count
        if len(features) != cls.EXPECTED_FEATURE_COUNT:
            # We can be slightly permissive if the pipeline hasn't caught up, but strict is better.
            # Some pipelines send 41 features. If it's less than 35, it's definitely malformed.
            # Relaxed for Mininet/Short flows: allow down to 20 features
            if len(features) < 20:
                return False, f"Invalid feature count: expected {cls.EXPECTED_FEATURE_COUNT}, got {len(features)}"

        # 2. Vector not all zeros
        non_zero_features = sum(1 for v in features.values() if v != 0)
        if non_zero_features < 2: # Relaxed from 3
            return False, f"Vector nearly all zeros ({non_zero_features} non-zero)"

        # 3. Durations > 0 (if flow_duration exists)
        if 'Flow Duration' in features and features['Flow Duration'] < 0:
            return False, "Negative flow duration"

        # 4. Packet counts valid (must be >= 1)
        tot_fwd_pkts = features.get('Tot Fwd Pkts', 0)
        tot_bwd_pkts = features.get('Tot Bwd Pkts', 0)
        if tot_fwd_pkts + tot_bwd_pkts < 1:
            return False, "Zero packet count"

        return True, "Valid"

    @staticmethod
    def log_incoming_payload(src_ip: str, dst_ip: str, features: Dict[str, float]):
        """Debug logging for incoming flows."""
        logger.debug(f"[FLOW VALIDATOR] Incoming payload from {src_ip} -> {dst_ip}")
        # Only log first 5 features to avoid console spam, but count them
        sample = {k: features[k] for k in list(features.keys())[:5]}
        logger.debug(f"[FLOW VALIDATOR] Vector ({len(features)} features): {sample}...")

    @staticmethod
    def log_rejection(src_ip: str, dst_ip: str, reason: str):
        """Debug logging for rejected flows."""
        logger.warning(f"[FLOW VALIDATOR] REJECTED {src_ip} -> {dst_ip} | Reason: {reason}")
