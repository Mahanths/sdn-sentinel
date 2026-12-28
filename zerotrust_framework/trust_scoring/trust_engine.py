"""
Dynamic Trust Scoring Engine
Continuously updates trust values for each device based on:
- Current behavior (anomaly + malicious scores)
- Historical activity patterns
- Recovery from anomalies
- Time-based decay
"""

import numpy as np
import logging
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime, timedelta, timezone
from collections import defaultdict

from ..constants import (
    TRUST_WEIGHTS, TRUST_TIERS, TRUST_DECAY_RATE, TRUST_DECAY_INTERVAL,
    TRUST_RECOVERY_RATE, RECOVERY_LOOKBACK_HOURS, DEVICE_ACTIVITY_WINDOW
)

logger = logging.getLogger(__name__)


class DeviceTrustState:
    """
    Maintains trust state for a single device
    
    Attributes:
        device_id: Unique device identifier (IP, MAC, etc.)
        current_score: Current trust score (0-100)
        historical_scores: List of historical trust scores
        last_updated: Timestamp of last update
        anomaly_history: History of anomaly detections
        recovery_count: Number of times device recovered from low trust
        total_flows: Total flows from this device
        flagged_flows: Flows flagged as attacks
    """
    
    def __init__(self, device_id: str):
        """Initialize device trust state"""
        self.device_id = device_id
        self.current_score = 100  # Start with maximum trust (new device)
        self.historical_scores = [100]
        self.last_updated = datetime.now(timezone.utc)
        self.anomaly_history = []
        self.recovery_count = 0
        self.total_flows = 0
        self.flagged_flows = 0
        self.activity_log = []
    
    def update(self, anomaly_score: float, malicious_prob: float) -> None:
        """
        Update trust based on new observation
        
        Args:
            anomaly_score: Isolation Forest anomaly score (0-1)
            malicious_prob: XGBoost malicious probability (0-1)
        """
        # Record activity
        self.total_flows += 1
        if malicious_prob > 0.5:
            self.flagged_flows += 1
        
        # Decay existing trust
        time_since_update = (datetime.now(timezone.utc) - self.last_updated).total_seconds()
        if time_since_update > TRUST_DECAY_INTERVAL:
            decay_periods = time_since_update / TRUST_DECAY_INTERVAL
            self.current_score *= (1 - TRUST_DECAY_RATE) ** decay_periods
        
        # Adjust based on current behavior
        if malicious_prob > 0.5:
            # Attack detected - reduce trust
            self.current_score *= (1 - malicious_prob)
            self.anomaly_history.append({
                'timestamp': datetime.now(timezone.utc),
                'anomaly_score': anomaly_score,
                'malicious_prob': malicious_prob
            })
        else:
            # Benign behavior - increase trust (recovery)
            self.current_score = min(100, self.current_score + TRUST_RECOVERY_RATE)
            
            # Check if recovered from low trust
            if len(self.anomaly_history) > 0:
                recent_attack = self.anomaly_history[-1]['timestamp']
                time_since_attack = (datetime.now(timezone.utc) - recent_attack).total_seconds()
                
                if time_since_attack > RECOVERY_LOOKBACK_HOURS * 3600:
                    self.recovery_count += 1
                    logger.debug(f"Device {self.device_id} recovered from anomaly")
        
        # Clamp to [0, 100]
        self.current_score = np.clip(self.current_score, 0, 100)
        
        # Update history
        self.last_updated = datetime.now(timezone.utc)
        self.historical_scores.append(self.current_score)
    
    def get_trust_tier(self) -> str:
        """
        Get trust tier based on current score
        
        Returns:
            One of: 'HIGH', 'MEDIUM', 'LOW', 'VERY_LOW'
        """
        for tier, (min_score, max_score) in TRUST_TIERS.items():
            if min_score <= self.current_score <= max_score:
                return tier
        return 'VERY_LOW'
    
    def get_state(self) -> Dict[str, Any]:
        """Get complete device trust state"""
        return {
            'device_id': self.device_id,
            'current_score': self.current_score,
            'trust_tier': self.get_trust_tier(),
            'total_flows': self.total_flows,
            'flagged_flows': self.flagged_flows,
            'recovery_count': self.recovery_count,
            'last_updated': self.last_updated.isoformat(),
            'anomaly_count': len(self.anomaly_history),
            'avg_score': np.mean(self.historical_scores) if self.historical_scores else 100
        }


class TrustScoringEngine:
    """
    Computes and manages trust scores for all network devices
    
    Features:
    - Per-device trust tracking
    - Historical trend analysis
    - Adaptive scoring based on ML predictions
    - Automatic policy enforcement triggers
    """
    
    def __init__(self):
        """Initialize trust scoring engine"""
        self.devices: Dict[str, DeviceTrustState] = {}
        self.policy_changes = []
        self.alert_queue = []
        
        logger.info("✅ Trust scoring engine initialized")
    
    # ========================================================================
    # CORE TRUST OPERATIONS
    # ========================================================================
    
    def update_device_trust(self, device_id: str, 
                           anomaly_score: float, 
                           malicious_prob: float) -> Tuple[float, str]:
        """
        Update trust score for a device based on ML predictions
        
        Args:
            device_id: Unique device identifier
            anomaly_score: Isolation Forest anomaly score (0-1)
            malicious_prob: XGBoost malicious probability (0-1)
        
        Returns:
            Tuple of (new_trust_score, trust_tier)
        
        Example:
            score, tier = engine.update_device_trust(
                '192.168.1.100',
                anomaly_score=0.85,
                malicious_prob=0.92
            )
            # Returns: (42.5, 'VERY_LOW')
        """
        
        # Create or get device trust state
        if device_id not in self.devices:
            self.devices[device_id] = DeviceTrustState(device_id)
            logger.debug(f"New device registered: {device_id}")
        
        device = self.devices[device_id]
        old_score = device.current_score
        old_tier = device.get_trust_tier()
        
        # Update trust
        device.update(anomaly_score, malicious_prob)
        
        new_score = device.current_score
        new_tier = device.get_trust_tier()
        
        # Check if policy action needed
        if old_tier != new_tier:
            self._handle_tier_change(device_id, old_tier, new_tier, new_score)
        
        logger.debug(f"Device {device_id}: {old_score:.1f} → {new_score:.1f} ({new_tier})")
        
        return new_score, new_tier
    
    def compute_composite_score(self, device_id: str,
                               anomaly_score: float,
                               malicious_prob: float,
                               historical_avg: float = None,
                               recovery_rate: float = 0.0) -> float:
        """
        Compute composite trust score using weighted components
        
        Components:
        - Anomaly score (35%)
        - Malicious probability (35%)
        - Historical behavior (15%)
        - Recovery rate (10%)
        - Time decay (5%)
        
        Args:
            device_id: Device identifier
            anomaly_score: Current anomaly score (0-1)
            malicious_prob: Current malicious probability (0-1)
            historical_avg: Average historical score (0-100)
            recovery_rate: Recovery success rate (0-1)
        
        Returns:
            Composite trust score (0-100)
        """
        
        # Invert scores (high score = high threat = low trust)
        anomaly_component = (1 - anomaly_score) * 100  # 0-100
        malicious_component = (1 - malicious_prob) * 100  # 0-100
        
        # Historical component
        if device_id in self.devices:
            historical_component = np.mean(
                self.devices[device_id].historical_scores
            )
        else:
            historical_component = historical_avg if historical_avg else 100
        
        # Recovery component
        recovery_component = recovery_rate * 100  # 0-100
        
        # Time decay
        if device_id in self.devices:
            device = self.devices[device_id]
            time_since_update = (datetime.now(timezone.utc) - device.last_updated).total_seconds()
            decay = 1 - (TRUST_DECAY_RATE * (time_since_update / TRUST_DECAY_INTERVAL))
            time_component = max(0, 100 * decay)
        else:
            time_component = 100
        
        # Weighted composite
        score = (
            TRUST_WEIGHTS['anomaly_score'] * anomaly_component +
            TRUST_WEIGHTS['malicious_probability'] * malicious_component +
            TRUST_WEIGHTS['historical_behavior'] * historical_component +
            TRUST_WEIGHTS['recovery_rate'] * recovery_component +
            TRUST_WEIGHTS['time_decay'] * time_component
        )
        
        return np.clip(score, 0, 100)
    
    # ========================================================================
    # POLICY & ALERT MANAGEMENT
    # ========================================================================
    
    def _handle_tier_change(self, device_id: str, old_tier: str, new_tier: str, score: float) -> None:
        """
        Handle trust tier changes and trigger actions
        
        Args:
            device_id: Device ID
            old_tier: Previous trust tier
            new_tier: New trust tier
            score: New trust score
        """
        logger.warning(f"Device {device_id} trust changed: {old_tier} → {new_tier}")
        
        # Record policy change
        self.policy_changes.append({
            'timestamp': datetime.now(timezone.utc),
            'device_id': device_id,
            'old_tier': old_tier,
            'new_tier': new_tier,
            'score': score
        })
        
        # Generate alert for significant changes
        if self._is_significant_change(old_tier, new_tier):
            self._generate_alert(device_id, old_tier, new_tier, score)
    
    def _is_significant_change(self, old_tier: str, new_tier: str) -> bool:
        """Check if tier change requires alert"""
        # Alert on any downward movement or movement to/from VERY_LOW
        tier_order = ['HIGH', 'MEDIUM', 'LOW', 'VERY_LOW']
        old_idx = tier_order.index(old_tier)
        new_idx = tier_order.index(new_tier)
        
        return new_idx > old_idx or 'VERY_LOW' in [old_tier, new_tier]
    
    def _generate_alert(self, device_id: str, old_tier: str, new_tier: str, score: float) -> None:
        """Generate alert for tier change"""
        alert = {
            'timestamp': datetime.now(timezone.utc),
            'device_id': device_id,
            'message': f'Device trust degraded: {old_tier} → {new_tier} (score: {score:.1f})',
            'severity': self._get_alert_severity(new_tier),
            'old_tier': old_tier,
            'new_tier': new_tier
        }
        
        self.alert_queue.append(alert)
        logger.warning(f"ALERT: {alert['message']}")
    
    def _get_alert_severity(self, tier: str) -> str:
        """Get alert severity for trust tier"""
        severity_map = {
            'HIGH': 'LOW',
            'MEDIUM': 'MEDIUM',
            'LOW': 'HIGH',
            'VERY_LOW': 'CRITICAL'
        }
        return severity_map.get(tier, 'UNKNOWN')
    
    # ========================================================================
    # BATCH OPERATIONS
    # ========================================================================
    
    def batch_update(self, updates: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Update trust for multiple devices
        
        Args:
            updates: List of update dicts
                [
                    {
                        'device_id': '192.168.1.100',
                        'anomaly_score': 0.85,
                        'malicious_prob': 0.92
                    },
                    ...
                ]
        
        Returns:
            Summary of updates
        """
        results = []
        
        for update in updates:
            score, tier = self.update_device_trust(
                update['device_id'],
                update['anomaly_score'],
                update['malicious_prob']
            )
            
            results.append({
                'device_id': update['device_id'],
                'new_score': score,
                'new_tier': tier
            })
        
        return {
            'processed': len(results),
            'results': results,
            'alerts_generated': len(self.alert_queue)
        }
    
    # ========================================================================
    # DEVICE STATE MANAGEMENT
    # ========================================================================
    
    def get_device_state(self, device_id: str) -> Dict[str, Any]:
        """Get complete state for a device"""
        if device_id not in self.devices:
            return None
        return self.devices[device_id].get_state()
    
    def get_all_devices(self) -> Dict[str, Dict[str, Any]]:
        """Get state for all devices"""
        return {
            device_id: device.get_state()
            for device_id, device in self.devices.items()
        }
    
    def get_devices_by_tier(self, tier: str) -> List[str]:
        """Get all devices in a specific trust tier"""
        return [
            device_id for device_id, device in self.devices.items()
            if device.get_trust_tier() == tier
        ]
    
    def get_high_risk_devices(self, threshold: float = 50) -> List[Tuple[str, float]]:
        """
        Get devices below trust threshold
        
        Args:
            threshold: Trust score threshold (0-100)
        
        Returns:
            List of (device_id, score) tuples
        """
        return [
            (device_id, device.current_score)
            for device_id, device in self.devices.items()
            if device.current_score < threshold
        ]
    
    # ========================================================================
    # MONITORING & ANALYTICS
    # ========================================================================
    
    def get_trust_statistics(self) -> Dict[str, Any]:
        """Get system-wide trust statistics"""
        if not self.devices:
            return {}
        
        scores = [d.current_score for d in self.devices.values()]
        tiers = [d.get_trust_tier() for d in self.devices.values()]
        
        return {
            'total_devices': len(self.devices),
            'avg_trust': np.mean(scores),
            'min_trust': np.min(scores),
            'max_trust': np.max(scores),
            'std_trust': np.std(scores),
            'tier_distribution': {
                tier: tiers.count(tier)
                for tier in TRUST_TIERS.keys()
            },
            'alerts_pending': len(self.alert_queue),
            'policy_changes_today': len([
                p for p in self.policy_changes
                if (datetime.now(timezone.utc) - p['timestamp']).days == 0
            ])
        }
    
    def get_alerts(self, clear: bool = False) -> List[Dict[str, Any]]:
        """
        Get pending alerts
        
        Args:
            clear: If True, clear alert queue after returning
        
        Returns:
            List of alerts
        """
        alerts = self.alert_queue.copy()
        
        if clear:
            self.alert_queue = []
        
        return alerts
    
    def reset_device(self, device_id: str) -> None:
        """Reset trust score for a device"""
        if device_id in self.devices:
            del self.devices[device_id]
            logger.info(f"Device {device_id} trust reset")

