import time
import logging

logger = logging.getLogger(__name__)

ATTACK_PENALTIES = {
    "GENERIC_ATTACK": 20.0,
    "PORT_SCAN": 10.0,
    "BOTNET": 25.0,
    "DDOS": 30.0,
    "WEB_ATTACK": 18.0,
    "BRUTE_FORCE": 15.0,
}

class TrustEngine:
    def __init__(self):
        from collections import defaultdict
        self.attack_streaks = defaultdict(int)
        self.benign_streaks = defaultdict(int)
        self.behavior_profiles = defaultdict(lambda: defaultdict(int))
        self.trust_histories = defaultdict(list)

    def get_behavior_profile(self, device_id: str):
        return dict(self.behavior_profiles[device_id])

    def get_trust_history(self, device_id: str):
        return list(self.trust_histories[device_id])

    def calculate_trust(self, device_id: str, previous_trust: float, prediction_label: str, confidence: float, 
                        anomaly_score: float) -> float:
        """
        Calculates the new trust score and the new streak.
        
        Returns:
            (new_trust_score, new_streak)
        """
        # Update profiles and history
        import time
        from datetime import datetime, timezone
        utc_now = datetime.now(timezone.utc).isoformat() + "Z"
        
        label_upper = prediction_label.upper()
        self.behavior_profiles[device_id][label_upper] += 1
        
        # Confidence Gating: If confidence < 0.70, we don't drastically alter trust based on the prediction.
        if confidence < 0.70:
            self.trust_histories[device_id].append({"timestamp": utc_now, "score": round(previous_trust, 1), "label": prediction_label})
            self.trust_histories[device_id] = self.trust_histories[device_id][-100:]
            return previous_trust

        if label_upper == "BENIGN" or label_upper == "NORMAL":
            # For benign traffic, streak resets to 0.
            self.attack_streaks[device_id] = 0
            self.benign_streaks[device_id] += 1
            self.trust_histories[device_id].append({"timestamp": utc_now, "score": round(previous_trust, 1), "label": prediction_label})
            self.trust_histories[device_id] = self.trust_histories[device_id][-100:]
            return previous_trust
        
        # It's an attack
        self.benign_streaks[device_id] = 0
        self.attack_streaks[device_id] += 1
        new_streak = self.attack_streaks[device_id]
        
        # 1. Attack Penalty
        penalty_key = prediction_label.upper().replace(" ", "_")
        attack_penalty = ATTACK_PENALTIES.get(penalty_key, ATTACK_PENALTIES["GENERIC_ATTACK"])
        
        # 2. Anomaly Penalty (Max anomaly score is 1.0, so penalty can be up to 10.0)
        anomaly_penalty = 10.0 * float(anomaly_score)
        
        # 3. Repeat Offender Penalty (5.0 points per consecutive attack)
        repeat_penalty = 5.0 * new_streak
        
        total_penalty = attack_penalty + anomaly_penalty + repeat_penalty
        
        # Apply Confidence Weight
        weighted_penalty = total_penalty * confidence
        
        new_trust = max(0.0, previous_trust - weighted_penalty)
        
        self.trust_histories[device_id].append({"timestamp": utc_now, "score": round(new_trust, 1), "label": prediction_label})
        self.trust_histories[device_id] = self.trust_histories[device_id][-100:]
        
        logger.debug(f"[TRUST_ENGINE] Attack={prediction_label}, Conf={confidence:.2f}, Anomaly={anomaly_score:.2f}, Streak={new_streak} | Penalty: {weighted_penalty:.2f} | Trust: {previous_trust:.2f} -> {new_trust:.2f}")
        
        return new_trust

    def calculate_time_based_recovery(self, current_trust: float, last_attack_time: float, current_time: float, delta_seconds: float) -> float:
        """
        Recovers trust gradually over time.
        Must be called from a periodic background loop (e.g. every 60 seconds).
        
        Args:
            current_trust: Current trust score
            last_attack_time: Timestamp of the last attack
            current_time: Current timestamp
            delta_seconds: Time elapsed since the last time this recovery loop ran
        """
        if current_trust >= 100.0:
            return 100.0
            
        time_since_attack = current_time - last_attack_time
        
        # Require a 5-minute (300s) cooldown before recovery begins
        if time_since_attack < 300.0:
            return current_trust
            
        # Recovery rate: +1.0 trust per 5 minutes (300 seconds), which is 1.0 / 300.0 per second
        recovery_rate_per_sec = 1.0 / 300.0
        
        recovery_amount = recovery_rate_per_sec * delta_seconds
        new_trust = min(100.0, current_trust + recovery_amount)
        
        return new_trust
