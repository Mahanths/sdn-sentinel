#!/usr/bin/env python3
"""
SDN Sentinel — Runtime Validator (Phase 4 / Task 4.2)
Continuously evaluates system invariants during steady-state operation
to detect drift, resource exhaustion, or silent component disconnection.
"""

import sys
import time
import logging
from typing import List, Tuple, Optional
from brain.validation.invariants import evaluate_invariants, InvariantResult
from brain.monitoring.health_manager import HealthManager
from brain.monitoring.logger import structured_logger

logger = logging.getLogger("runtime_validator")

class RuntimeValidator:
    """
    Monitors steady-state runtime health and invariant adherence.
    """
    def __init__(self):
        self.health_mgr = HealthManager()

    def check_runtime_invariants(self) -> Tuple[bool, List[InvariantResult]]:
        results = evaluate_invariants()
        health_res = self.health_mgr.compute_overall_health()
        
        failed = [r for r in results if not r.passed]
        if failed:
            for f in failed:
                logger.warning(f"⚠️ [RUNTIME-DRIFT] Invariant failed: [{f.category}] {f.name} -> {f.details}")
            return False, results
            
        logger.debug(f"🟢 [RUNTIME-OK] All invariants healthy. Overall Score: {health_res['overall_score']}/100")
        return True, results

    def monitor_loop(self, interval_sec: int = 10, max_iterations: Optional[int] = None):
        logger.info(f"🛡️ [RUNTIME-VALIDATOR] Starting steady-state invariant monitoring (interval: {interval_sec}s)...")
        iteration = 0
        while True:
            self.check_runtime_invariants()
            iteration += 1
            if max_iterations and iteration >= max_iterations:
                break
            time.sleep(interval_sec)

def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    validator = RuntimeValidator()
    validator.monitor_loop()

if __name__ == "__main__":
    main()
