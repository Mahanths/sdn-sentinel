#!/usr/bin/env python3
"""
SDN Sentinel — Startup Validator (Phase 4 / Task 4.2)
Evaluates all system invariants during bootstrap to assert a clean startup state
before releasing control to steady-state runtime operation.
"""

import sys
import logging
from typing import Tuple, List
from brain.validation.invariants import evaluate_invariants, InvariantResult
from brain.bootstrap.readiness_manager import ReadinessManager

logger = logging.getLogger("startup_validator")

class StartupValidator:
    """
    Validates all startup invariants across OVS, ONOS, and Backend layers.
    """
    def __init__(self):
        self.ready_mgr = ReadinessManager()

    def validate_all(self) -> Tuple[bool, List[InvariantResult]]:
        logger.info("🧐 [STARTUP-VALIDATOR] Evaluating all startup invariants...")
        results = evaluate_invariants()
        
        # Add Readiness Gate evaluation
        is_ready, gates = self.ready_mgr.evaluate_readiness()
        
        fatal_failures = [r for r in results if not r.passed and r.name in ("bridge_exists", "fail_mode_secure", "rest_reachable", "port_6653_listening", "api_responding")]
        
        if not fatal_failures and is_ready:
            logger.info("✅ [STARTUP-VALIDATOR] All critical startup invariants and readiness gates passed!")
            return True, results
            
        if fatal_failures:
            for f in fatal_failures:
                logger.error(f"❌ [STARTUP-FATAL] Invariant check failed: [{f.category}] {f.name} -> {f.details}")
        if not is_ready:
            unmet = [k for k, v in gates.items() if not v]
            logger.error(f"❌ [STARTUP-FATAL] ONOS Readiness Gates unmet: {unmet}")
            
        return False, results

def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    validator = StartupValidator()
    success, _ = validator.validate_all()
    sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
