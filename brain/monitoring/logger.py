#!/usr/bin/env python3
"""
SDN Sentinel — Structured JSON Diagnostic Logger (Phase 1 / Task 1.4)
Replaces free-form text logging with structured JSON records to enable
searching, filtering, dashboard ingestion, and automated root-cause analysis.
"""

import os
import json
import time
import logging
from typing import Optional, Any, Dict
from datetime import datetime, timezone
from contextlib import contextmanager

logger = logging.getLogger(__name__)

class StructuredLogger:
    """
    Structured JSON diagnostic logging engine.
    Writes JSON lines to logs/structured_diagnostics.jsonl and formatted logs to console.
    """
    def __init__(self, log_path: str = "logs/structured_diagnostics.jsonl"):
        self.log_path = log_path
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)

    def log_event(
        self,
        state: str,
        manager: str,
        action: str,
        result: str,
        duration_ms: int,
        error: Optional[str] = None,
        **kwargs: Any
    ) -> Dict[str, Any]:
        """
        Record a structured diagnostic event.
        """
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
            "state": state,
            "manager": manager,
            "action": action,
            "result": result,
            "duration_ms": duration_ms
        }
        if error:
            event["error"] = error
        if kwargs:
            event.update(kwargs)
            
        # Write JSON line to file
        try:
            with open(self.log_path, "a") as f:
                f.write(json.dumps(event) + "\n")
        except Exception as e:
            logger.debug(f"Failed to write structured log: {e}")
            
        # Console output
        status_icon = "✅" if result == "SUCCESS" else ("⚠️" if result == "RETRY" else "❌")
        msg = f"{status_icon} [{state}] {manager} -> {action}: {result} ({duration_ms}ms)"
        if error:
            msg += f" | Error: {error}"
            logger.error(msg)
        elif result == "SUCCESS":
            logger.info(msg)
        else:
            logger.warning(msg)
            
        return event

    @contextmanager
    def log_action(self, state: str, manager: str, action: str, **kwargs: Any):
        """
        Context manager that automatically measures execution time and records SUCCESS or FAILURE.
        """
        start_t = time.time()
        try:
            yield
            duration = int((time.time() - start_t) * 1000)
            self.log_event(state, manager, action, "SUCCESS", duration, **kwargs)
        except Exception as e:
            duration = int((time.time() - start_t) * 1000)
            self.log_event(state, manager, action, "FAILURE", duration, error=str(e), **kwargs)
            raise

# Global singleton instance
structured_logger = StructuredLogger()
