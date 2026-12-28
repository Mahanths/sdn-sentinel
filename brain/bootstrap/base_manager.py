"""
SDN Sentinel — Abstract Base Manager (Phase 6 / v8.1)
Responsibility: Defines the mandatory 5-method interface and internal state lifecycle
                (UNINITIALIZED -> VERIFYING -> ENSURING -> READY / FAILED) across all subsystems.
Inputs: Injected dependencies and BootstrapContext.
Outputs: Standardized boolean readiness assertions and structured status dictionaries.
Dependencies: brain.common.constants, brain.bootstrap.context.
Side effects: Updates BootstrapContext lifecycle state and journal.
Recovery strategy: Delegates domain-specific repair execution to concrete implementations.
"""

import logging
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from brain.common.constants import (
    STATE_UNINITIALIZED, STATE_VERIFYING, STATE_ENSURING, STATE_READY, STATE_FAILED
)
from brain.bootstrap.context import BootstrapContext

logger = logging.getLogger(__name__)

class BaseManager(ABC):
    """
    Abstract Base Class for all SDN Sentinel control plane managers (Layers 1 through 5).
    Enforces consistent lifecycle tracking and mandatory interface compliance.
    """
    def __init__(self, name: str, context: Optional[BootstrapContext] = None):
        self.name = name
        self.context = context or BootstrapContext()
        self.update_lifecycle_state(STATE_UNINITIALIZED)

    def update_lifecycle_state(self, state: str, error: Optional[str] = None):
        """Records the current lifecycle state in the central BootstrapContext."""
        logger.debug(f"🔄 [{self.name.upper()}-STATE] {state}" + (f" | Error: {error}" if error else ""))
        self.context.update_state(self.name, last_error=error)
        # Store lifecycle status inside context metadata if needed
        if not hasattr(self.context, "lifecycle_states"):
            self.context.lifecycle_states = {}
        self.context.lifecycle_states[self.name] = state

    @abstractmethod
    def ensure(self) -> bool:
        """
        Idempotently asserts and establishes desired system state.
        Must transition lifecycle state through ENSURING -> READY (or FAILED on error).
        """
        pass

    @abstractmethod
    def verify(self) -> bool:
        """
        Non-mutating verification check.
        Must transition lifecycle state to VERIFYING before evaluation.
        """
        pass

    @abstractmethod
    def repair(self) -> bool:
        """
        Triggers targeted declarative repair plan for this manager's domain.
        """
        pass

    @abstractmethod
    def status(self) -> Dict[str, Any]:
        """
        Returns a structured dictionary representing subsystem health and configuration.
        """
        pass

    @abstractmethod
    def dependencies(self) -> List[str]:
        """
        Returns a list of upstream manager identifiers required before this manager can execute.
        """
        pass

    def ensure_all(self, *args, **kwargs) -> bool:
        """Alias for ensure() to maintain compatibility across orchestrator invocations."""
        return self.ensure(*args, **kwargs)
