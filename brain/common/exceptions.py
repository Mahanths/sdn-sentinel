"""
SDN Sentinel — Standardized Exception Hierarchy (Phase 6 / v8.1)
Provides structured, domain-specific exception classes across all subsystems.
"""

class SDNSentinelError(Exception):
    """Base exception for all SDN Sentinel errors."""
    pass

class BootstrapError(SDNSentinelError):
    """Raised when a bootstrap or initialization layer fails."""
    pass

class VerificationError(SDNSentinelError):
    """Raised when post-condition or invariant verification fails."""
    pass

class RecoveryError(SDNSentinelError):
    """Raised when a declarative repair plan fails to restore state."""
    pass

class FatalBootstrapError(BootstrapError):
    """Raised for unrecoverable environmental failures that must abort without retrying."""
    pass

class DependencyError(BootstrapError):
    """Raised when an upstream layer dependency is unmet or failed."""
    pass

class ManagerTimeoutError(BootstrapError):
    """Raised when a manager operation exceeds its maximum allowed execution window."""
    pass
