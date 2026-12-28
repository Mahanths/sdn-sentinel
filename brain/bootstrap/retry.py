#!/usr/bin/env python3
"""
SDN Sentinel — Reusable Retry Policy Engine (Phase 1 / Task 1.2)
Provides standardized retry behavior with exponential backoff, jitter,
and immediate abortion on fatal/unrecoverable errors.
"""

import time
import random
import logging
from typing import Callable, Any, Tuple, Optional, Type

logger = logging.getLogger(__name__)

class FatalError(Exception):
    """
    Exception raised when an unrecoverable hardware, permission, or environmental
    error occurs that should immediately abort retry loops.
    """
    pass

class VerificationError(Exception):
    """Base exception for verification failures vs implementation failures."""
    pass

class AuthenticationError(VerificationError):
    """Raised when SSH or REST authentication fails."""
    pass

class CommandExecutionError(VerificationError):
    """Raised when a command returns an unexpected exit code or output."""
    pass

class BinaryMissingError(VerificationError):
    """Raised when a required binary or script is missing (e.g. Code 127)."""
    pass

class RetryPolicy:
    """
    Standardized retry execution engine used across all bootstrap and recovery managers.
    
    Attributes:
        attempts (int): Maximum number of attempts before failing.
        delay (float): Base delay in seconds.
        max_delay (float): Maximum ceiling for exponential delay.
        exponential (bool): Whether to double delay after each failed attempt.
        jitter (bool): Whether to add random jitter (0.0 to 1.0s) to prevent thundering herd.
        abort_on (tuple): Exception types that trigger immediate abort without retry.
    """
    def __init__(
        self,
        attempts: int = 5,
        delay: float = 2.0,
        max_delay: float = 30.0,
        exponential: bool = True,
        jitter: bool = True,
        abort_on: Tuple[Type[BaseException], ...] = (FatalError, KeyboardInterrupt, SystemExit)
    ):
        self.attempts = attempts
        self.delay = delay
        self.max_delay = max_delay
        self.exponential = exponential
        self.jitter = jitter
        self.abort_on = abort_on

    def execute(
        self, 
        func: Callable[..., Any], 
        *args: Any, 
        action_name: str = "Operation", 
        on_retry: Optional[Callable[[int, Exception], None]] = None,
        **kwargs: Any
    ) -> Any:
        """
        Execute a function with exponential backoff and jitter.
        If func returns False or raises a non-fatal exception, retries up to self.attempts times.
        """
        last_exception = None
        
        for attempt in range(1, self.attempts + 1):
            try:
                result = func(*args, **kwargs)
                # In SDN Sentinel managers, returning explicitly False indicates a boolean check failure
                if result is False:
                    raise RuntimeError(f"{action_name} returned False (check failed)")
                return result
            except self.abort_on as fatal:
                logger.error(f"🛑 [RETRY-FATAL] {action_name} encountered fatal exception: {fatal}")
                raise
            except Exception as e:
                last_exception = e
                if attempt == self.attempts:
                    logger.error(f"❌ [RETRY-EXHAUSTED] {action_name} failed after {self.attempts} attempts: {e}")
                    raise
                
                # Calculate delay
                if self.exponential:
                    sleep_time = min(self.max_delay, self.delay * (2 ** (attempt - 1)))
                else:
                    sleep_time = self.delay
                    
                if self.jitter:
                    sleep_time += random.uniform(0.0, 1.0)
                    
                sleep_time = round(sleep_time, 2)
                logger.warning(f"⏳ [RETRY-WAIT] {action_name} failed ({e}). Retrying in {sleep_time}s... (Attempt {attempt}/{self.attempts})")
                
                if on_retry:
                    try:
                        on_retry(attempt, e)
                    except Exception:
                        pass
                        
                time.sleep(sleep_time)
                
        raise last_exception or RuntimeError(f"{action_name} failed without exception")
