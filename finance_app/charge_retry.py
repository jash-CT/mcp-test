"""Retry helper for failed charge attempts.

Non-trivial lines so CognitivTrust M1 can hash and attribute them.
"""

from __future__ import annotations

import logging
import time
from typing import Callable, TypeVar

logger = logging.getLogger(__name__)

T = TypeVar("T")

DEFAULT_BACKOFF_SECONDS = (0.25, 0.5, 1.0)
MAX_ATTEMPTS = 5


class NonRetryableChargeError(Exception):
    """Charge failure that must not be retried (card declined, invalid request)."""


def _is_retryable(error: Exception) -> bool:
    """Transient errors retry; validation and explicit declines do not."""
    if isinstance(error, (NonRetryableChargeError, ValueError, TypeError)):
        return False
    return True


def _delay_for_attempt(delays: list[float], index: int) -> float:
    """Pick backoff for this attempt; last delay repeats if the list is short."""
    if index < 0:
        raise ValueError("attempt index must be non-negative")
    if not delays:
        raise ValueError("delays must not be empty")
    return delays[index] if index < len(delays) else delays[-1]


def _validate_backoff(backoff_seconds: tuple[float, ...]) -> None:
    """Reject empty or negative backoff so retries cannot busy-loop."""
    if not backoff_seconds:
        raise ValueError("backoff_seconds must contain at least one delay")
    if any(delay < 0 for delay in backoff_seconds):
        raise ValueError("backoff_seconds must not contain negative delays")


def retry_charge(
    operation: Callable[[], T],
    *,
    attempts: int = 3,
    backoff_seconds: tuple[float, ...] = DEFAULT_BACKOFF_SECONDS,
) -> T:
    """Run ``operation`` up to ``attempts`` times with exponential-style delays."""
    if attempts < 1:
        raise ValueError("attempts must be at least 1")
    if attempts > MAX_ATTEMPTS:
        raise ValueError(f"attempts cannot exceed {MAX_ATTEMPTS}")
    _validate_backoff(backoff_seconds)

    last_error: Exception | None = None
    delays = list(backoff_seconds) + [backoff_seconds[-1]] * max(0, attempts - len(backoff_seconds))

    for index in range(attempts):
        try:
            result = operation()
            logger.info("charge succeeded on attempt %s", index + 1)
            return result
        except Exception as exc:
            last_error = exc
            if not _is_retryable(exc):
                logger.error("non-retryable charge failure on attempt %s: %s", index + 1, exc)
                raise
            logger.warning("charge attempt %s failed: %s", index + 1, exc)
            if index < attempts - 1:
                wait_seconds = _delay_for_attempt(delays, index)
                logger.info("retrying charge in %s seconds", wait_seconds)
                time.sleep(wait_seconds)

    assert last_error is not None
    logger.error("charge failed after %s attempts: %s", attempts, last_error)
    raise last_error
