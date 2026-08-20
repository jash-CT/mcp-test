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


def retry_charge(
    operation: Callable[[], T],
    *,
    attempts: int = 3,
    backoff_seconds: tuple[float, ...] = DEFAULT_BACKOFF_SECONDS,
) -> T:
    """Run ``operation`` up to ``attempts`` times with exponential-style delays."""
    if attempts < 1:
        raise ValueError("attempts must be at least 1")

    last_error: Exception | None = None
    delays = list(backoff_seconds) + [backoff_seconds[-1]] * max(0, attempts - len(backoff_seconds))

    for index in range(attempts):
        try:
            result = operation()
            logger.info("charge succeeded on attempt %s", index + 1)
            return result
        except Exception as exc:
            last_error = exc
            logger.warning("charge attempt %s failed: %s", index + 1, exc)
            if index < attempts - 1:
                time.sleep(delays[index])

    assert last_error is not None
    raise last_error
