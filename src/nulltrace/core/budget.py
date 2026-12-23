import time
from collections.abc import Callable


class RequestBudgetExceeded(RuntimeError):
    """Raised when an assessment exceeds its request budget."""


class RequestBudget:
    """Track and enforce what an assessment may spend on its target.

    The number of requests always; optionally a time limit; and it can be
    stopped from outside, which is how a running assessment is cancelled.
    Each of these ends the run the same way: the next request is refused.
    """

    def __init__(
        self,
        max_requests: int = 10,
        *,
        max_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests <= 0:
            raise ValueError("Maximum requests must be greater than zero.")

        self.max_requests = max_requests
        self.requests_used = 0
        self._clock = clock
        self._deadline = clock() + max_seconds if max_seconds else None
        self._stopped = ""

    def cancel(self, reason: str = "The assessment was cancelled.") -> None:
        """Stop the assessment: no further request is sent."""

        self._stopped = reason

    @property
    def cancelled(self) -> bool:
        return bool(self._stopped)

    @property
    def stop_reason(self) -> str:
        """Why the assessment was stopped early, or "" when it was not."""

        if self._stopped:
            return self._stopped
        if self._deadline is not None and self._clock() >= self._deadline:
            return "The assessment reached its time limit."
        return ""

    @property
    def remaining(self) -> int:
        """Return the number of requests remaining."""
        if self.stop_reason:
            return 0
        return self.max_requests - self.requests_used

    def consume(self) -> None:
        """Consume one request from the assessment budget."""

        reason = self.stop_reason
        if reason:
            raise RequestBudgetExceeded(reason)

        if self.requests_used >= self.max_requests:
            raise RequestBudgetExceeded(
                "Assessment request budget exhausted."
            )

        self.requests_used += 1
