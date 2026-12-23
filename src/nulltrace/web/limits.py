"""In-memory request limits for the web backend.

Counters live in the server process: they are per installation because an
installation is one process (see docs/DEPLOYMENT_GUIDE.md), and they start
empty after a restart. That bounds online password guessing and request
floods; it is not a substitute for a rate limit at the reverse proxy.
"""

import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

_MAX_KEYS = 20_000


class Throttle:
    """Allow ``limit`` events per ``window`` seconds for each key."""

    def __init__(
        self,
        limit: int,
        window: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit = limit
        self.window = window
        self._clock = clock
        self._lock = threading.Lock()
        self._events: OrderedDict[str, deque[float]] = OrderedDict()

    def _fresh(self, key: str, now: float) -> deque[float]:
        events = self._events.get(key)
        if events is None:
            return deque()
        while events and events[0] <= now - self.window:
            events.popleft()
        if not events:
            del self._events[key]
        return events

    def retry_after(self, key: str) -> float:
        """Seconds until ``key`` may act again; 0 when it may act now."""

        if self.limit <= 0:
            return 0.0
        with self._lock:
            now = self._clock()
            events = self._fresh(key, now)
            if len(events) < self.limit:
                return 0.0
            return max(0.0, events[0] + self.window - now)

    def hit(self, key: str) -> None:
        if self.limit <= 0:
            return
        with self._lock:
            now = self._clock()
            events = self._fresh(key, now)
            events.append(now)
            self._events[key] = events
            self._events.move_to_end(key)
            # Bounded memory whatever is thrown at it: forget the keys that
            # have been quiet longest.
            while len(self._events) > _MAX_KEYS:
                self._events.popitem(last=False)

    def allow(self, key: str) -> float:
        """Record an event unless the key is over its limit.

        Returns 0 when the event was allowed, else the seconds to wait.
        """

        if self.limit <= 0:
            return 0.0
        with self._lock:
            now = self._clock()
            events = self._fresh(key, now)
            if len(events) >= self.limit:
                return max(0.001, events[0] + self.window - now)
            events.append(now)
            self._events[key] = events
            self._events.move_to_end(key)
            while len(self._events) > _MAX_KEYS:
                self._events.popitem(last=False)
            return 0.0

    def release(self, key: str) -> None:
        """Take back the most recent event of ``key`` (it did not count)."""

        with self._lock:
            events = self._events.get(key)
            if events:
                events.pop()
                if not events:
                    del self._events[key]

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)
