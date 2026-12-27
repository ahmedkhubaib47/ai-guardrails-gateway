"""Per-principal rate and budget limits.

Three complementary controls, all with injectable clocks so behavior is
testable without sleeping:

* ``TokenBucket`` -- smooths bursts; capacity is the burst size and the
  refill rate is the sustained rate.
* ``SlidingWindowLimiter`` -- hard cap of N events in any trailing window.
* ``BudgetTracker`` -- cumulative cost ceiling (for example estimated
  model spend in USD) with an optional reset window.

All three are thread-safe. State is in-process only; a multi-replica
deployment would back these interfaces with a shared store.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable


class TokenBucket:
    def __init__(
        self,
        capacity: float,
        refill_per_second: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if capacity <= 0 or refill_per_second <= 0:
            raise ValueError("capacity and refill rate must be positive")
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self._clock = clock
        self._lock = threading.Lock()
        self._state: dict[str, tuple[float, float]] = {}  # principal -> (tokens, updated_at)

    def _refilled(self, principal: str, now: float) -> float:
        tokens, updated = self._state.get(principal, (self.capacity, now))
        tokens = min(self.capacity, tokens + (now - updated) * self.refill_per_second)
        return tokens

    def allow(self, principal: str, cost: float = 1.0) -> bool:
        if cost <= 0:
            raise ValueError("cost must be positive")
        with self._lock:
            now = self._clock()
            tokens = self._refilled(principal, now)
            if tokens >= cost:
                self._state[principal] = (tokens - cost, now)
                return True
            self._state[principal] = (tokens, now)
            return False

    def available(self, principal: str) -> float:
        with self._lock:
            return self._refilled(principal, self._clock())


class SlidingWindowLimiter:
    def __init__(
        self,
        limit: int,
        window_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("limit and window must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}

    def allow(self, principal: str) -> bool:
        with self._lock:
            now = self._clock()
            events = self._events.setdefault(principal, deque())
            cutoff = now - self.window_seconds
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= self.limit:
                return False
            events.append(now)
            return True

    def count(self, principal: str) -> int:
        with self._lock:
            now = self._clock()
            events = self._events.get(principal, deque())
            cutoff = now - self.window_seconds
            return sum(1 for t in events if t > cutoff)


class BudgetTracker:
    """Cumulative spend ceiling per principal.

    ``charge`` is check-and-record: it returns False without recording when
    the charge would exceed the ceiling, so a rejected request never
    consumes budget.
    """

    def __init__(self, ceiling: float) -> None:
        if ceiling <= 0:
            raise ValueError("ceiling must be positive")
        self.ceiling = ceiling
        self._lock = threading.Lock()
        self._spent: dict[str, float] = {}

    def charge(self, principal: str, amount: float) -> bool:
        if amount < 0:
            raise ValueError("amount must not be negative")
        with self._lock:
            spent = self._spent.get(principal, 0.0)
            if spent + amount > self.ceiling:
                return False
            self._spent[principal] = spent + amount
            return True

    def spent(self, principal: str) -> float:
        with self._lock:
            return self._spent.get(principal, 0.0)

    def remaining(self, principal: str) -> float:
        return self.ceiling - self.spent(principal)

    def reset(self, principal: str) -> None:
        with self._lock:
            self._spent.pop(principal, None)
